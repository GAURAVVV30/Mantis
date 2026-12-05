package network

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/interfaces"
	"github.com/GAURAVVV30/Mantis/internal/logger"
)

type instanceState struct {
	net    InstanceNetwork
	proc   ProcessHandle
	waiter *processWaiter
}

// Option customizes IsolationManager dependencies for deterministic testing.
type Option func(*IsolationManager)

// WithCommandRunner overrides the default OSCommandRunner (ip/nft).
func WithCommandRunner(runner CommandRunner) Option {
	return func(m *IsolationManager) {
		if runner != nil {
			m.cmdRunner = runner
		}
	}
}

// WithProcessRunner overrides the default OSProcessRunner (INetSim).
func WithProcessRunner(runner ProcessRunner) Option {
	return func(m *IsolationManager) {
		if runner != nil {
			m.procRunner = runner
		}
	}
}

// WithIsolationProbe overrides the default namespace isolation probe.
func WithIsolationProbe(probe func(ctx context.Context, inst InstanceNetwork) []IsolationCheck) Option {
	return func(m *IsolationManager) {
		if probe != nil {
			m.probeFn = probe
		}
	}
}

// IsolationManager manages isolated per-instance networks, nftables default-deny rules,
// and supervised INetSim simulation services.
type IsolationManager struct {
	cfg          config.NetworkConfig
	mgmtListenIP string
	networkDir   string
	log          *slog.Logger
	cmdRunner    CommandRunner
	procRunner   ProcessRunner
	probeFn      func(ctx context.Context, inst InstanceNetwork) []IsolationCheck

	mu        sync.RWMutex
	instances map[interfaces.ExecutionID]*instanceState
}

var (
	_ interfaces.NetworkController = (*IsolationManager)(nil)
	_ Controller                   = (*IsolationManager)(nil)
)

// NewIsolationManager constructs a Stage 5 IsolationManager from validated configuration.
func NewIsolationManager(cfg config.Config, log *slog.Logger, opts ...Option) (*IsolationManager, error) {
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid configuration: %w", err)
	}
	absNet, err := filepath.Abs(cfg.Storage.NetworkDir)
	if err != nil {
		return nil, fmt.Errorf("resolve network_dir: %w", err)
	}

	var mgmtIP string
	if host, _, err := net.SplitHostPort(strings.TrimSpace(cfg.Server.ListenAddr)); err == nil {
		mgmtIP = host
	}

	m := &IsolationManager{
		cfg:          cfg.Network,
		mgmtListenIP: mgmtIP,
		networkDir:   absNet,
		log:          logger.WithComponent(log, "network-isolation"),
		cmdRunner:    OSCommandRunner{},
		procRunner:   OSProcessRunner{},
		instances:    make(map[interfaces.ExecutionID]*instanceState),
	}
	m.probeFn = m.defaultIsolationProbe
	for _, opt := range opts {
		opt(m)
	}
	return m, nil
}

// CheckPrerequisites reports host readiness for Stage 5 network isolation.
func (m *IsolationManager) CheckPrerequisites(ctx context.Context) PrerequisiteReport {
	return CheckHostPrerequisites(ctx, m.cfg, m.networkDir)
}

// Status reports backend readiness and active isolated networks without mutating host state.
func (m *IsolationManager) Status(ctx context.Context) NetworkStatus {
	prereqs := m.CheckPrerequisites(ctx)

	m.mu.RLock()
	list := make([]InstanceNetwork, 0, len(m.instances))
	active := 0
	for _, st := range m.instances {
		list = append(list, st.net)
		if st.net.State == StateActive || st.net.State == StateVerified || st.net.State == StateProvisioning {
			active++
		}
	}
	m.mu.RUnlock()

	sort.Slice(list, func(i, j int) bool {
		return list[i].CreatedAt.Before(list[j].CreatedAt)
	})

	return NetworkStatus{
		Backend:         m.cfg.FirewallBackend,
		Ready:           prereqs.Ready,
		ActiveInstances: active,
		Instances:       list,
		Prerequisites:   prereqs,
	}
}

// Provision creates an isolated network namespace, TAP interface, default-deny nftables table,
// and supervised INetSim instance for id.
func (m *IsolationManager) Provision(ctx context.Context, id interfaces.ExecutionID) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := validateExecutionID(id); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidExecutionID, err)
	}

	prereqs := m.CheckPrerequisites(ctx)
	if m.cfg.IsolationRequired && !prereqs.Ready {
		return fmt.Errorf("%w: %s", ErrPrerequisitesNotMet, summarizeFailedNetPrereqs(prereqs))
	}

	endpoints, err := ResolveServiceEndpoints(m.cfg.AllowedServices)
	if err != nil {
		return err
	}

	m.mu.Lock()
	if _, exists := m.instances[id]; exists {
		m.mu.Unlock()
		return fmt.Errorf("%w: %s", ErrNetworkExists, id)
	}

	usedSubnets := make(map[string]struct{}, len(m.instances))
	for _, st := range m.instances {
		usedSubnets[st.net.SubnetCIDR] = struct{}{}
	}
	alloc, err := allocatePointToPointSubnet(m.cfg.SubnetCIDR, usedSubnets)
	if err != nil {
		m.mu.Unlock()
		return err
	}

	tok := shortResourceToken(id)
	netnsName := fmt.Sprintf("%s_ns_%s", m.cfg.ResourcePrefix, tok)
	tapName := fmt.Sprintf("mt_%s", tok) // <= 11 chars (Linux IFNAMSIZ max 15)
	nftTable := fmt.Sprintf("%s_iso_%s", m.cfg.ResourcePrefix, tok)

	wsDir, err := createNetworkWorkspace(m.networkDir, id, netnsName, tapName, nftTable, alloc.SubnetCIDR)
	if err != nil {
		m.mu.Unlock()
		return err
	}

	inst := InstanceNetwork{
		ExecutionID:     id,
		State:           StateProvisioning,
		NetnsName:       netnsName,
		TapName:         tapName,
		SubnetCIDR:      alloc.SubnetCIDR,
		SimulationIP:    alloc.SimulationIP,
		GuestIP:         alloc.GuestIP,
		NFTTableName:    nftTable,
		AllowedServices: append([]string(nil), m.cfg.AllowedServices...),
		WorkspaceDir:    wsDir,
		CreatedAt:       time.Now().UTC(),
	}
	m.instances[id] = &instanceState{net: inst}
	m.mu.Unlock()

	rollback := func(cause error) error {
		_ = m.Teardown(context.Background(), id)
		return cause
	}

	provCtx, cancel := context.WithTimeout(ctx, m.cfg.StartupTimeout)
	defer cancel()

	if err := setupNamespaceAndTap(provCtx, m.cmdRunner, m.cfg.IPBinary, inst); err != nil {
		return rollback(err)
	}

	if err := applyFirewallRules(provCtx, m.cmdRunner, m.cfg.IPBinary, m.cfg.NFTBinary, inst, endpoints, m.mgmtListenIP); err != nil {
		return rollback(err)
	}

	simDirs, err := prepareINetSimWorkspace(wsDir, inst)
	if err != nil {
		return rollback(err)
	}
	inst.INetSimConfigPath = simDirs.ConfigPath

	proc, err := m.procRunner.StartInNetns(
		provCtx,
		m.cfg.IPBinary,
		inst.NetnsName,
		m.cfg.INetSimBin,
		simDirs.ConfigPath,
		simDirs.LogDir,
		simDirs.DataDir,
		simDirs.ReportDir,
		wsDir,
	)
	if err != nil {
		return rollback(fmt.Errorf("%w: %v", ErrINetSimFailed, err))
	}
	waiter := newProcessWaiter(proc)

	// Confirm INetSim did not exit immediately on startup.
	select {
	case <-waiter.done:
		return rollback(fmt.Errorf("%w: exited prematurely: %v", ErrINetSimFailed, waiter.err))
	case <-time.After(30 * time.Millisecond):
	}

	m.mu.Lock()
	if st, ok := m.instances[id]; ok {
		st.proc = proc
		st.waiter = waiter
		st.net.INetSimConfigPath = simDirs.ConfigPath
		st.net.INetSimPID = proc.PID()
		st.net.State = StateActive
	}
	m.mu.Unlock()

	go m.watchINetSimExit(id, waiter)

	if m.cfg.VerifyOnProvision {
		if err := m.VerifyIsolation(provCtx, id); err != nil {
			return rollback(err)
		}
	}

	m.log.Info("network_isolation_provisioned",
		slog.String("execution_id", string(id)),
		slog.String("netns", inst.NetnsName),
		slog.String("subnet_cidr", inst.SubnetCIDR),
		slog.String("simulation_ip", inst.SimulationIP),
	)
	return nil
}

// VerifyIsolation implements interfaces.NetworkController and fails closed if isolation checks fail.
func (m *IsolationManager) VerifyIsolation(ctx context.Context, id interfaces.ExecutionID) error {
	report, err := m.VerifyReport(ctx, id)
	if err != nil {
		return err
	}
	if !report.Verified {
		return fmt.Errorf("%w: %s", ErrIsolationFailed, report.Error)
	}
	return nil
}

// VerifyReport performs empirical isolation checks on the provisioned network and INetSim service.
func (m *IsolationManager) VerifyReport(ctx context.Context, id interfaces.ExecutionID) (IsolationReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := validateExecutionID(id); err != nil {
		return IsolationReport{}, fmt.Errorf("%w: %v", ErrInvalidExecutionID, err)
	}

	m.mu.RLock()
	st, ok := m.instances[id]
	if !ok {
		m.mu.RUnlock()
		return IsolationReport{}, fmt.Errorf("%w: %s", ErrNetworkNotFound, id)
	}
	inst := st.net
	waiter := st.waiter
	m.mu.RUnlock()

	verifyCtx, cancel := context.WithTimeout(ctx, m.cfg.VerifyTimeout)
	defer cancel()

	var checks []IsolationCheck

	// 1. Workspace ownership check.
	if _, err := verifyNetworkOwnership(inst.WorkspaceDir, id); err != nil {
		checks = append(checks, IsolationCheck{Name: "workspace_ownership", Passed: false, Detail: err.Error()})
	} else {
		checks = append(checks, IsolationCheck{Name: "workspace_ownership", Passed: true, Detail: "ownership marker verified"})
	}

	// 2. INetSim process alive check.
	inetsimAlive := true
	if waiter == nil {
		inetsimAlive = false
	} else {
		select {
		case <-waiter.done:
			inetsimAlive = false
		default:
		}
	}
	if inetsimAlive {
		checks = append(checks, IsolationCheck{Name: "inetsim_process", Passed: true, Detail: fmt.Sprintf("pid=%d running", inst.INetSimPID)})
	} else {
		checks = append(checks, IsolationCheck{Name: "inetsim_process", Passed: false, Detail: "inetsim process is not running"})
	}

	// 3. Empirical namespace/firewall/listener probes.
	checks = append(checks, m.probeFn(verifyCtx, inst)...)

	verified := true
	var failedDetails []string
	for _, c := range checks {
		if !c.Passed {
			verified = false
			failedDetails = append(failedDetails, c.Name+": "+c.Detail)
		}
	}

	now := time.Now().UTC()
	report := IsolationReport{
		ExecutionID: id,
		Verified:    verified,
		Checks:      checks,
		VerifiedAt:  now,
		Error:       strings.Join(failedDetails, "; "),
	}

	m.mu.Lock()
	if cur, exists := m.instances[id]; exists {
		if verified {
			cur.net.State = StateVerified
			cur.net.VerifiedAt = &now
			cur.net.LastError = ""
		} else {
			cur.net.LastError = report.Error
		}
	}
	m.mu.Unlock()

	return report, nil
}

// Inspect returns the current InstanceNetwork state for id.
func (m *IsolationManager) Inspect(ctx context.Context, id interfaces.ExecutionID) (InstanceNetwork, error) {
	if ctx != nil && ctx.Err() != nil {
		return InstanceNetwork{}, ctx.Err()
	}
	if err := validateExecutionID(id); err != nil {
		return InstanceNetwork{}, fmt.Errorf("%w: %v", ErrInvalidExecutionID, err)
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	st, ok := m.instances[id]
	if !ok {
		return InstanceNetwork{}, fmt.Errorf("%w: %s", ErrNetworkNotFound, id)
	}
	return st.net, nil
}

// Teardown removes only network resources owned by id (INetSim process, nft table, netns, workspace).
func (m *IsolationManager) Teardown(ctx context.Context, id interfaces.ExecutionID) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := validateExecutionID(id); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidExecutionID, err)
	}

	m.mu.Lock()
	st, ok := m.instances[id]
	if !ok {
		m.mu.Unlock()
		return nil // idempotent
	}
	st.net.State = StateTearingDown
	inst := st.net
	proc := st.proc
	waiter := st.waiter
	m.mu.Unlock()

	if _, err := verifyNetworkOwnership(inst.WorkspaceDir, id); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}

	stopINetSimProcess(proc, waiter, m.cfg.ShutdownTimeout)
	_ = removeFirewallRules(ctx, m.cmdRunner, m.cfg.IPBinary, m.cfg.NFTBinary, inst)
	_ = teardownNamespace(ctx, m.cmdRunner, m.cfg.IPBinary, inst.NetnsName)

	if err := cleanupNetworkWorkspace(inst.WorkspaceDir, id); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}

	m.mu.Lock()
	delete(m.instances, id)
	m.mu.Unlock()

	m.log.Info("network_isolation_torn_down", slog.String("execution_id", string(id)))
	return nil
}

func (m *IsolationManager) defaultIsolationProbe(ctx context.Context, inst InstanceNetwork) []IsolationCheck {
	checks := make([]IsolationCheck, 0, 2)

	// Verify TAP interface exists inside isolated namespace.
	if _, err := m.cmdRunner.Run(ctx, m.cfg.IPBinary, "", "-n", inst.NetnsName, "link", "show", inst.TapName); err != nil {
		checks = append(checks, IsolationCheck{Name: "namespace_tap", Passed: false, Detail: err.Error()})
	} else {
		checks = append(checks, IsolationCheck{Name: "namespace_tap", Passed: true, Detail: fmt.Sprintf("%s active in %s", inst.TapName, inst.NetnsName)})
	}

	// Verify nftables default-deny policy is active on input, forward, output.
	nftOut, err := inspectFirewallTable(ctx, m.cmdRunner, m.cfg.IPBinary, m.cfg.NFTBinary, inst)
	if err != nil {
		checks = append(checks, IsolationCheck{Name: "nftables_default_deny", Passed: false, Detail: err.Error()})
	} else if polErr := verifyDefaultDropPolicy(nftOut, inst); polErr != nil {
		checks = append(checks, IsolationCheck{Name: "nftables_default_deny", Passed: false, Detail: polErr.Error()})
	} else {
		checks = append(checks, IsolationCheck{Name: "nftables_default_deny", Passed: true, Detail: fmt.Sprintf("table %s enforces policy drop", inst.NFTTableName)})
	}

	return checks
}

func (m *IsolationManager) watchINetSimExit(id interfaces.ExecutionID, waiter *processWaiter) {
	<-waiter.done
	m.mu.Lock()
	defer m.mu.Unlock()
	st, ok := m.instances[id]
	if !ok {
		return
	}
	if st.net.State == StateActive || st.net.State == StateVerified {
		st.net.State = StateFailed
		if waiter.err != nil {
			st.net.LastError = fmt.Sprintf("inetsim exited unexpectedly: %v", waiter.err)
		} else {
			st.net.LastError = "inetsim exited unexpectedly"
		}
		m.log.Error("inetsim_exited_unexpectedly",
			slog.String("execution_id", string(id)),
			slog.String("error", st.net.LastError),
		)
	}
}

func summarizeFailedNetPrereqs(rep PrerequisiteReport) string {
	for _, c := range rep.Checks {
		if c.Required && c.Status == "fail" {
			return fmt.Sprintf("%s: %s", c.Name, c.Detail)
		}
	}
	return "unknown network prerequisite failure"
}
