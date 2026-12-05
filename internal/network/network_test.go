package network

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/interfaces"
	"github.com/GAURAVVV30/Mantis/internal/logger"
)

type recordedCmd struct {
	binary string
	stdin  string
	args   []string
}

type fakeCmdRunner struct {
	mu       sync.Mutex
	cmds     []recordedCmd
	failOn   string
	nftTable string
}

func (f *fakeCmdRunner) Run(ctx context.Context, binary string, stdin string, args ...string) ([]byte, error) {
	_ = ctx
	f.mu.Lock()
	f.cmds = append(f.cmds, recordedCmd{binary: binary, stdin: stdin, args: append([]string(nil), args...)})
	failOn := f.failOn
	f.mu.Unlock()

	joined := strings.Join(args, " ")
	if failOn != "" && strings.Contains(joined, failOn) {
		return nil, errors.New("injected command failure: " + joined)
	}
	if strings.Contains(joined, "nft list table inet") {
		return []byte(f.nftTable), nil
	}
	return nil, nil
}

type fakeProcHandle struct {
	pid      int
	done     chan struct{}
	waitErr  error
	mu       sync.Mutex
	killed   bool
	signaled bool
}

func newFakeProc(pid int) *fakeProcHandle {
	return &fakeProcHandle{pid: pid, done: make(chan struct{})}
}

func (p *fakeProcHandle) finish(err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	select {
	case <-p.done:
		return
	default:
		p.waitErr = err
		close(p.done)
	}
}

func (p *fakeProcHandle) PID() int { return p.pid }
func (p *fakeProcHandle) Wait() error {
	<-p.done
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.waitErr
}
func (p *fakeProcHandle) Signal(sig os.Signal) error {
	p.mu.Lock()
	p.signaled = true
	p.mu.Unlock()
	p.finish(nil)
	return nil
}
func (p *fakeProcHandle) KillGroup() error {
	p.mu.Lock()
	p.killed = true
	p.mu.Unlock()
	p.finish(errors.New("killed"))
	return nil
}

type fakeProcRunner struct {
	startFn func(ctx context.Context, netns string) (ProcessHandle, error)
}

func (r fakeProcRunner) StartInNetns(
	ctx context.Context,
	ipBin, netnsName, inetsimBin, confPath, logDir, dataDir, reportDir, workDir string,
) (ProcessHandle, error) {
	return r.startFn(ctx, netnsName)
}

func newNetTestConfig(t *testing.T, root string) config.Config {
	t.Helper()
	binDir := filepath.Join(root, "bin")
	_ = os.MkdirAll(binDir, 0o700)
	for _, b := range []string{"ip", "nft", "inetsim"} {
		_ = os.WriteFile(filepath.Join(binDir, b), []byte("#!/bin/sh\nexit 0\n"), 0o700)
	}

	cfg := config.Default()
	cfg.Storage.NetworkDir = filepath.Join(root, "network")
	// Set IsolationRequired=false in unit tests when running unprivileged without CAP_NET_ADMIN,
	// while still testing fail-closed prerequisites separately.
	cfg.Network.IsolationRequired = false
	cfg.Network.IPBinary = filepath.Join(binDir, "ip")
	cfg.Network.NFTBinary = filepath.Join(binDir, "nft")
	cfg.Network.INetSimBin = filepath.Join(binDir, "inetsim")
	cfg.Network.StartupTimeout = 2 * time.Second
	cfg.Network.ShutdownTimeout = 500 * time.Millisecond
	cfg.Network.VerifyTimeout = 1 * time.Second
	return cfg
}

func TestResolveServiceEndpointsAndINetSimConfig(t *testing.T) {
	eps, err := ResolveServiceEndpoints([]string{"dns", "http", "https"})
	if err != nil {
		t.Fatalf("ResolveServiceEndpoints() failed: %v", err)
	}
	if len(eps) != 4 {
		t.Fatalf("expected 4 endpoints (dns udp+tcp, http, https), got %d", len(eps))
	}

	if _, err := ResolveServiceEndpoints([]string{"dns", "ssh"}); err == nil {
		t.Fatal("expected error for unsupported service 'ssh'")
	}

	inst := InstanceNetwork{
		SimulationIP:    "172.30.0.1",
		AllowedServices: []string{"dns", "http"},
	}
	conf := RenderINetSimConfig(inst)
	if !strings.Contains(conf, "service_bind_address 172.30.0.1") {
		t.Errorf("missing SimulationIP bind in inetsim.conf:\n%s", conf)
	}
	if strings.Contains(conf, "0.0.0.0") || strings.Contains(conf, "start_service https") {
		t.Errorf("unexpected bind or non-allowlisted service in inetsim.conf:\n%s", conf)
	}
}

func TestBuildNFTRulesetDefaultDenyAndNoGlobalFlush(t *testing.T) {
	inst := InstanceNetwork{
		ExecutionID:  "exec-1",
		TapName:      "mt_12345678",
		SimulationIP: "172.30.0.1",
		GuestIP:      "172.30.0.2",
		NFTTableName: "mantis_iso_12345678",
	}
	eps, _ := ResolveServiceEndpoints([]string{"dns", "http"})
	ruleset := BuildNFTRuleset(inst, eps, "127.0.0.1")

	if strings.Contains(ruleset, "flush ruleset") {
		t.Fatal("ruleset must never flush global host firewall rules")
	}
	if err := verifyDefaultDropPolicy(ruleset, inst); err != nil {
		t.Fatalf("verifyDefaultDropPolicy() failed: %v", err)
	}
	if !strings.Contains(ruleset, "ip daddr 127.0.0.0/8 drop") {
		t.Error("expected loopback management block in nftables ruleset")
	}
	if !strings.Contains(ruleset, "udp dport 53 accept") || !strings.Contains(ruleset, "tcp dport 80 accept") {
		t.Error("expected allowlisted dns/http ports in nftables ruleset")
	}
	if strings.Contains(ruleset, "dport 443 accept") {
		t.Error("unexpected non-allowlisted port 443 in nftables ruleset")
	}
}

func TestPointToPointSubnetAllocationAndExhaustion(t *testing.T) {
	used := map[string]struct{}{}
	a1, err := allocatePointToPointSubnet("172.30.1.0/29", used) // 8 IPs -> two /30 blocks
	if err != nil {
		t.Fatalf("alloc 1 failed: %v", err)
	}
	used[a1.SubnetCIDR] = struct{}{}

	a2, err := allocatePointToPointSubnet("172.30.1.0/29", used)
	if err != nil {
		t.Fatalf("alloc 2 failed: %v", err)
	}
	used[a2.SubnetCIDR] = struct{}{}

	if a1.SubnetCIDR == a2.SubnetCIDR {
		t.Fatalf("allocated overlapping subnets: %s vs %s", a1.SubnetCIDR, a2.SubnetCIDR)
	}

	if _, err := allocatePointToPointSubnet("172.30.1.0/29", used); !errors.Is(err, ErrSubnetExhausted) {
		t.Errorf("expected ErrSubnetExhausted, got %v", err)
	}
}

func TestOwnershipChecks(t *testing.T) {
	root := t.TempDir()
	wsDir, err := createNetworkWorkspace(root, "owner-1", "ns1", "mt1", "tbl1", "172.30.0.0/30")
	if err != nil {
		t.Fatalf("createNetworkWorkspace() failed: %v", err)
	}
	if _, err := verifyNetworkOwnership(wsDir, "owner-2"); !errors.Is(err, ErrOwnershipMismatch) {
		t.Errorf("expected ErrOwnershipMismatch, got %v", err)
	}
	if err := cleanupNetworkWorkspace(wsDir, "owner-2"); !errors.Is(err, ErrOwnershipMismatch) {
		t.Errorf("expected ErrOwnershipMismatch on cleanup, got %v", err)
	}
	if err := cleanupNetworkWorkspace(wsDir, "owner-1"); err != nil {
		t.Fatalf("owner-1 cleanup failed: %v", err)
	}
}

func TestIsolationManagerProvisionVerifyTeardownAndRollback(t *testing.T) {
	root := t.TempDir()
	cfg := newNetTestConfig(t, root)
	log, _ := logger.New(cfg.Logging, io.Discard)

	// 1. Fail closed when IsolationRequired=true and host lacks CAP_NET_ADMIN / inetsim.
	if os.Geteuid() != 0 {
		strictCfg := cfg
		strictCfg.Network.IsolationRequired = true
		strictCfg.Network.INetSimBin = filepath.Join(root, "missing-inetsim")
		strictMgr, err := NewIsolationManager(strictCfg, log)
		if err != nil {
			t.Fatalf("NewIsolationManager(strict) failed: %v", err)
		}
		if err := strictMgr.Provision(context.Background(), "exec-strict"); !errors.Is(err, ErrPrerequisitesNotMet) {
			t.Errorf("expected ErrPrerequisitesNotMet, got %v", err)
		}
	}

	// 2. Full Provision -> VerifyIsolation -> Inspect -> Status -> Teardown with mock runners.
	cmdRun := &fakeCmdRunner{}
	var proc *fakeProcHandle
	procRun := fakeProcRunner{
		startFn: func(ctx context.Context, netns string) (ProcessHandle, error) {
			proc = newFakeProc(9001)
			return proc, nil
		},
	}

	mgr, err := NewIsolationManager(cfg, log,
		WithCommandRunner(cmdRun),
		WithProcessRunner(procRun),
		WithIsolationProbe(func(ctx context.Context, inst InstanceNetwork) []IsolationCheck {
			return []IsolationCheck{
				{Name: "namespace_tap", Passed: true, Detail: "ok"},
				{Name: "nftables_default_deny", Passed: true, Detail: "policy drop verified"},
			}
		}),
	)
	if err != nil {
		t.Fatalf("NewIsolationManager() failed: %v", err)
	}

	id := interfaces.ExecutionID("exec-net-1")
	if err := mgr.Provision(context.Background(), id); err != nil {
		t.Fatalf("Provision() failed: %v", err)
	}

	inst, err := mgr.Inspect(context.Background(), id)
	if err != nil {
		t.Fatalf("Inspect() failed: %v", err)
	}
	if inst.State != StateVerified || inst.SimulationIP == "" || inst.GuestIP == "" {
		t.Fatalf("unexpected InstanceNetwork: %+v", inst)
	}

	st := mgr.Status(context.Background())
	if st.ActiveInstances != 1 {
		t.Errorf("ActiveInstances = %d, want 1", st.ActiveInstances)
	}

	// Unexpected INetSim exit causes VerifyIsolation to fail closed.
	proc.finish(errors.New("inetsim crashed"))
	if err := mgr.VerifyIsolation(context.Background(), id); !errors.Is(err, ErrIsolationFailed) {
		t.Errorf("VerifyIsolation after INetSim exit = %v, want ErrIsolationFailed", err)
	}

	if err := mgr.Teardown(context.Background(), id); err != nil {
		t.Fatalf("Teardown() failed: %v", err)
	}
	// Idempotent teardown.
	if err := mgr.Teardown(context.Background(), id); err != nil {
		t.Errorf("second Teardown() failed: %v", err)
	}
	if _, err := os.Stat(inst.WorkspaceDir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("expected workspace %q removed on Teardown", inst.WorkspaceDir)
	}

	// 3. Partial setup failure rolls back netns and workspace.
	failCmd := &fakeCmdRunner{failOn: "nft"}
	mgrFail, _ := NewIsolationManager(cfg, log, WithCommandRunner(failCmd), WithProcessRunner(procRun))
	if err := mgrFail.Provision(context.Background(), "exec-partial"); err == nil {
		t.Fatal("expected Provision() failure when nft fails")
	}
	if st := mgrFail.Status(context.Background()); st.ActiveInstances != 0 {
		t.Errorf("expected 0 active instances after rollback, got %d", st.ActiveInstances)
	}
}
