package sandbox

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"syscall"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/interfaces"
	"github.com/GAURAVVV30/Mantis/internal/logger"
)

const socketPollInterval = 15 * time.Millisecond

type processWaiter struct {
	done chan struct{}
	err  error
}

func newProcessWaiter(proc ProcessHandle) *processWaiter {
	pw := &processWaiter{done: make(chan struct{})}
	go func() {
		pw.err = proc.Wait()
		close(pw.done)
	}()
	return pw
}

type instanceRecord struct {
	info   InstanceInfo
	ws     InstanceWorkspace
	proc   ProcessHandle
	waiter *processWaiter
}

// Option customizes FirecrackerRuntime dependencies (used for controlled testing).
type Option func(*FirecrackerRuntime)

// WithProcessRunner overrides the default OSProcessRunner.
func WithProcessRunner(runner ProcessRunner) Option {
	return func(r *FirecrackerRuntime) {
		if runner != nil {
			r.runner = runner
		}
	}
}

// WithKVMPath overrides /dev/kvm path for prerequisite testing.
func WithKVMPath(path string) Option {
	return func(r *FirecrackerRuntime) {
		if path != "" {
			r.kvmPath = path
		}
	}
}

// FirecrackerRuntime manages isolated Firecracker microVM lifecycles for Stage 4.
type FirecrackerRuntime struct {
	cfg        config.SandboxConfig
	runtimeDir string
	kvmPath    string
	log        *slog.Logger
	runner     ProcessRunner

	mu        sync.RWMutex
	instances map[interfaces.ExecutionID]*instanceRecord
}

var (
	_ interfaces.SandboxRuntime = (*FirecrackerRuntime)(nil)
	_ Runtime                   = (*FirecrackerRuntime)(nil)
)

// NewFirecrackerRuntime constructs a Stage 4 FirecrackerRuntime adapter.
func NewFirecrackerRuntime(cfg config.Config, log *slog.Logger, opts ...Option) (*FirecrackerRuntime, error) {
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid configuration: %w", err)
	}

	absRuntime, err := filepath.Abs(cfg.Storage.RuntimeDir)
	if err != nil {
		return nil, fmt.Errorf("resolve runtime_dir: %w", err)
	}

	r := &FirecrackerRuntime{
		cfg:        cfg.Sandbox,
		runtimeDir: absRuntime,
		kvmPath:    defaultKVMDevicePath,
		log:        logger.WithComponent(log, "sandbox-firecracker"),
		runner:     OSProcessRunner{},
		instances:  make(map[interfaces.ExecutionID]*instanceRecord),
	}
	for _, opt := range opts {
		opt(r)
	}
	return r, nil
}

// CheckPrerequisites inspects host KVM, Firecracker, jailer, and boot asset readiness.
func (r *FirecrackerRuntime) CheckPrerequisites(ctx context.Context) PrerequisiteReport {
	return CheckHostPrerequisites(ctx, r.cfg, r.runtimeDir, r.kvmPath)
}

// Status returns host prerequisite readiness and active microVM instance summaries.
func (r *FirecrackerRuntime) Status(ctx context.Context) RuntimeStatus {
	prereqs := r.CheckPrerequisites(ctx)

	r.mu.RLock()
	list := make([]InstanceInfo, 0, len(r.instances))
	active := 0
	for _, rec := range r.instances {
		list = append(list, rec.info)
		if rec.info.State == StateRunning || rec.info.State == StateStarting {
			active++
		}
	}
	r.mu.RUnlock()

	sort.Slice(list, func(i, j int) bool {
		return list[i].CreatedAt.Before(list[j].CreatedAt)
	})

	return RuntimeStatus{
		Runtime:         r.cfg.Runtime,
		Ready:           prereqs.Ready,
		ActiveInstances: active,
		Instances:       list,
		Prerequisites:   prereqs,
	}
}

// Create allocates an isolated workspace and validates resource limits and prerequisites.
func (r *FirecrackerRuntime) Create(ctx context.Context, cfg interfaces.SandboxConfig) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if err := validateExecutionID(cfg.ExecutionID); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidExecutionID, err)
	}

	vcpus := cfg.VCPUs
	if vcpus <= 0 {
		vcpus = r.cfg.DefaultVCPUs
	}
	memMB := cfg.MemoryMB
	if memMB <= 0 {
		memMB = r.cfg.DefaultMemoryMB
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = r.cfg.StartupTimeout
	}

	if vcpus > r.cfg.MaxVCPUs {
		return fmt.Errorf("%w: requested vcpus=%d exceeds max_vcpus=%d", ErrResourceLimitExceeded, vcpus, r.cfg.MaxVCPUs)
	}
	if memMB > r.cfg.MaxMemoryMB {
		return fmt.Errorf("%w: requested memory_mb=%d exceeds max_memory_mb=%d", ErrResourceLimitExceeded, memMB, r.cfg.MaxMemoryMB)
	}

	prereqs := r.CheckPrerequisites(ctx)
	if !prereqs.Ready {
		return fmt.Errorf("%w: %s", ErrPrerequisitesNotMet, summarizeFailedPrereqs(prereqs))
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if _, exists := r.instances[cfg.ExecutionID]; exists {
		return fmt.Errorf("%w: %s", ErrInstanceExists, cfg.ExecutionID)
	}

	ws, err := createInstanceWorkspace(r.runtimeDir, cfg.ExecutionID)
	if err != nil {
		return err
	}

	now := time.Now().UTC()
	r.instances[cfg.ExecutionID] = &instanceRecord{
		ws: ws,
		info: InstanceInfo{
			ExecutionID: cfg.ExecutionID,
			Runtime:     r.cfg.Runtime,
			State:       StateCreated,
			Resources: ResourceLimits{
				VCPUs:      vcpus,
				MemoryMB:   memMB,
				DiskMB:     r.cfg.MaxDiskMB,
				Timeout:    timeout,
				DisableSMT: r.cfg.DisableSMT,
			},
			WorkspaceDir: ws.Dir,
			SocketPath:   ws.SocketPath,
			CreatedAt:    now,
		},
	}

	r.log.Info("sandbox_instance_created",
		slog.String("execution_id", string(cfg.ExecutionID)),
		slog.Int("vcpus", vcpus),
		slog.Int("memory_mb", memMB),
	)
	return nil
}

// Configure prepares the disposable writable rootfs overlay and boot assets for an instance.
func (r *FirecrackerRuntime) Configure(ctx context.Context, id interfaces.ExecutionID, assets BootAssets) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if err := validateExecutionID(id); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidExecutionID, err)
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	rec, ok := r.instances[id]
	if !ok {
		return fmt.Errorf("%w: %s", ErrInstanceNotFound, id)
	}
	if rec.info.State != StateCreated {
		return fmt.Errorf("%w: cannot configure from state %s", ErrInvalidTransition, rec.info.State)
	}

	return r.configureLocked(rec, assets)
}

func (r *FirecrackerRuntime) configureLocked(rec *instanceRecord, assets BootAssets) error {
	if assets.KernelPath == "" {
		assets.KernelPath = r.cfg.KernelPath
	}
	if assets.RootfsPath == "" {
		assets.RootfsPath = r.cfg.RootfsPath
	}
	if assets.KernelArgs == "" {
		assets.KernelArgs = r.cfg.KernelArgs
	}

	kChk := checkAssetFile("kernel_image", assets.KernelPath, 0)
	if kChk.Status == "fail" {
		return fmt.Errorf("%w: %s", ErrPrerequisitesNotMet, kChk.Detail)
	}
	maxDiskBytes := int64(r.cfg.MaxDiskMB) * 1024 * 1024
	rChk := checkAssetFile("base_rootfs", assets.RootfsPath, maxDiskBytes)
	if rChk.Status == "fail" {
		return fmt.Errorf("%w: %s", ErrPrerequisitesNotMet, rChk.Detail)
	}

	overlayPath, err := prepareDisposableRootfs(&rec.ws, assets.RootfsPath, r.cfg.MaxDiskMB)
	if err != nil {
		rec.info.State = StateFailed
		rec.info.ExitError = err.Error()
		return err
	}

	rec.info.Assets = assets
	rec.info.OverlayRootfsPath = overlayPath
	rec.info.State = StateConfigured

	r.log.Info("sandbox_instance_configured",
		slog.String("execution_id", string(rec.info.ExecutionID)),
		slog.String("overlay_rootfs", overlayPath),
	)
	return nil
}

// Start launches the supervised Firecracker process, configures the VM over the Unix socket,
// and starts guest execution.
func (r *FirecrackerRuntime) Start(ctx context.Context, id interfaces.ExecutionID) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := validateExecutionID(id); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidExecutionID, err)
	}

	prereqs := r.CheckPrerequisites(ctx)
	if !prereqs.Ready {
		return fmt.Errorf("%w: %s", ErrPrerequisitesNotMet, summarizeFailedPrereqs(prereqs))
	}

	r.mu.Lock()
	rec, ok := r.instances[id]
	if !ok {
		r.mu.Unlock()
		return fmt.Errorf("%w: %s", ErrInstanceNotFound, id)
	}

	if rec.info.State == StateCreated {
		if err := r.configureLocked(rec, BootAssets{}); err != nil {
			r.mu.Unlock()
			return err
		}
	}
	if rec.info.State != StateConfigured {
		state := rec.info.State
		r.mu.Unlock()
		return fmt.Errorf("%w: cannot start from state %s", ErrInvalidTransition, state)
	}

	if err := removeStaleSocket(rec.ws.Dir, id, rec.ws.SocketPath); err != nil {
		rec.info.State = StateFailed
		rec.info.ExitError = err.Error()
		r.mu.Unlock()
		return err
	}

	rec.info.State = StateStarting
	spec := r.buildProcessSpec(rec)
	wsDir := rec.ws.Dir
	sockPath := rec.ws.SocketPath
	resources := rec.info.Resources
	assets := rec.info.Assets
	r.mu.Unlock()

	startCtx, cancel := context.WithTimeout(ctx, r.cfg.StartupTimeout)
	defer cancel()

	proc, err := r.runner.Start(startCtx, spec)
	if err != nil {
		r.markFailed(id, err)
		return err
	}

	waiter := newProcessWaiter(proc)

	if err := waitForSocket(startCtx, sockPath, waiter); err != nil {
		_ = proc.KillGroup()
		<-waiter.done
		_ = removeStaleSocket(wsDir, id, sockPath)
		r.markFailed(id, err)
		return err
	}

	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = proc.KillGroup()
		<-waiter.done
		r.markFailed(id, fmt.Errorf("restrict socket permissions: %w", err))
		return err
	}

	apiClient, err := NewAPIClient(sockPath, r.cfg.APITimeout)
	if err != nil {
		_ = proc.KillGroup()
		<-waiter.done
		r.markFailed(id, err)
		return err
	}

	if err := configureAndBootVM(startCtx, apiClient, resources, assets, wsDir, rec.ws.OverlayRootfsPath); err != nil {
		_ = proc.KillGroup()
		<-waiter.done
		r.markFailed(id, err)
		return err
	}

	now := time.Now().UTC()
	r.mu.Lock()
	if rec, exists := r.instances[id]; exists {
		rec.proc = proc
		rec.waiter = waiter
		rec.info.PID = proc.PID()
		rec.info.StartedAt = &now
		rec.info.State = StateRunning
	}
	r.mu.Unlock()

	go r.watchUnexpectedExit(id, waiter)

	r.log.Info("sandbox_instance_running",
		slog.String("execution_id", string(id)),
		slog.Int("pid", proc.PID()),
	)
	return nil
}

// Inspect returns the current InstanceInfo for id.
func (r *FirecrackerRuntime) Inspect(ctx context.Context, id interfaces.ExecutionID) (InstanceInfo, error) {
	if ctx != nil && ctx.Err() != nil {
		return InstanceInfo{}, ctx.Err()
	}
	if err := validateExecutionID(id); err != nil {
		return InstanceInfo{}, fmt.Errorf("%w: %v", ErrInvalidExecutionID, err)
	}

	r.mu.RLock()
	defer r.mu.RUnlock()

	rec, ok := r.instances[id]
	if !ok {
		return InstanceInfo{}, fmt.Errorf("%w: %s", ErrInstanceNotFound, id)
	}
	return rec.info, nil
}

// Stop gracefully stops a running microVM, falling back to SIGTERM/SIGKILL on timeout.
func (r *FirecrackerRuntime) Stop(ctx context.Context, id interfaces.ExecutionID) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := validateExecutionID(id); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidExecutionID, err)
	}

	r.mu.Lock()
	rec, ok := r.instances[id]
	if !ok {
		r.mu.Unlock()
		return fmt.Errorf("%w: %s", ErrInstanceNotFound, id)
	}
	switch rec.info.State {
	case StateStopped, StateDestroyed:
		r.mu.Unlock()
		return nil
	case StateCreated, StateConfigured, StateFailed:
		now := time.Now().UTC()
		rec.info.State = StateStopped
		rec.info.StoppedAt = &now
		r.mu.Unlock()
		return nil
	case StateRunning, StateStarting, StateStopping:
	}

	rec.info.State = StateStopping
	proc := rec.proc
	waiter := rec.waiter
	sockPath := rec.ws.SocketPath
	r.mu.Unlock()

	if proc == nil || waiter == nil {
		r.markStopped(id)
		return nil
	}

	stopCtx, cancel := context.WithTimeout(ctx, r.cfg.ShutdownTimeout)
	defer cancel()

	// Attempt graceful guest shutdown via Firecracker API, then SIGTERM.
	if apiClient, err := NewAPIClient(sockPath, r.cfg.APITimeout); err == nil {
		_ = apiClient.SendAction(stopCtx, "SendCtrlAltDel")
	}
	_ = proc.Signal(syscall.SIGTERM)

	select {
	case <-waiter.done:
		r.markStopped(id)
		return nil
	case <-stopCtx.Done():
		r.log.Warn("sandbox_graceful_stop_timeout_forcing_kill",
			slog.String("execution_id", string(id)),
			slog.Int("pid", proc.PID()),
		)
		_ = proc.KillGroup()
		<-waiter.done
		r.markStopped(id)
		return nil
	}
}

// ForceStop immediately terminates the microVM process group.
func (r *FirecrackerRuntime) ForceStop(ctx context.Context, id interfaces.ExecutionID) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if err := validateExecutionID(id); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidExecutionID, err)
	}

	r.mu.Lock()
	rec, ok := r.instances[id]
	if !ok {
		r.mu.Unlock()
		return fmt.Errorf("%w: %s", ErrInstanceNotFound, id)
	}
	if rec.info.State == StateStopped || rec.info.State == StateDestroyed {
		r.mu.Unlock()
		return nil
	}
	rec.info.State = StateStopping
	proc := rec.proc
	waiter := rec.waiter
	r.mu.Unlock()

	if proc != nil {
		_ = proc.KillGroup()
		if waiter != nil {
			<-waiter.done
		}
	}
	r.markStopped(id)
	return nil
}

// Destroy stops the microVM if needed and removes only resources owned by id.
func (r *FirecrackerRuntime) Destroy(ctx context.Context, id interfaces.ExecutionID) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := validateExecutionID(id); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidExecutionID, err)
	}

	r.mu.RLock()
	rec, ok := r.instances[id]
	if !ok {
		r.mu.RUnlock()
		return nil // idempotent
	}
	state := rec.info.State
	wsDir := rec.ws.Dir
	r.mu.RUnlock()

	if state == StateRunning || state == StateStarting || state == StateStopping {
		if err := r.ForceStop(ctx, id); err != nil {
			return err
		}
	}

	if err := cleanupOwnedWorkspace(wsDir, id); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}

	r.mu.Lock()
	if cur, exists := r.instances[id]; exists {
		cur.info.State = StateDestroyed
		delete(r.instances, id)
	}
	r.mu.Unlock()

	r.log.Info("sandbox_instance_destroyed", slog.String("execution_id", string(id)))
	return nil
}

func (r *FirecrackerRuntime) buildProcessSpec(rec *instanceRecord) ProcessSpec {
	if r.cfg.RequireJailer {
		return ProcessSpec{
			Binary:  r.cfg.JailerBin,
			Args:    BuildJailerArgs(r.cfg, rec.info.ExecutionID, rec.ws.Dir, "api.sock"),
			WorkDir: rec.ws.Dir,
		}
	}
	return ProcessSpec{
		Binary:  r.cfg.FirecrackerBin,
		Args:    BuildFirecrackerArgs(rec.info.ExecutionID, rec.ws.SocketPath),
		WorkDir: rec.ws.Dir,
	}
}

func configureAndBootVM(
	ctx context.Context,
	client *APIClient,
	res ResourceLimits,
	assets BootAssets,
	wsDir string,
	overlayRootfsPath string,
) error {
	_ = wsDir
	if err := client.PutMachineConfig(ctx, res.VCPUs, res.MemoryMB, res.DisableSMT); err != nil {
		return err
	}
	if err := client.PutBootSource(ctx, assets.KernelPath, assets.KernelArgs); err != nil {
		return err
	}
	if err := client.PutDrive(ctx, "rootfs", overlayRootfsPath, true, false); err != nil {
		return err
	}
	return client.SendAction(ctx, "InstanceStart")
}

func waitForSocket(ctx context.Context, socketPath string, waiter *processWaiter) error {
	ticker := time.NewTicker(socketPollInterval)
	defer ticker.Stop()

	for {
		info, err := os.Lstat(socketPath)
		if err == nil {
			if info.Mode()&os.ModeSymlink != 0 || info.Mode()&os.ModeSocket == 0 {
				return fmt.Errorf("%w: %q is not a regular Unix socket", ErrInvalidSocketPath, socketPath)
			}
			return nil
		}

		select {
		case <-waiter.done:
			if waiter.err != nil {
				return fmt.Errorf("firecracker exited before socket ready: %w", waiter.err)
			}
			return errors.New("firecracker exited before socket ready")
		case <-ctx.Done():
			return fmt.Errorf("timed out waiting for firecracker socket %q: %w", socketPath, ctx.Err())
		case <-ticker.C:
		}
	}
}

func (r *FirecrackerRuntime) watchUnexpectedExit(id interfaces.ExecutionID, waiter *processWaiter) {
	<-waiter.done
	err := waiter.err

	now := time.Now().UTC()
	r.mu.Lock()
	defer r.mu.Unlock()

	rec, exists := r.instances[id]
	if !exists {
		return
	}
	if rec.info.State == StateRunning {
		rec.info.State = StateFailed
		rec.info.StoppedAt = &now
		if err != nil {
			rec.info.ExitError = err.Error()
		} else {
			rec.info.ExitError = "unexpected process exit"
		}
		r.log.Error("sandbox_instance_exited_unexpectedly",
			slog.String("execution_id", string(id)),
			slog.String("error", rec.info.ExitError),
		)
	}
}

func (r *FirecrackerRuntime) markFailed(id interfaces.ExecutionID, err error) {
	now := time.Now().UTC()
	r.mu.Lock()
	defer r.mu.Unlock()
	if rec, ok := r.instances[id]; ok {
		rec.info.State = StateFailed
		rec.info.StoppedAt = &now
		if err != nil {
			rec.info.ExitError = err.Error()
		}
	}
}

func (r *FirecrackerRuntime) markStopped(id interfaces.ExecutionID) {
	now := time.Now().UTC()
	r.mu.Lock()
	defer r.mu.Unlock()
	if rec, ok := r.instances[id]; ok {
		rec.info.State = StateStopped
		rec.info.StoppedAt = &now
		rec.proc = nil
	}
}

func summarizeFailedPrereqs(rep PrerequisiteReport) string {
	for _, c := range rep.Checks {
		if c.Required && c.Status == "fail" {
			return fmt.Sprintf("%s: %s", c.Name, c.Detail)
		}
	}
	return "unknown prerequisite failure"
}
