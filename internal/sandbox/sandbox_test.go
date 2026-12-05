package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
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

type fakeProcessHandle struct {
	pid      int
	done     chan struct{}
	waitErr  error
	mu       sync.Mutex
	signals  []os.Signal
	killed   bool
	onKill   func()
	onSignal func(os.Signal)
}

func newFakeProcessHandle(pid int) *fakeProcessHandle {
	return &fakeProcessHandle{
		pid:  pid,
		done: make(chan struct{}),
	}
}

func (f *fakeProcessHandle) finish(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	select {
	case <-f.done:
		return
	default:
		f.waitErr = err
		close(f.done)
	}
}

func (f *fakeProcessHandle) PID() int { return f.pid }
func (f *fakeProcessHandle) Wait() error {
	<-f.done
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.waitErr
}
func (f *fakeProcessHandle) Signal(sig os.Signal) error {
	f.mu.Lock()
	f.signals = append(f.signals, sig)
	cb := f.onSignal
	f.mu.Unlock()
	if cb != nil {
		cb(sig)
	}
	return nil
}
func (f *fakeProcessHandle) KillGroup() error {
	f.mu.Lock()
	f.killed = true
	cb := f.onKill
	f.mu.Unlock()
	if cb != nil {
		cb()
	}
	f.finish(errors.New("killed"))
	return nil
}

type fakeRunner struct {
	startFn func(ctx context.Context, spec ProcessSpec) (ProcessHandle, error)
}

func (r fakeRunner) Start(ctx context.Context, spec ProcessSpec) (ProcessHandle, error) {
	return r.startFn(ctx, spec)
}

func setupSandboxTestEnv(t *testing.T) (config.Config, string, string, string) {
	t.Helper()
	// Keep temp root short so Unix socket path stays well below 107 bytes.
	root, err := os.MkdirTemp("/tmp", "mantis-sb-")
	if err != nil {
		t.Fatalf("mkdtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })

	kvm := filepath.Join(root, "kvm")
	// Fake char device check isn't satisfied by regular file, so for unit tests of lifecycle
	// we can test CheckHostPrerequisites separately and use real /dev/kvm if available OR
	// test with a mockable prereq/fake binary. Wait: let's check if /dev/kvm is RW on this host!
	_ = kvm

	fcBin := filepath.Join(root, "firecracker")
	if err := os.WriteFile(fcBin, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatalf("write fake firecracker: %v", err)
	}
	kernel := filepath.Join(root, "vmlinux")
	if err := os.WriteFile(kernel, []byte("benign-dummy-kernel"), 0o444); err != nil {
		t.Fatalf("write dummy kernel: %v", err)
	}
	rootfs := filepath.Join(root, "rootfs.ext4")
	if err := os.WriteFile(rootfs, []byte("benign-dummy-rootfs"), 0o444); err != nil {
		t.Fatalf("write dummy rootfs: %v", err)
	}

	cfg := config.Default()
	cfg.Storage.RuntimeDir = filepath.Join(root, "rt")
	cfg.Sandbox.FirecrackerBin = fcBin
	cfg.Sandbox.KernelPath = kernel
	cfg.Sandbox.RootfsPath = rootfs
	cfg.Sandbox.StartupTimeout = 2 * time.Second
	cfg.Sandbox.ShutdownTimeout = 500 * time.Millisecond
	cfg.Sandbox.APITimeout = 1 * time.Second
	return cfg, root, kernel, rootfs
}

func requireHostKVMOrSkip(t *testing.T) {
	t.Helper()
	chk := checkKVMDevice(defaultKVMDevicePath)
	if chk.Status != "pass" {
		t.Skipf("skipping test requiring %s: %s", defaultKVMDevicePath, chk.Detail)
	}
}

func startMockFirecrackerServer(t *testing.T, sockPath string, failPath string) (func(), *[]string) {
	t.Helper()
	var mu sync.Mutex
	var calls []string

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix %s: %v", sockPath, err)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		t.Fatalf("chmod socket: %v", err)
	}

	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			calls = append(calls, r.Method+" "+r.URL.Path)
			mu.Unlock()

			if failPath != "" && r.URL.Path == failPath {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"fault_message":"injected api failure"}`))
				return
			}
			w.WriteHeader(http.StatusNoContent)
		}),
	}
	go func() { _ = srv.Serve(ln) }()

	return func() {
		_ = srv.Close()
		_ = ln.Close()
	}, &calls
}

func TestPrerequisitesAndKVMUnavailable(t *testing.T) {
	cfg, root, _, _ := setupSandboxTestEnv(t)

	// Unavailable KVM fails closed.
	rep := CheckHostPrerequisites(context.Background(), cfg.Sandbox, cfg.Storage.RuntimeDir, filepath.Join(root, "missing-kvm"))
	if rep.Ready {
		t.Fatal("expected Ready=false when KVM device is missing")
	}

	// Regular file pretending to be /dev/kvm is rejected.
	fakeKVM := filepath.Join(root, "fake-kvm")
	_ = os.WriteFile(fakeKVM, []byte("not-a-char-dev"), 0o600)
	rep2 := CheckHostPrerequisites(context.Background(), cfg.Sandbox, cfg.Storage.RuntimeDir, fakeKVM)
	if rep2.Ready {
		t.Fatal("expected Ready=false when KVM path is not a character device")
	}

	// Missing firecracker binary fails closed.
	cfg.Sandbox.FirecrackerBin = filepath.Join(root, "no-such-fc")
	rep3 := CheckHostPrerequisites(context.Background(), cfg.Sandbox, cfg.Storage.RuntimeDir, defaultKVMDevicePath)
	if rep3.Ready {
		t.Fatal("expected Ready=false when firecracker binary is missing")
	}
}

func TestLifecycleTransitionsAndResourceValidation(t *testing.T) {
	requireHostKVMOrSkip(t)
	cfg, _, _, rootfs := setupSandboxTestEnv(t)
	log, _ := logger.New(cfg.Logging, io.Discard)

	rt, err := NewFirecrackerRuntime(cfg, log)
	if err != nil {
		t.Fatalf("NewFirecrackerRuntime() failed: %v", err)
	}

	// Reject invalid ExecutionID.
	if err := rt.Create(context.Background(), interfaces.SandboxConfig{ExecutionID: "../bad"}); !errors.Is(err, ErrInvalidExecutionID) {
		t.Errorf("invalid ExecutionID err = %v, want ErrInvalidExecutionID", err)
	}

	// Reject CPU/memory exceeding max limits.
	if err := rt.Create(context.Background(), interfaces.SandboxConfig{ExecutionID: "exec-1", VCPUs: 99}); !errors.Is(err, ErrResourceLimitExceeded) {
		t.Errorf("excess vcpu err = %v, want ErrResourceLimitExceeded", err)
	}
	if err := rt.Create(context.Background(), interfaces.SandboxConfig{ExecutionID: "exec-1", MemoryMB: 99999}); !errors.Is(err, ErrResourceLimitExceeded) {
		t.Errorf("excess mem err = %v, want ErrResourceLimitExceeded", err)
	}

	// Create -> Configure -> verify base rootfs untouched -> Destroy.
	id := interfaces.ExecutionID("exec-valid-1")
	if err := rt.Create(context.Background(), interfaces.SandboxConfig{ExecutionID: id, VCPUs: 1, MemoryMB: 128}); err != nil {
		t.Fatalf("Create() failed: %v", err)
	}
	if err := rt.Configure(context.Background(), id, BootAssets{}); err != nil {
		t.Fatalf("Configure() failed: %v", err)
	}
	// Configuring twice is an invalid transition.
	if err := rt.Configure(context.Background(), id, BootAssets{}); !errors.Is(err, ErrInvalidTransition) {
		t.Errorf("second Configure err = %v, want ErrInvalidTransition", err)
	}

	info, err := rt.Inspect(context.Background(), id)
	if err != nil {
		t.Fatalf("Inspect() failed: %v", err)
	}
	if info.State != StateConfigured || info.OverlayRootfsPath == "" {
		t.Fatalf("unexpected info: %+v", info)
	}
	baseBytes, _ := os.ReadFile(rootfs)
	if string(baseBytes) != "benign-dummy-rootfs" {
		t.Fatal("base rootfs was modified")
	}

	if err := rt.Destroy(context.Background(), id); err != nil {
		t.Fatalf("Destroy() failed: %v", err)
	}
	if _, err := os.Stat(info.WorkspaceDir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("expected workspace %q to be removed after Destroy", info.WorkspaceDir)
	}
	// Idempotent Destroy.
	if err := rt.Destroy(context.Background(), id); err != nil {
		t.Errorf("second Destroy() failed: %v", err)
	}
}

func TestFirecrackerMockStartGracefulStopAndUnexpectedExit(t *testing.T) {
	requireHostKVMOrSkip(t)
	cfg, _, _, _ := setupSandboxTestEnv(t)
	log, _ := logger.New(cfg.Logging, io.Discard)

	var srvStop func()
	var proc *fakeProcessHandle
	runner := fakeRunner{
		startFn: func(ctx context.Context, spec ProcessSpec) (ProcessHandle, error) {
			proc = newFakeProcessHandle(4242)
			proc.onSignal = func(sig os.Signal) {
				// Simulate graceful exit on SIGTERM.
				proc.finish(nil)
			}
			sockPath := filepath.Join(spec.WorkDir, "api.sock")
			srvStop, _ = startMockFirecrackerServer(t, sockPath, "")
			return proc, nil
		},
	}

	rt, err := NewFirecrackerRuntime(cfg, log, WithProcessRunner(runner))
	if err != nil {
		t.Fatalf("NewFirecrackerRuntime() failed: %v", err)
	}

	id := interfaces.ExecutionID("exec-mock-1")
	if err := rt.Create(context.Background(), interfaces.SandboxConfig{ExecutionID: id}); err != nil {
		t.Fatalf("Create() failed: %v", err)
	}
	t.Cleanup(func() {
		if srvStop != nil {
			srvStop()
		}
		_ = rt.Destroy(context.Background(), id)
	})

	if err := rt.Start(context.Background(), id); err != nil {
		t.Fatalf("Start() failed: %v", err)
	}

	st := rt.Status(context.Background())
	if st.ActiveInstances != 1 || !st.Ready {
		t.Fatalf("unexpected Status: %+v", st)
	}

	if err := rt.Stop(context.Background(), id); err != nil {
		t.Fatalf("Stop() failed: %v", err)
	}
	srvStop()

	info, err := rt.Inspect(context.Background(), id)
	if err != nil {
		t.Fatalf("Inspect() failed: %v", err)
	}
	if info.State != StateStopped {
		t.Errorf("State = %s, want stopped", info.State)
	}
	if err := rt.Destroy(context.Background(), id); err != nil {
		t.Fatalf("Destroy() failed: %v", err)
	}

	// Test unexpected exit transitions Running -> Failed.
	var srvStop2 func()
	var proc2 *fakeProcessHandle
	runner2 := fakeRunner{
		startFn: func(ctx context.Context, spec ProcessSpec) (ProcessHandle, error) {
			proc2 = newFakeProcessHandle(5252)
			sockPath := filepath.Join(spec.WorkDir, "api.sock")
			srvStop2, _ = startMockFirecrackerServer(t, sockPath, "")
			return proc2, nil
		},
	}
	rt2, _ := NewFirecrackerRuntime(cfg, log, WithProcessRunner(runner2))
	id2 := interfaces.ExecutionID("exec-crash-1")
	_ = rt2.Create(context.Background(), interfaces.SandboxConfig{ExecutionID: id2})
	if err := rt2.Start(context.Background(), id2); err != nil {
		t.Fatalf("Start(2) failed: %v", err)
	}
	proc2.finish(errors.New("segfault"))
	srvStop2()

	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		inf, _ := rt2.Inspect(context.Background(), id2)
		if inf.State == StateFailed {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	inf, _ := rt2.Inspect(context.Background(), id2)
	if inf.State != StateFailed {
		t.Fatalf("expected StateFailed after unexpected exit, got %s", inf.State)
	}
	_ = rt2.Destroy(context.Background(), id2)
}

func TestForcedStopTimeoutAndPartialStartupCleanup(t *testing.T) {
	requireHostKVMOrSkip(t)
	cfg, _, _, _ := setupSandboxTestEnv(t)
	cfg.Sandbox.ShutdownTimeout = 80 * time.Millisecond
	log, _ := logger.New(cfg.Logging, io.Discard)

	// 1. Unresponsive process triggers forced KillGroup on Stop timeout.
	var srvStop func()
	var proc *fakeProcessHandle
	runner := fakeRunner{
		startFn: func(ctx context.Context, spec ProcessSpec) (ProcessHandle, error) {
			proc = newFakeProcessHandle(6262) // ignores Signal(SIGTERM)
			sockPath := filepath.Join(spec.WorkDir, "api.sock")
			srvStop, _ = startMockFirecrackerServer(t, sockPath, "")
			return proc, nil
		},
	}
	rt, _ := NewFirecrackerRuntime(cfg, log, WithProcessRunner(runner))
	id := interfaces.ExecutionID("exec-timeout-1")
	_ = rt.Create(context.Background(), interfaces.SandboxConfig{ExecutionID: id})
	if err := rt.Start(context.Background(), id); err != nil {
		t.Fatalf("Start() failed: %v", err)
	}
	if err := rt.Stop(context.Background(), id); err != nil {
		t.Fatalf("Stop() failed: %v", err)
	}
	srvStop()
	if !proc.killed {
		t.Error("expected KillGroup() to be called after ShutdownTimeout")
	}
	_ = rt.Destroy(context.Background(), id)

	// 2. Partial startup API error kills process, marks StateFailed, and Destroy cleans up.
	var srvStopErr func()
	var procErr *fakeProcessHandle
	runnerErr := fakeRunner{
		startFn: func(ctx context.Context, spec ProcessSpec) (ProcessHandle, error) {
			procErr = newFakeProcessHandle(7272)
			sockPath := filepath.Join(spec.WorkDir, "api.sock")
			srvStopErr, _ = startMockFirecrackerServer(t, sockPath, "/boot-source")
			return procErr, nil
		},
	}
	rtErr, _ := NewFirecrackerRuntime(cfg, log, WithProcessRunner(runnerErr))
	idErr := interfaces.ExecutionID("exec-partial-1")
	_ = rtErr.Create(context.Background(), interfaces.SandboxConfig{ExecutionID: idErr})
	if err := rtErr.Start(context.Background(), idErr); err == nil {
		t.Fatal("expected Start() error when /boot-source fails")
	}
	srvStopErr()
	if !procErr.killed {
		t.Error("expected process KillGroup() on partial startup failure")
	}
	info, _ := rtErr.Inspect(context.Background(), idErr)
	if info.State != StateFailed {
		t.Errorf("State = %s, want failed", info.State)
	}
	if err := rtErr.Destroy(context.Background(), idErr); err != nil {
		t.Fatalf("Destroy() failed: %v", err)
	}
}

func TestSocketValidationAndOwnershipChecks(t *testing.T) {
	if err := validateSocketPath(strings.Repeat("a", maxUnixSocketPath+1)); !errors.Is(err, ErrInvalidSocketPath) {
		t.Errorf("overlong socket err = %v, want ErrInvalidSocketPath", err)
	}
	if err := validateSocketPath("/tmp/../bad.sock"); !errors.Is(err, ErrInvalidSocketPath) {
		t.Errorf("traversal socket err = %v, want ErrInvalidSocketPath", err)
	}

	root, err := os.MkdirTemp("/tmp", "mantis-own-")
	if err != nil {
		t.Fatalf("mkdtemp: %v", err)
	}
	defer func() { _ = os.RemoveAll(root) }()

	ws, err := createInstanceWorkspace(root, "owner-a")
	if err != nil {
		t.Fatalf("createInstanceWorkspace() failed: %v", err)
	}

	// Another ExecutionID cannot clean up or remove sockets in owner-a's workspace.
	if err := cleanupOwnedWorkspace(ws.Dir, "owner-b"); !errors.Is(err, ErrOwnershipMismatch) {
		t.Errorf("cross-owner cleanup err = %v, want ErrOwnershipMismatch", err)
	}
	if err := removeStaleSocket(ws.Dir, "owner-b", ws.SocketPath); !errors.Is(err, ErrOwnershipMismatch) {
		t.Errorf("cross-owner socket removal err = %v, want ErrOwnershipMismatch", err)
	}

	// Overly permissive Unix socket is rejected by APIClient.
	ln, err := net.Listen("unix", ws.SocketPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer func() { _ = ln.Close() }()
	_ = os.Chmod(ws.SocketPath, 0o666)

	client, err := NewAPIClient(ws.SocketPath, time.Second)
	if err != nil {
		t.Fatalf("NewAPIClient() failed: %v", err)
	}
	if _, err := client.GetInfo(context.Background()); err == nil || !strings.Contains(err.Error(), "overly permissive") {
		t.Errorf("expected permissive socket error, got %v", err)
	}
}

func TestBuildArgs(t *testing.T) {
	fcArgs := BuildFirecrackerArgs("exec-1", "/tmp/api.sock")
	joined := strings.Join(fcArgs, " ")
	if !strings.Contains(joined, "--api-sock /tmp/api.sock") || !strings.Contains(joined, "--no-seccomp=false") {
		t.Errorf("unexpected firecracker args: %v", fcArgs)
	}

	cfg := config.Default().Sandbox
	cfg.RequireJailer = true
	cfg.JailerUID = 1234
	cfg.JailerGID = 1234
	cfg.CgroupParent = "mantis.slice"
	jArgs := BuildJailerArgs(cfg, "exec-1", "/var/lib/mantis/rt", "api.sock")
	jJoined := strings.Join(jArgs, " ")
	if !strings.Contains(jJoined, "--uid 1234") || !strings.Contains(jJoined, "--parent-cgroup mantis.slice") {
		t.Errorf("unexpected jailer args: %v", jArgs)
	}
	var unused bytes.Buffer
	_ = json.NewEncoder(&unused)
}
