package execution

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/cases"
	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/evidence"
	"github.com/GAURAVVV30/Mantis/internal/ingest"
	"github.com/GAURAVVV30/Mantis/internal/interfaces"
	"github.com/GAURAVVV30/Mantis/internal/logger"
	"github.com/GAURAVVV30/Mantis/internal/network"
	"github.com/GAURAVVV30/Mantis/internal/sandbox"
)

type mockSandbox struct {
	mu          sync.Mutex
	ready       bool
	instances   map[interfaces.ExecutionID]sandbox.InstanceInfo
	startErr    error
	destroyErr  error
	forceCalled bool
	destroyed   []interfaces.ExecutionID
	autoStop    bool
}

func newMockSandbox() *mockSandbox {
	return &mockSandbox{
		ready:     true,
		instances: make(map[interfaces.ExecutionID]sandbox.InstanceInfo),
		autoStop:  true,
	}
}

func (m *mockSandbox) Create(ctx context.Context, cfg interfaces.SandboxConfig) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.instances[cfg.ExecutionID] = sandbox.InstanceInfo{
		ExecutionID: cfg.ExecutionID,
		Runtime:     "firecracker",
		State:       sandbox.StateCreated,
		CreatedAt:   time.Now().UTC(),
	}
	return nil
}

func (m *mockSandbox) Configure(ctx context.Context, id interfaces.ExecutionID, assets sandbox.BootAssets) error {
	return nil
}

func (m *mockSandbox) Start(ctx context.Context, id interfaces.ExecutionID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.startErr != nil {
		return m.startErr
	}
	inf := m.instances[id]
	if m.autoStop {
		inf.State = sandbox.StateStopped
	} else {
		inf.State = sandbox.StateRunning
	}
	m.instances[id] = inf
	return nil
}

func (m *mockSandbox) Inspect(ctx context.Context, id interfaces.ExecutionID) (sandbox.InstanceInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	inf, ok := m.instances[id]
	if !ok {
		return sandbox.InstanceInfo{}, sandbox.ErrInstanceNotFound
	}
	return inf, nil
}

func (m *mockSandbox) Stop(ctx context.Context, id interfaces.ExecutionID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if inf, ok := m.instances[id]; ok {
		inf.State = sandbox.StateStopped
		m.instances[id] = inf
	}
	return nil
}

func (m *mockSandbox) ForceStop(ctx context.Context, id interfaces.ExecutionID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.forceCalled = true
	if inf, ok := m.instances[id]; ok {
		inf.State = sandbox.StateStopped
		m.instances[id] = inf
	}
	return nil
}

func (m *mockSandbox) Destroy(ctx context.Context, id interfaces.ExecutionID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.destroyed = append(m.destroyed, id)
	if m.destroyErr != nil {
		return m.destroyErr
	}
	delete(m.instances, id)
	return nil
}

func (m *mockSandbox) CheckPrerequisites(ctx context.Context) sandbox.PrerequisiteReport {
	return sandbox.PrerequisiteReport{Runtime: "firecracker", Ready: m.ready}
}

func (m *mockSandbox) Status(ctx context.Context) sandbox.RuntimeStatus {
	return sandbox.RuntimeStatus{Runtime: "firecracker", Ready: m.ready}
}

type mockNetwork struct {
	mu          sync.Mutex
	ready       bool
	verifyErr   error
	teardownErr error
	torndown    []interfaces.ExecutionID
}

func newMockNetwork() *mockNetwork {
	return &mockNetwork{ready: true}
}

func (m *mockNetwork) Provision(ctx context.Context, id interfaces.ExecutionID) error { return nil }
func (m *mockNetwork) VerifyIsolation(ctx context.Context, id interfaces.ExecutionID) error {
	return m.verifyErr
}
func (m *mockNetwork) Teardown(ctx context.Context, id interfaces.ExecutionID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.torndown = append(m.torndown, id)
	return m.teardownErr
}
func (m *mockNetwork) Inspect(ctx context.Context, id interfaces.ExecutionID) (network.InstanceNetwork, error) {
	return network.InstanceNetwork{ExecutionID: id, State: network.StateVerified}, nil
}
func (m *mockNetwork) VerifyReport(ctx context.Context, id interfaces.ExecutionID) (network.IsolationReport, error) {
	return network.IsolationReport{ExecutionID: id, Verified: m.verifyErr == nil}, nil
}
func (m *mockNetwork) CheckPrerequisites(ctx context.Context) network.PrerequisiteReport {
	return network.PrerequisiteReport{Backend: "nftables", Ready: m.ready}
}
func (m *mockNetwork) Status(ctx context.Context) network.NetworkStatus {
	return network.NetworkStatus{Backend: "nftables", Ready: m.ready}
}

func setupExecutionHarness(t *testing.T) (config.Config, *cases.Manager, *evidence.Store, *mockSandbox, *mockNetwork, interfaces.CaseID, interfaces.EvidenceID) {
	t.Helper()
	root := t.TempDir()
	cfg := config.Default()
	cfg.Storage.DataDir = filepath.Join(root, "data")
	cfg.Storage.TempDir = filepath.Join(root, "tmp")
	cfg.Storage.SamplesDir = filepath.Join(root, "data", "samples")
	cfg.Storage.CasesDir = filepath.Join(root, "data", "cases")
	cfg.Storage.EvidenceDir = filepath.Join(root, "data", "evidence")
	cfg.Storage.RuntimeDir = filepath.Join(root, "data", "runtime")
	cfg.Storage.NetworkDir = filepath.Join(root, "data", "network")
	cfg.Storage.ExecutionDir = filepath.Join(root, "data", "executions")
	cfg.Execution.DefaultTimeout = 2 * time.Second
	cfg.Execution.MaxTimeout = 10 * time.Second

	log, _ := logger.New(cfg.Logging, io.Discard)
	ingSvc, err := ingest.NewService(cfg, log)
	if err != nil {
		t.Fatalf("ingest.NewService() failed: %v", err)
	}

	fixture := filepath.Join(root, "benign.bin")
	if err := os.WriteFile(fixture, []byte("\x7fELF-stage6-benign-fixture"), 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	ingRes, err := ingSvc.IngestFile(context.Background(), fixture)
	if err != nil {
		t.Fatalf("IngestFile() failed: %v", err)
	}

	return cfg, ingSvc.Cases(), ingSvc.Evidence(), newMockSandbox(), newMockNetwork(), ingRes.Case.ID, ingRes.EvidenceID
}

func TestStateTransitions(t *testing.T) {
	if !ValidTransition(StateCreated, StateValidating) {
		t.Error("expected CREATED -> VALIDATING to be valid")
	}
	if ValidTransition(StateCompleted, StateFailed) {
		t.Error("terminal COMPLETED must not transition")
	}
	if ValidTransition(StateCreated, StateRunning) {
		t.Error("CREATED -> RUNNING must not be allowed directly")
	}
}

func TestControlledExecutionSuccessAndProvenance(t *testing.T) {
	cfg, caseMgr, evStore, sb, nw, caseID, evID := setupExecutionHarness(t)
	log, _ := logger.New(cfg.Logging, io.Discard)

	ctrl, err := NewController(cfg, log, caseMgr, evStore, sb, nw)
	if err != nil {
		t.Fatalf("NewController() failed: %v", err)
	}

	job, err := ctrl.RunJob(context.Background(), Request{
		CaseID:     caseID,
		EvidenceID: evID,
		Actor:      "analyst",
	})
	if err != nil {
		t.Fatalf("RunJob() failed: %v", err)
	}
	if job.State != StateCompleted {
		t.Fatalf("State = %s, want COMPLETED (error=%q cleanup_error=%q)", job.State, job.Error, job.CleanupError)
	}
	if len(job.CollectedEvidenceIDs) != 1 {
		t.Fatalf("expected 1 collected execution_summary artifact, got %d", len(job.CollectedEvidenceIDs))
	}
	if err := evStore.Verify(context.Background(), job.CollectedEvidenceIDs[0]); err != nil {
		t.Fatalf("Verify(collected summary) failed: %v", err)
	}
	if err := evStore.Verify(context.Background(), evID); err != nil {
		t.Fatalf("original source evidence verification failed: %v", err)
	}
	if job.StagedArtifact == nil {
		t.Fatal("expected StagedArtifact metadata")
	}
	if _, err := os.Stat(job.StagedArtifact.StagedPath); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("expected staged sample %q to be cleaned up", job.StagedArtifact.StagedPath)
	}

	events, err := ctrl.AuditEvents(context.Background(), job.ExecutionID)
	if err != nil {
		t.Fatalf("AuditEvents() failed: %v", err)
	}
	if len(events) < 8 {
		t.Errorf("expected >= 8 audit events, got %d", len(events))
	}
}

func TestPreconditionsFailClosed(t *testing.T) {
	cfg, caseMgr, evStore, sb, nw, caseID, evID := setupExecutionHarness(t)
	log, _ := logger.New(cfg.Logging, io.Discard)

	ctrl, _ := NewController(cfg, log, caseMgr, evStore, sb, nw)

	// Invalid case.
	if _, err := ctrl.StartJob(context.Background(), Request{CaseID: "CASE-missing", EvidenceID: evID}); !errors.Is(err, ErrPreconditionFailed) {
		t.Errorf("missing case err = %v, want ErrPreconditionFailed", err)
	}
	// Missing evidence.
	if _, err := ctrl.StartJob(context.Background(), Request{CaseID: caseID, EvidenceID: "EVD-missing"}); !errors.Is(err, ErrPreconditionFailed) {
		t.Errorf("missing evidence err = %v, want ErrPreconditionFailed", err)
	}
	// Unready network.
	nw.ready = false
	if _, err := ctrl.StartJob(context.Background(), Request{CaseID: caseID, EvidenceID: evID}); !errors.Is(err, ErrPreconditionFailed) {
		t.Errorf("unready network err = %v, want ErrPreconditionFailed", err)
	}
	nw.ready = true
	// Unready sandbox.
	sb.ready = false
	if _, err := ctrl.StartJob(context.Background(), Request{CaseID: caseID, EvidenceID: evID}); !errors.Is(err, ErrPreconditionFailed) {
		t.Errorf("unready sandbox err = %v, want ErrPreconditionFailed", err)
	}
	sb.ready = true
	// Excessive timeout.
	if _, err := ctrl.StartJob(context.Background(), Request{CaseID: caseID, EvidenceID: evID, Timeout: time.Hour}); !errors.Is(err, ErrPreconditionFailed) {
		t.Errorf("excess timeout err = %v, want ErrPreconditionFailed", err)
	}
	// IsolationRequired=false cannot execute.
	noIsoCfg := cfg
	noIsoCfg.Network.IsolationRequired = false
	ctrlNoIso, _ := NewController(noIsoCfg, log, caseMgr, evStore, sb, nw)
	if _, err := ctrlNoIso.StartJob(context.Background(), Request{CaseID: caseID, EvidenceID: evID}); !errors.Is(err, ErrPreconditionFailed) {
		t.Errorf("no-isolation err = %v, want ErrPreconditionFailed", err)
	}
}

func TestTimeoutCancellationCrashAndCleanupFailure(t *testing.T) {
	// 1. Timeout.
	cfg, caseMgr, evStore, sb, nw, caseID, evID := setupExecutionHarness(t)
	sb.autoStop = false
	log, _ := logger.New(cfg.Logging, io.Discard)
	ctrl, _ := NewController(cfg, log, caseMgr, evStore, sb, nw)

	job, err := ctrl.RunJob(context.Background(), Request{CaseID: caseID, EvidenceID: evID, Timeout: 60 * time.Millisecond})
	if err != nil {
		t.Fatalf("RunJob(timeout) failed: %v", err)
	}
	if job.State != StateTimedOut || !sb.forceCalled {
		t.Fatalf("expected TIMED_OUT with ForceStop, got state=%s force=%t", job.State, sb.forceCalled)
	}

	// 2. Cancellation (idempotent).
	sb2 := newMockSandbox()
	sb2.autoStop = false
	ctrl2, _ := NewController(cfg, log, caseMgr, evStore, sb2, newMockNetwork())
	started, err := ctrl2.StartJob(context.Background(), Request{CaseID: caseID, EvidenceID: evID, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("StartJob(cancel) failed: %v", err)
	}
	if err := ctrl2.Cancel(context.Background(), started.ExecutionID); err != nil {
		t.Fatalf("Cancel() failed: %v", err)
	}
	if err := ctrl2.Cancel(context.Background(), started.ExecutionID); err != nil {
		t.Fatalf("second Cancel() failed: %v", err)
	}
	afterCancel, _ := ctrl2.Status(context.Background(), started.ExecutionID)
	if afterCancel.State != StateCancelled {
		t.Fatalf("expected CANCELLED, got %s", afterCancel.State)
	}

	// 3. Sandbox crash during run -> FAILED.
	sb3 := newMockSandbox()
	sb3.autoStop = false
	ctrl3, _ := NewController(cfg, log, caseMgr, evStore, sb3, newMockNetwork(), WithGuestMonitor(func(ctx context.Context, j Job, rt sandbox.Runtime) error {
		return errors.New("sandbox process crashed")
	}))
	crashed, _ := ctrl3.RunJob(context.Background(), Request{CaseID: caseID, EvidenceID: evID})
	if crashed.State != StateFailed {
		t.Fatalf("expected FAILED on crash, got %s", crashed.State)
	}

	// 4. Cleanup failure -> FAILED with CleanupError (never COMPLETED).
	nwErr := newMockNetwork()
	nwErr.teardownErr = errors.New("netns busy")
	ctrl4, _ := NewController(cfg, log, caseMgr, evStore, newMockSandbox(), nwErr)
	cleanFail, _ := ctrl4.RunJob(context.Background(), Request{CaseID: caseID, EvidenceID: evID})
	if cleanFail.State != StateFailed || cleanFail.CleanupError == "" {
		t.Fatalf("expected FAILED with CleanupError, got state=%s cleanup_error=%q", cleanFail.State, cleanFail.CleanupError)
	}
}

func TestDuplicateConcurrentExecutionAndStagingLimit(t *testing.T) {
	cfg, caseMgr, evStore, sb, nw, caseID, evID := setupExecutionHarness(t)
	sb.autoStop = false
	log, _ := logger.New(cfg.Logging, io.Discard)
	ctrl, _ := NewController(cfg, log, caseMgr, evStore, sb, nw)

	started, err := ctrl.StartJob(context.Background(), Request{CaseID: caseID, EvidenceID: evID, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("StartJob() failed: %v", err)
	}
	if _, err := ctrl.StartJob(context.Background(), Request{CaseID: caseID, EvidenceID: evID}); !errors.Is(err, ErrDuplicateExecution) {
		t.Errorf("concurrent duplicate err = %v, want ErrDuplicateExecution", err)
	}
	_ = ctrl.Cancel(context.Background(), started.ExecutionID)

	// Staging size limit test.
	smallCfg := cfg
	smallCfg.Execution.MaxStagingBytes = 4
	ctrlSmall, _ := NewController(smallCfg, log, caseMgr, evStore, newMockSandbox(), newMockNetwork())
	if _, err := ctrlSmall.StartJob(context.Background(), Request{CaseID: caseID, EvidenceID: evID}); !errors.Is(err, ErrStagingTooLarge) {
		t.Errorf("expected ErrStagingTooLarge, got %v", err)
	}
}

func TestReconcileInterruptedJobs(t *testing.T) {
	cfg, caseMgr, evStore, sb, nw, caseID, evID := setupExecutionHarness(t)
	log, _ := logger.New(cfg.Logging, io.Discard)

	ctrl1, _ := NewController(cfg, log, caseMgr, evStore, sb, nw)
	now := time.Now().UTC()
	interruptedID := interfaces.ExecutionID("exec-20261205-deadbeef1234")
	_, err := ctrl1.store.CreateJob(Job{
		ExecutionID:      interruptedID,
		CaseID:           caseID,
		SourceEvidenceID: evID,
		State:            StateRunning,
		CreatedAt:        now,
		UpdatedAt:        now,
	})
	if err != nil {
		t.Fatalf("CreateJob() failed: %v", err)
	}

	// Simulate controller restart with a new Controller instance calling Reconcile.
	ctrl2, _ := NewController(cfg, log, caseMgr, evStore, sb, nw)
	count, err := ctrl2.Reconcile(context.Background())
	if err != nil {
		t.Fatalf("Reconcile() failed: %v", err)
	}
	if count != 1 {
		t.Fatalf("reconciled count = %d, want 1", count)
	}
	recovered, _ := ctrl2.Status(context.Background(), interruptedID)
	if recovered.State != StateFailed {
		t.Errorf("recovered state = %s, want FAILED", recovered.State)
	}
	var unused bytes.Buffer
	_ = unused
}
