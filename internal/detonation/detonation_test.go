package detonation

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/cases"
	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/evidence"
	"github.com/GAURAVVV30/Mantis/internal/interfaces"
	"github.com/GAURAVVV30/Mantis/internal/network"
	"github.com/GAURAVVV30/Mantis/internal/sample"
	"github.com/GAURAVVV30/Mantis/internal/sandbox"
)

type mockSandbox struct {
	mu         sync.Mutex
	createErr  error
	startErr   error
	stopErr    error
	forceErr   error
	destroyErr error
	created    []interfaces.ExecutionID
	started    []interfaces.ExecutionID
	stopped    []interfaces.ExecutionID
	forceStop  []interfaces.ExecutionID
	destroyed  []interfaces.ExecutionID
}

func (m *mockSandbox) Create(ctx context.Context, cfg interfaces.SandboxConfig) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.createErr != nil {
		return m.createErr
	}
	m.created = append(m.created, cfg.ExecutionID)
	return nil
}

func (m *mockSandbox) Start(ctx context.Context, id interfaces.ExecutionID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.startErr != nil {
		return m.startErr
	}
	m.started = append(m.started, id)
	return nil
}

func (m *mockSandbox) Stop(ctx context.Context, id interfaces.ExecutionID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopErr != nil {
		return m.stopErr
	}
	m.stopped = append(m.stopped, id)
	return nil
}

func (m *mockSandbox) Destroy(ctx context.Context, id interfaces.ExecutionID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.destroyErr != nil {
		return m.destroyErr
	}
	m.destroyed = append(m.destroyed, id)
	return nil
}

func (m *mockSandbox) Configure(ctx context.Context, id interfaces.ExecutionID, assets sandbox.BootAssets) error {
	return nil
}

func (m *mockSandbox) Inspect(ctx context.Context, id interfaces.ExecutionID) (sandbox.InstanceInfo, error) {
	return sandbox.InstanceInfo{}, nil
}

func (m *mockSandbox) ForceStop(ctx context.Context, id interfaces.ExecutionID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.forceErr != nil {
		return m.forceErr
	}
	m.forceStop = append(m.forceStop, id)
	return nil
}

func (m *mockSandbox) CheckPrerequisites(ctx context.Context) sandbox.PrerequisiteReport {
	return sandbox.PrerequisiteReport{Ready: true}
}

func (m *mockSandbox) Status(ctx context.Context) sandbox.RuntimeStatus {
	return sandbox.RuntimeStatus{}
}

type mockNetwork struct {
	mu           sync.Mutex
	provisionErr error
	verifyErr    error
	teardownErr  error
	provisioned  []interfaces.ExecutionID
	verified     []interfaces.ExecutionID
	tornDown     []interfaces.ExecutionID
}

func (m *mockNetwork) Provision(ctx context.Context, id interfaces.ExecutionID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.provisionErr != nil {
		return m.provisionErr
	}
	m.provisioned = append(m.provisioned, id)
	return nil
}

func (m *mockNetwork) VerifyIsolation(ctx context.Context, id interfaces.ExecutionID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.verifyErr != nil {
		return m.verifyErr
	}
	m.verified = append(m.verified, id)
	return nil
}

func (m *mockNetwork) Teardown(ctx context.Context, id interfaces.ExecutionID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.teardownErr != nil {
		return m.teardownErr
	}
	m.tornDown = append(m.tornDown, id)
	return nil
}

func (m *mockNetwork) Inspect(ctx context.Context, id interfaces.ExecutionID) (network.InstanceNetwork, error) {
	return network.InstanceNetwork{}, nil
}

func (m *mockNetwork) VerifyReport(ctx context.Context, id interfaces.ExecutionID) (network.IsolationReport, error) {
	return network.IsolationReport{}, nil
}

func (m *mockNetwork) CheckPrerequisites(ctx context.Context) network.PrerequisiteReport {
	return network.PrerequisiteReport{Ready: true}
}

func (m *mockNetwork) Status(ctx context.Context) network.NetworkStatus {
	return network.NetworkStatus{}
}

type mockLauncher struct {
	fn func(ctx context.Context, req GuestLaunchRequest) (GuestLaunchResult, error)
}

func (m *mockLauncher) LaunchArtifact(ctx context.Context, req GuestLaunchRequest) (GuestLaunchResult, error) {
	return m.fn(ctx, req)
}

func setupDetonationEnv(t *testing.T) (config.Config, *cases.Manager, evidence.Repository, string, string, string) {
	t.Helper()
	root := t.TempDir()
	cfg := config.Default()
	cfg.Storage.DataDir = root
	cfg.Storage.TempDir = filepath.Join(root, "tmp")
	cfg.Storage.SamplesDir = filepath.Join(root, "samples")
	cfg.Storage.CasesDir = filepath.Join(root, "cases")
	cfg.Storage.EvidenceDir = filepath.Join(root, "evidence")
	cfg.Storage.RuntimeDir = filepath.Join(root, "runtime")
	cfg.Storage.NetworkDir = filepath.Join(root, "network")
	cfg.Storage.ExecutionDir = filepath.Join(root, "execution")
	cfg.Storage.TelemetryDir = filepath.Join(root, "telemetry")
	cfg.Storage.ProcessingDir = filepath.Join(root, "processing")
	cfg.Storage.IntelDir = filepath.Join(root, "intel")
	cfg.Storage.AIDir = filepath.Join(root, "ai")
	cfg.Storage.AttackDir = filepath.Join(root, "attack")
	cfg.Storage.RiskDir = filepath.Join(root, "risk")
	cfg.Storage.ReportDir = filepath.Join(root, "reports")
	cfg.Storage.IntakeDir = filepath.Join(root, "intake")
	cfg.Storage.DetonationDir = filepath.Join(root, "detonation")

	caseMgr, err := cases.NewManager(cfg.Storage.CasesDir)
	if err != nil {
		t.Fatalf("cases.NewManager: %v", err)
	}

	payload := []byte("harmless-synthetic-elf-fixture")
	sum := sha256.Sum256(payload)
	sumHex := hex.EncodeToString(sum[:])

	rec, err := caseMgr.RegisterSample(context.Background(), cases.RegisterRequest{
		OriginalFilename: "sample.elf",
		StoredSample: sample.StoredSample{
			SHA256:      sumHex,
			SizeBytes:   int64(len(payload)),
			StoragePath: filepath.Join(cfg.Storage.SamplesDir, sumHex),
			Identification: sample.Identification{
				DetectedType: "elf",
				DetectedMIME: "application/x-executable",
			},
		},
		IngestionSource: "stage20_test",
	})
	if err != nil {
		t.Fatalf("caseMgr.RegisterSample: %v", err)
	}

	evRepo, err := evidence.NewStore(cfg.Storage.EvidenceDir, cfg.Storage.TempDir, cfg.Evidence.MaxEvidenceBytes, cfg.Evidence.RetentionDays, caseMgr)
	if err != nil {
		t.Fatalf("evidence.NewStore: %v", err)
	}

	acq, err := evRepo.Acquire(context.Background(), evidence.AcquireRequest{
		CaseID:           rec.ID,
		Class:            evidence.ClassDerived,
		Type:             "extracted_artifact",
		OriginalFilename: "sample.elf",
		AcquiredAt:       time.Now().UTC(),
		Provenance: evidence.Provenance{
			Source: "stage18:guestextract",
			Method: "extract",
			Actor:  "mantis",
		},
	}, bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("evRepo.Acquire: %v", err)
	}
	return cfg, caseMgr, evRepo, string(rec.ID), string(acq.Record.ID), sumHex
}

func validPolicy(caseID, artifactID, evidenceID string) ExecutionPolicy {
	return ExecutionPolicy{
		PolicyVersion:             "stage20.v1",
		CaseID:                    caseID,
		ArtifactID:                artifactID,
		OriginalArchiveID:         "arch-001",
		EvidenceID:                evidenceID,
		GuestImageID:              "mantis-guest-v1",
		AllowedMode:               ModeObserveOnly,
		VCPUs:                     1,
		MemoryMB:                  256,
		DiskMB:                    512,
		MaxRuntime:                5 * time.Second,
		NetworkSimulationRequired: true,
		TelemetryRequired:         true,
		AbortOnTelemetryLoss:      true,
		AuthorizedBy:              "analyst-alice",
	}
}

func TestValidatePolicy(t *testing.T) {
	cfg, _, _, caseID, evID, _ := setupDetonationEnv(t)
	p := validPolicy(caseID, "art-001", evID)
	if err := ValidatePolicy(cfg, p); err != nil {
		t.Fatalf("expected valid policy, got: %v", err)
	}

	// Unsupported mode
	badMode := p
	badMode.AllowedMode = ExecutionMode("bash -c evil")
	if err := ValidatePolicy(cfg, badMode); err == nil {
		t.Fatal("expected error for unsupported mode")
	}

	// Out-of-bounds memory
	badMem := p
	badMem.MemoryMB = cfg.Sandbox.MaxMemoryMB + 1024
	if err := ValidatePolicy(cfg, badMem); err == nil {
		t.Fatal("expected error for out-of-bounds memory_mb")
	}

	// Missing required network simulation
	noNet := p
	noNet.NetworkSimulationRequired = false
	if err := ValidatePolicy(cfg, noNet); err == nil {
		t.Fatal("expected error when network_simulation_required is false")
	}
}

func TestRequestDetonationRejectsRawArchiveAndInvalidCase(t *testing.T) {
	cfg, caseMgr, evRepo, caseID, evID, shaHex := setupDetonationEnv(t)
	sb := &mockSandbox{}
	netCtrl := &mockNetwork{}
	launcher := &mockLauncher{fn: func(ctx context.Context, req GuestLaunchRequest) (GuestLaunchResult, error) {
		return GuestLaunchResult{Started: true}, nil
	}}

	ctrl, err := NewController(cfg, caseMgr, evRepo, sb, netCtrl, launcher)
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}

	_, err = ctrl.RequestDetonation(context.Background(), DetonationRequest{
		Policy:         validPolicy(caseID, "art-raw", evID),
		RelativePath:   "payload.bin",
		ExpectedSHA256: shaHex,
		IsRawArchive:   true,
	})
	if !errors.Is(err, ErrUnapprovedArtifact) {
		t.Fatalf("expected ErrUnapprovedArtifact, got: %v", err)
	}

	_, err = ctrl.RequestDetonation(context.Background(), DetonationRequest{
		Policy:         validPolicy("nonexistent-case", "art-001", evID),
		RelativePath:   "payload.bin",
		ExpectedSHA256: shaHex,
	})
	if !errors.Is(err, ErrUnapprovedArtifact) {
		t.Fatalf("expected ErrUnapprovedArtifact for missing case, got: %v", err)
	}
}

func TestRequestDetonationFailsClosedOnIsolationFailure(t *testing.T) {
	cfg, caseMgr, evRepo, caseID, evID, shaHex := setupDetonationEnv(t)
	sb := &mockSandbox{}
	netCtrl := &mockNetwork{verifyErr: errors.New("tap egress leak detected")}
	launcher := &mockLauncher{fn: func(ctx context.Context, req GuestLaunchRequest) (GuestLaunchResult, error) {
		t.Fatal("guest launcher must not be called when isolation verification fails")
		return GuestLaunchResult{}, nil
	}}

	ctrl, err := NewController(cfg, caseMgr, evRepo, sb, netCtrl, launcher)
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}

	job, err := ctrl.RequestDetonation(context.Background(), DetonationRequest{
		Policy:         validPolicy(caseID, "art-iso-fail", evID),
		RelativePath:   "bin/sample.elf",
		ExpectedSHA256: shaHex,
	})
	if !errors.Is(err, ErrIsolationUnverified) {
		t.Fatalf("expected ErrIsolationUnverified, got: %v", err)
	}
	if job == nil || job.State != StateFailed {
		t.Fatalf("expected failed job state, got: %+v", job)
	}
	if len(netCtrl.tornDown) != 1 {
		t.Fatalf("expected network teardown on isolation failure, got %d", len(netCtrl.tornDown))
	}
	if len(sb.started) != 0 {
		t.Fatalf("expected VM not to start when isolation failed, got %d starts", len(sb.started))
	}
}

func TestRequestDetonationSuccessAndProvenance(t *testing.T) {
	cfg, caseMgr, evRepo, caseID, evID, shaHex := setupDetonationEnv(t)
	sb := &mockSandbox{}
	netCtrl := &mockNetwork{}
	launcher := &mockLauncher{fn: func(ctx context.Context, req GuestLaunchRequest) (GuestLaunchResult, error) {
		return GuestLaunchResult{
			Started:  true,
			ExitCode: 0,
			Observations: []GuestObservation{
				{
					EventID:       "evt-1",
					Timestamp:     time.Now().UTC(),
					Source:        "guest_exec_monitor",
					Category:      "process",
					ProcessID:     101,
					ObjectRef:     "/workspace/sample.elf",
					Action:        "exec",
					Outcome:       "ok",
					TrustLevel:    TrustGuestObserved,
					SensorVersion: "guest-agent-v1",
				},
				{
					EventID:       "evt-2",
					Timestamp:     time.Now().UTC().Add(10 * time.Millisecond),
					Source:        "inetsim_dns",
					Category:      "network",
					ObjectRef:     "c2.invalid",
					Action:        "dns_query",
					Outcome:       "simulated_nxdomain",
					TrustLevel:    TrustSimulated,
					SensorVersion: "inetsim-v1",
				},
			},
		}, nil
	}}

	ctrl, err := NewController(cfg, caseMgr, evRepo, sb, netCtrl, launcher)
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}

	req := DetonationRequest{
		Policy:         validPolicy(caseID, "art-success", evID),
		RelativePath:   "bin/sample.elf",
		ExpectedSHA256: shaHex,
		StaticContext: &StaticContext{
			StaticSchemaVersion: "mantis.stage19.static/v1",
			DetectedFormat:      "ELF",
			ExpectedSHA256:      shaHex,
		},
	}
	job, err := ctrl.RequestDetonation(context.Background(), req)
	if err != nil {
		t.Fatalf("RequestDetonation: %v", err)
	}
	if job.State != StateComplete || !job.CleanedUp || !job.IsolationVerified {
		t.Fatalf("unexpected job state: %+v", job)
	}
	if job.TimelineEvidenceID == "" || job.FindingsEvidenceID == "" || job.ManifestEvidenceID == "" {
		t.Fatalf("expected all derived evidence IDs, got timeline=%q findings=%q manifest=%q",
			job.TimelineEvidenceID, job.FindingsEvidenceID, job.ManifestEvidenceID)
	}

	// Verify Stage 3 evidence integrity for all 3 derived artifacts
	for _, derivedID := range []string{job.TimelineEvidenceID, job.FindingsEvidenceID, job.ManifestEvidenceID} {
		if err := evRepo.Verify(context.Background(), interfaces.EvidenceID(derivedID)); err != nil {
			t.Fatalf("evidence verify failed for %s: %v", derivedID, err)
		}
	}

	// Verify idempotency returns existing completed job
	again, err := ctrl.RequestDetonation(context.Background(), req)
	if err != nil {
		t.Fatalf("idempotent RequestDetonation: %v", err)
	}
	if again.JobID != job.JobID {
		t.Fatalf("expected idempotent job %s, got %s", job.JobID, again.JobID)
	}

	tl, err := ctrl.RetrieveBehaviorTimeline(context.Background(), job.JobID)
	if err != nil {
		t.Fatalf("RetrieveBehaviorTimeline: %v", err)
	}
	if len(tl) < 3 {
		t.Fatalf("expected host lifecycle + guest + simulated events in timeline, got %d", len(tl))
	}

	manifest, err := ctrl.RetrieveDetonationManifest(context.Background(), job.JobID)
	if err != nil {
		t.Fatalf("RetrieveDetonationManifest: %v", err)
	}
	if manifest.FindingsCount == 0 || manifest.TelemetryTrust.GuestObservedCount != 1 || manifest.TelemetryTrust.SimulatedCount != 1 {
		t.Fatalf("unexpected manifest telemetry counts: %+v", manifest)
	}
}

func TestRequestDetonationTelemetryLossTimeoutAndForceStopCleanup(t *testing.T) {
	cfg, caseMgr, evRepo, caseID, evID, shaHex := setupDetonationEnv(t)
	sb := &mockSandbox{stopErr: errors.New("graceful stop hung")}
	netCtrl := &mockNetwork{}
	launcher := &mockLauncher{fn: func(ctx context.Context, req GuestLaunchRequest) (GuestLaunchResult, error) {
		return GuestLaunchResult{
			Started:             true,
			TimedOut:            true,
			GuestDisconnected:   true,
			DroppedEvents:       7,
			TamperingIndicators: []string{"guest_sensor_killed"},
		}, nil
	}}

	ctrl, err := NewController(cfg, caseMgr, evRepo, sb, netCtrl, launcher)
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}

	job, err := ctrl.RequestDetonation(context.Background(), DetonationRequest{
		Policy:         validPolicy(caseID, "art-timeout", evID),
		RelativePath:   "bin/evasive.elf",
		ExpectedSHA256: shaHex,
	})
	if err == nil {
		t.Fatal("expected runtime limit error on timeout")
	}
	if job.State != StateAborted {
		t.Fatalf("expected StateAborted, got %s", job.State)
	}
	if !job.TelemetryTrust.GuestDisconnected || job.TelemetryTrust.DroppedEvents != 7 {
		t.Fatalf("expected telemetry trust degradation recorded, got %+v", job.TelemetryTrust)
	}
	if len(sb.forceStop) != 1 || len(sb.destroyed) != 1 || len(netCtrl.tornDown) != 1 {
		t.Fatalf("expected ForceStop + Destroy + Teardown cleanup, got force=%d destroy=%d teardown=%d",
			len(sb.forceStop), len(sb.destroyed), len(netCtrl.tornDown))
	}
}

func TestRequestDetonationCleanupFailureMarksCleanupPendingAndReconcile(t *testing.T) {
	cfg, caseMgr, evRepo, caseID, evID, shaHex := setupDetonationEnv(t)
	sb := &mockSandbox{destroyErr: errors.New("firecracker pid linger")}
	netCtrl := &mockNetwork{}
	launcher := &mockLauncher{fn: func(ctx context.Context, req GuestLaunchRequest) (GuestLaunchResult, error) {
		return GuestLaunchResult{Started: true}, nil
	}}

	ctrl, err := NewController(cfg, caseMgr, evRepo, sb, netCtrl, launcher)
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}

	job, err := ctrl.RequestDetonation(context.Background(), DetonationRequest{
		Policy:         validPolicy(caseID, "art-cleanup-fail", evID),
		RelativePath:   "bin/sample.elf",
		ExpectedSHA256: shaHex,
	})
	if err == nil {
		t.Fatal("expected cleanup error")
	}
	if job.State != StateCleanupPending || job.CleanedUp {
		t.Fatalf("expected StateCleanupPending and CleanedUp=false, got state=%s cleaned=%v", job.State, job.CleanedUp)
	}

	reconciled, err := ctrl.Reconcile(context.Background())
	if err != nil || reconciled != 1 {
		t.Fatalf("expected 1 reconciled job, got count=%d err=%v", reconciled, err)
	}
	updated, err := ctrl.GetDetonationStatus(context.Background(), job.JobID)
	if err != nil {
		t.Fatalf("GetDetonationStatus: %v", err)
	}
	if updated.State != StateFailed || updated.ShutdownReason != "orchestrator_reconcile_interrupted" {
		t.Fatalf("expected reconciled StateFailed, got state=%s reason=%s", updated.State, updated.ShutdownReason)
	}
}

func TestUDSGuestLauncherRejectsSymlinkAndCommunicates(t *testing.T) {
	sockDir, err := os.MkdirTemp("/tmp", "mantis-uds-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	defer os.RemoveAll(sockDir)

	sockPath := filepath.Join(sockDir, "guest.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("net.Listen unix: %v", err)
	}
	defer ln.Close()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		line, err := br.ReadBytes('\n')
		if err != nil {
			return
		}
		var req GuestLaunchRequest
		if err := json.Unmarshal(line, &req); err != nil {
			return
		}
		resp := GuestLaunchResult{
			Started:  req.AuthToken == "secret-tok",
			ExitCode: 0,
		}
		b, _ := json.Marshal(resp)
		_, _ = conn.Write(append(b, '\n'))
	}()

	// Symlink must be rejected
	linkPath := filepath.Join(sockDir, "guest-link.sock")
	if err := os.Symlink(sockPath, linkPath); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	badLauncher := &UDSGuestLauncher{SocketPath: linkPath, AuthToken: "secret-tok"}
	if _, err := badLauncher.LaunchArtifact(context.Background(), GuestLaunchRequest{JobID: "j1"}); err == nil {
		t.Fatal("expected symlink socket to be rejected")
	}

	// Real socket succeeds
	goodLauncher := &UDSGuestLauncher{SocketPath: sockPath, AuthToken: "secret-tok"}
	res, err := goodLauncher.LaunchArtifact(context.Background(), GuestLaunchRequest{
		JobID:      "j1",
		ArtifactID: "a1",
		Mode:       ModeObserveOnly,
		MaxRuntime: 2 * time.Second,
	})
	if err != nil || !res.Started {
		t.Fatalf("expected UDSGuestLauncher success, got res=%+v err=%v", res, err)
	}
}
