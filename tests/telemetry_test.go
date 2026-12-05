package mantis_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/execution"
	"github.com/GAURAVVV30/Mantis/internal/ingest"
	"github.com/GAURAVVV30/Mantis/internal/interfaces"
	"github.com/GAURAVVV30/Mantis/internal/logger"
	"github.com/GAURAVVV30/Mantis/internal/sandbox"
	"github.com/GAURAVVV30/Mantis/internal/telemetry"
)

func TestStage7ExecutionWithTelemetryIntegration(t *testing.T) {
	root, err := os.MkdirTemp("/tmp", "mantis-s7-")
	if err != nil {
		t.Fatalf("mkdtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })

	cfg := config.Default()
	cfg.Storage.DataDir = filepath.Join(root, "data")
	cfg.Storage.TempDir = filepath.Join(root, "tmp")
	cfg.Storage.SamplesDir = filepath.Join(root, "data", "samples")
	cfg.Storage.CasesDir = filepath.Join(root, "data", "cases")
	cfg.Storage.EvidenceDir = filepath.Join(root, "data", "evidence")
	cfg.Storage.RuntimeDir = filepath.Join(root, "data", "runtime")
	cfg.Storage.NetworkDir = filepath.Join(root, "data", "network")
	cfg.Storage.ExecutionDir = filepath.Join(root, "data", "executions")
	cfg.Storage.TelemetryDir = filepath.Join(root, "data", "telemetry")

	log, _ := logger.New(cfg.Logging, &bytes.Buffer{})
	ingSvc, err := ingest.NewService(cfg, log)
	if err != nil {
		t.Fatalf("ingest.NewService() failed: %v", err)
	}

	fixture := filepath.Join(root, "benign-s7.bin")
	_ = os.WriteFile(fixture, []byte("\x7fELF-stage7-e2e"), 0o600)
	ingRes, err := ingSvc.IngestFile(context.Background(), fixture)
	if err != nil {
		t.Fatalf("IngestFile() failed: %v", err)
	}

	telMgr, err := telemetry.NewManager(cfg, log, ingSvc.Evidence())
	if err != nil {
		t.Fatalf("telemetry.NewManager() failed: %v", err)
	}

	ctrl, err := execution.NewController(
		cfg,
		log,
		ingSvc.Cases(),
		ingSvc.Evidence(),
		&fakeStage6Sandbox{instances: make(map[interfaces.ExecutionID]sandbox.InstanceInfo)},
		fakeStage6Network{},
		execution.WithTelemetry(telMgr),
	)
	if err != nil {
		t.Fatalf("NewController() failed: %v", err)
	}

	job, err := ctrl.RunJob(context.Background(), execution.Request{
		CaseID:     ingRes.Case.ID,
		EvidenceID: ingRes.EvidenceID,
		Timeout:    2 * time.Second,
	})
	if err != nil {
		t.Fatalf("RunJob() failed: %v", err)
	}
	if job.State != execution.StateCompleted {
		t.Fatalf("State = %s, want COMPLETED (err=%s cleanup=%s)", job.State, job.Error, job.CleanupError)
	}
	// Expect telemetry_raw, telemetry_summary, and execution_summary = 3 derived/raw artifacts.
	if len(job.CollectedEvidenceIDs) != 3 {
		t.Fatalf("expected 3 collected evidence artifacts (raw telemetry, telemetry summary, execution summary), got %d: %v", len(job.CollectedEvidenceIDs), job.CollectedEvidenceIDs)
	}
	for _, id := range job.CollectedEvidenceIDs {
		if err := ingSvc.Evidence().Verify(context.Background(), id); err != nil {
			t.Fatalf("Verify(%s) failed: %v", id, err)
		}
	}

	sess, err := telMgr.InspectSession(context.Background(), job.ExecutionID)
	if err != nil {
		t.Fatalf("InspectSession() failed: %v", err)
	}
	if sess.AcceptedEvents < 3 || !sess.Loss.Complete {
		t.Errorf("unexpected telemetry session status: %+v", sess)
	}
}
