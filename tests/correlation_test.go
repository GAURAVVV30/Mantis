package mantis_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/correlation"
	"github.com/GAURAVVV30/Mantis/internal/execution"
	"github.com/GAURAVVV30/Mantis/internal/ingest"
	"github.com/GAURAVVV30/Mantis/internal/interfaces"
	"github.com/GAURAVVV30/Mantis/internal/logger"
	"github.com/GAURAVVV30/Mantis/internal/sandbox"
	"github.com/GAURAVVV30/Mantis/internal/telemetry"
)

func TestStage8TelemetryProcessingAndCorrelationIntegration(t *testing.T) {
	root, err := os.MkdirTemp("/tmp", "mantis-s8-")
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
	cfg.Storage.ProcessingDir = filepath.Join(root, "data", "processing")

	log, _ := logger.New(cfg.Logging, &bytes.Buffer{})
	ingSvc, err := ingest.NewService(cfg, log)
	if err != nil {
		t.Fatalf("ingest.NewService() failed: %v", err)
	}

	fixture := filepath.Join(root, "benign-s8.bin")
	_ = os.WriteFile(fixture, []byte("\x7fELF-stage8-e2e"), 0o600)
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

	proc, err := correlation.NewProcessor(cfg, log, ingSvc.Evidence(), ctrl, telMgr)
	if err != nil {
		t.Fatalf("NewProcessor() failed: %v", err)
	}

	res, err := proc.ProcessExecution(context.Background(), job.ExecutionID)
	if err != nil {
		t.Fatalf("ProcessExecution() failed: %v", err)
	}
	if res.Status.NormalizedCount < 3 || res.Status.CorrelationCount == 0 || res.Status.BehavioralRecordCount == 0 {
		t.Fatalf("unexpected Stage 8 processing result: %+v", res.Status)
	}
	for _, evID := range res.Status.DerivedEvidenceIDs {
		if err := ingSvc.Evidence().Verify(context.Background(), evID); err != nil {
			t.Fatalf("Verify(derived %s) failed: %v", evID, err)
		}
	}
	_ = net.ErrClosed
	_ = json.Marshal
}
