package mantis_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/correlation"
	"github.com/GAURAVVV30/Mantis/internal/ingest"
	"github.com/GAURAVVV30/Mantis/internal/intel"
	"github.com/GAURAVVV30/Mantis/internal/interfaces"
	"github.com/GAURAVVV30/Mantis/internal/logger"
)

func TestStage9OfflineIntelEnrichmentIntegration(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	cfg := config.Default()
	cfg.Storage.DataDir = tmp
	cfg.Storage.SamplesDir = filepath.Join(tmp, "samples")
	cfg.Storage.CasesDir = filepath.Join(tmp, "cases")
	cfg.Storage.EvidenceDir = filepath.Join(tmp, "evidence")
	cfg.Storage.TempDir = filepath.Join(tmp, "tmp")
	cfg.Storage.ProcessingDir = filepath.Join(tmp, "processing")
	cfg.Storage.IntelDir = filepath.Join(tmp, "intel")

	store, err := intel.NewStore(cfg)
	if err != nil {
		t.Fatalf("intel.NewStore: %v", err)
	}

	feedA := filepath.Join(tmp, "feed-a.json")
	_ = os.WriteFile(feedA, []byte(`{
  "schema_version": "mantis.stage9.feed/v1",
  "source_id": "feed-a",
  "source_name": "Feed A",
  "trust_state": "verified",
  "records": [
    {"type":"domain","value":"beacon.stage9.test","classification":"malicious","confidence":92,"valid_until":"2099-01-01T00:00:00Z"},
    {"type":"ip","value":"203.0.113.44","classification":"suspicious","confidence":70,"valid_until":"2020-01-01T00:00:00Z"}
  ]
}`), 0o600)
	if _, err := store.ImportFile(ctx, feedA, "auto"); err != nil {
		t.Fatalf("ImportFile feedA: %v", err)
	}

	feedB := filepath.Join(tmp, "feed-b.json")
	_ = os.WriteFile(feedB, []byte(`{
  "type": "bundle",
  "id": "bundle--stage9-b",
  "objects": [
    {
      "type": "indicator",
      "id": "indicator--stage9-1",
      "pattern_type": "stix",
      "pattern": "[domain-name:value = 'beacon.stage9.test']",
      "indicator_types": ["benign_allowlist"],
      "confidence": 65
    }
  ]
}`), 0o600)
	if _, err := store.ImportFile(ctx, feedB, "auto"); err != nil {
		t.Fatalf("ImportFile feedB: %v", err)
	}

	log, _ := logger.New(cfg.Logging, &bytes.Buffer{})
	ingSvc, err := ingest.NewService(cfg, log)
	if err != nil {
		t.Fatalf("ingest.NewService: %v", err)
	}
	samplePath := filepath.Join(tmp, "sample.bin")
	_ = os.WriteFile(samplePath, []byte("\x7fELF-stage9-integration"), 0o600)
	ingRes, err := ingSvc.IngestFile(ctx, samplePath)
	if err != nil {
		t.Fatalf("IngestFile: %v", err)
	}
	evRepo := ingSvc.Evidence()

	// Simulate Stage 8 persisted normalized-events.json
	execID := "exec-stage9-001"
	execProcDir := filepath.Join(cfg.Storage.ProcessingDir, "executions", execID)
	if err := os.MkdirAll(execProcDir, 0o750); err != nil {
		t.Fatalf("mkdir processing dir: %v", err)
	}
	events := []correlation.NormalizedEvent{
		{NormalizedID: "ev-1", CaseID: ingRes.Case.ID, ExecutionID: interfaces.ExecutionID(execID), DNSQuery: "beacon.stage9.test"},
		{NormalizedID: "ev-2", CaseID: ingRes.Case.ID, ExecutionID: interfaces.ExecutionID(execID), NetworkEndpoint: "203.0.113.44:8080"},
		{NormalizedID: "ev-3", CaseID: ingRes.Case.ID, ExecutionID: interfaces.ExecutionID(execID), FileRef: strings.Repeat("d", 64)},
	}
	rawEvents, _ := json.Marshal(events)
	if err := os.WriteFile(filepath.Join(execProcDir, "normalized-events.json"), rawEvents, 0o600); err != nil {
		t.Fatalf("write normalized-events.json: %v", err)
	}

	res, err := store.EnrichExecution(ctx, cfg.Storage.ProcessingDir, execID, evRepo)
	if err != nil {
		t.Fatalf("EnrichExecution: %v", err)
	}
	if res.ObservationsChecked != 3 || res.MatchedCount != 2 || res.UnmatchedCount != 1 || res.ConflictCount != 1 {
		t.Fatalf("unexpected enrichment summary: %+v", res)
	}
	if res.EvidenceID == "" {
		t.Fatalf("expected derived evidence ID")
	}
	if err := evRepo.Verify(ctx, interfaces.EvidenceID(res.EvidenceID)); err != nil {
		t.Fatalf("expected derived enrichment evidence to verify: %v", err)
	}
}
