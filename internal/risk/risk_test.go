package risk

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/GAURAVVV30/Mantis/internal/attack"
	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/correlation"
	"github.com/GAURAVVV30/Mantis/internal/ingest"
	"github.com/GAURAVVV30/Mantis/internal/intel"
	"github.com/GAURAVVV30/Mantis/internal/interfaces"
	"github.com/GAURAVVV30/Mantis/internal/logger"
)

func testRiskConfig(t *testing.T) config.Config {
	t.Helper()
	tmp := t.TempDir()
	cfg := config.Default()
	cfg.Storage.DataDir = tmp
	cfg.Storage.TempDir = filepath.Join(tmp, "tmp")
	cfg.Storage.SamplesDir = filepath.Join(tmp, "samples")
	cfg.Storage.CasesDir = filepath.Join(tmp, "cases")
	cfg.Storage.EvidenceDir = filepath.Join(tmp, "evidence")
	cfg.Storage.ExecutionDir = filepath.Join(tmp, "executions")
	cfg.Storage.ProcessingDir = filepath.Join(tmp, "processing")
	cfg.Storage.IntelDir = filepath.Join(tmp, "intel")
	cfg.Storage.AttackDir = filepath.Join(tmp, "attack")
	cfg.Storage.RiskDir = filepath.Join(tmp, "risk")
	return cfg
}

func TestRiskAssessmentInsufficientEvidenceAndDeterminism(t *testing.T) {
	ctx := context.Background()
	cfg := testRiskConfig(t)

	log, _ := logger.New(cfg.Logging, &bytes.Buffer{})
	ingSvc, err := ingest.NewService(cfg, log)
	if err != nil {
		t.Fatalf("ingest.NewService: %v", err)
	}
	samplePath := filepath.Join(t.TempDir(), "sample.bin")
	_ = os.WriteFile(samplePath, []byte("\x7fELF-risk-test"), 0o600)
	ingRes, err := ingSvc.IngestFile(ctx, samplePath)
	if err != nil {
		t.Fatalf("IngestFile: %v", err)
	}

	intelStore, _ := intel.NewStore(cfg)
	dsStore, _ := attack.NewDatasetStore(cfg)
	mapper := attack.NewMapper(cfg, dsStore, ingSvc.Evidence())
	assessor, err := NewAssessor(cfg, ingSvc.Evidence(), intelStore, mapper)
	if err != nil {
		t.Fatalf("NewAssessor: %v", err)
	}

	// 1. Insufficient evidence -> no numeric score fabricated
	insuff, err := assessor.AssessExecution(ctx, string(ingRes.Case.ID), "exec-empty")
	if err != nil {
		t.Fatalf("AssessExecution empty: %v", err)
	}
	if insuff.Status != StatusInsufficientEvidence || insuff.Score != nil || insuff.RiskCategory != CategoryInsufficient {
		t.Fatalf("expected insufficient_evidence with nil score, got %+v", insuff)
	}

	// 2. Stale intel is ignored when AllowStaleIntel=false; deterministic scoring & history superseding
	feedPath := filepath.Join(t.TempDir(), "stale.json")
	_ = os.WriteFile(feedPath, []byte(`{
  "schema_version":"mantis.stage9.feed/v1",
  "source_id":"stale-src",
  "trust_state":"verified",
  "records":[
    {"type":"domain","value":"old.risk.test","classification":"malicious","confidence":95,"valid_until":"2020-01-01T00:00:00Z"}
  ]
}`), 0o600)
	if _, err := intelStore.ImportFile(ctx, feedPath, "auto"); err != nil {
		t.Fatalf("ImportFile: %v", err)
	}

	execID := "exec-risk-1"
	procDir := filepath.Join(cfg.Storage.ProcessingDir, "executions", execID)
	_ = os.MkdirAll(procDir, 0o750)
	events := []correlation.NormalizedEvent{
		{NormalizedID: "n1", CaseID: ingRes.Case.ID, ExecutionID: interfaces.ExecutionID(execID), SourceEvidenceID: ingRes.EvidenceID, Category: "network", DNSQuery: "old.risk.test"},
	}
	rawEv, _ := json.Marshal(events)
	_ = os.WriteFile(filepath.Join(procDir, "normalized-events.json"), rawEv, 0o600)

	a1, err := assessor.AssessExecution(ctx, string(ingRes.Case.ID), execID)
	if err != nil {
		t.Fatalf("AssessExecution 1: %v", err)
	}
	if a1.Status != StatusCompleted || a1.Score == nil || len(a1.Factors) != 5 {
		t.Fatalf("unexpected assessment 1: %+v", a1)
	}
	// Stale intel must contribute 0
	for _, f := range a1.Factors {
		if f.Name == "contextual_threat_intel" && f.Contribution != 0 {
			t.Fatalf("expected stale intel contribution 0, got %.2f", f.Contribution)
		}
	}

	// Reassess -> identical score, prior assessment marked superseded, history preserved
	a2, err := assessor.AssessExecution(ctx, string(ingRes.Case.ID), execID)
	if err != nil {
		t.Fatalf("AssessExecution 2: %v", err)
	}
	if *a2.Score != *a1.Score || a2.AssessmentID == a1.AssessmentID {
		t.Fatalf("expected deterministic identical score across reassessments: %.2f vs %.2f", *a1.Score, *a2.Score)
	}
	hist, err := assessor.History(ctx, execID)
	if err != nil || len(hist) != 2 {
		t.Fatalf("expected 2 historical assessments, got %d (err=%v)", len(hist), err)
	}
	prev, err := assessor.GetAssessment(ctx, a1.AssessmentID)
	if err != nil || !prev.Superseded || prev.SupersededBy != a2.AssessmentID {
		t.Fatalf("expected a1 to be marked superseded by %s, got %+v", a2.AssessmentID, prev)
	}
}
