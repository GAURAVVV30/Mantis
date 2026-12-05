package mantis_test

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
	"github.com/GAURAVVV30/Mantis/internal/risk"
)

func TestStage11AttackMappingAndRiskAssessmentIntegration(t *testing.T) {
	ctx := context.Background()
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

	log, _ := logger.New(cfg.Logging, &bytes.Buffer{})
	ingSvc, err := ingest.NewService(cfg, log)
	if err != nil {
		t.Fatalf("ingest.NewService: %v", err)
	}
	samplePath := filepath.Join(tmp, "sample.bin")
	_ = os.WriteFile(samplePath, []byte("\x7fELF-stage11-e2e"), 0o600)
	ingRes, err := ingSvc.IngestFile(ctx, samplePath)
	if err != nil {
		t.Fatalf("IngestFile: %v", err)
	}

	// Stage 9 fresh intel
	intelStore, err := intel.NewStore(cfg)
	if err != nil {
		t.Fatalf("intel.NewStore: %v", err)
	}
	feedPath := filepath.Join(tmp, "feed.json")
	_ = os.WriteFile(feedPath, []byte(`{
  "schema_version":"mantis.stage9.feed/v1",
  "source_id":"s11-feed",
  "trust_state":"verified",
  "records":[
    {"type":"domain","value":"beacon.stage11.test","classification":"malicious","confidence":90,"valid_until":"2099-01-01T00:00:00Z"}
  ]
}`), 0o600)
	if _, err := intelStore.ImportFile(ctx, feedPath, "auto"); err != nil {
		t.Fatalf("ImportFile: %v", err)
	}

	// Stage 8 events
	execID := "exec-stage11-e2e"
	procDir := filepath.Join(cfg.Storage.ProcessingDir, "executions", execID)
	_ = os.MkdirAll(procDir, 0o750)
	events := []correlation.NormalizedEvent{
		{
			NormalizedID:     "n1",
			CaseID:           ingRes.Case.ID,
			ExecutionID:      interfaces.ExecutionID(execID),
			SourceEvidenceID: ingRes.EvidenceID,
			Category:         "process",
			Subtype:          "exec",
			Attributes:       map[string]string{"command": "/bin/bash"},
		},
		{
			NormalizedID:     "n2",
			CaseID:           ingRes.Case.ID,
			ExecutionID:      interfaces.ExecutionID(execID),
			SourceEvidenceID: ingRes.EvidenceID,
			Category:         "network",
			DNSQuery:         "beacon.stage11.test",
		},
	}
	rawEv, _ := json.Marshal(events)
	_ = os.WriteFile(filepath.Join(procDir, "normalized-events.json"), rawEv, 0o600)

	// Stage 11 ATT&CK dataset + mapping + risk assessment
	dsStore, err := attack.NewDatasetStore(cfg)
	if err != nil {
		t.Fatalf("attack.NewDatasetStore: %v", err)
	}
	dsPath := filepath.Join(tmp, "attack.json")
	_ = os.WriteFile(dsPath, []byte(`{
  "schema_version":"mantis.stage11.attack-dataset/v1",
  "domain":"enterprise-attack",
  "dataset_version":"v15.1",
  "techniques":[
    {"id":"T1059","name":"Command and Scripting Interpreter","tactics":["execution"],"status":"active"},
    {"id":"T1059.004","name":"Unix Shell","is_sub_technique":true,"tactics":["execution"],"status":"active"},
    {"id":"T1071","name":"Application Layer Protocol","tactics":["command-and-control"],"status":"active"},
    {"id":"T1071.004","name":"DNS","is_sub_technique":true,"tactics":["command-and-control"],"status":"active"}
  ]
}`), 0o600)
	if _, err := dsStore.ImportDatasetFile(ctx, dsPath); err != nil {
		t.Fatalf("ImportDatasetFile: %v", err)
	}

	mapper := attack.NewMapper(cfg, dsStore, ingSvc.Evidence())
	ms, err := mapper.MapExecution(ctx, string(ingRes.Case.ID), execID, nil)
	if err != nil {
		t.Fatalf("MapExecution: %v", err)
	}
	if len(ms.Mappings) != 2 || ms.DerivedEvidenceID == "" {
		t.Fatalf("unexpected mappings: %+v", ms)
	}
	if err := ingSvc.Evidence().Verify(ctx, interfaces.EvidenceID(ms.DerivedEvidenceID)); err != nil {
		t.Fatalf("verify attack derived evidence: %v", err)
	}

	assessor, err := risk.NewAssessor(cfg, ingSvc.Evidence(), intelStore, mapper)
	if err != nil {
		t.Fatalf("risk.NewAssessor: %v", err)
	}
	assessment, err := assessor.AssessExecution(ctx, string(ingRes.Case.ID), execID)
	if err != nil {
		t.Fatalf("AssessExecution: %v", err)
	}
	if assessment.Status != risk.StatusCompleted || assessment.Score == nil || *assessment.Score <= 0 || assessment.DerivedEvidenceID == "" {
		t.Fatalf("unexpected assessment: %+v", assessment)
	}
	if err := ingSvc.Evidence().Verify(ctx, interfaces.EvidenceID(assessment.DerivedEvidenceID)); err != nil {
		t.Fatalf("verify risk derived evidence: %v", err)
	}
}
