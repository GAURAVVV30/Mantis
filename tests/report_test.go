package mantis_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GAURAVVV30/Mantis/internal/attack"
	"github.com/GAURAVVV30/Mantis/internal/cases"
	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/correlation"
	"github.com/GAURAVVV30/Mantis/internal/ingest"
	"github.com/GAURAVVV30/Mantis/internal/intel"
	"github.com/GAURAVVV30/Mantis/internal/interfaces"
	"github.com/GAURAVVV30/Mantis/internal/logger"
	"github.com/GAURAVVV30/Mantis/internal/report"
	"github.com/GAURAVVV30/Mantis/internal/risk"
)

func TestStage12EndToEndXMLForensicReportIntegration(t *testing.T) {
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
	cfg.Storage.AIDir = filepath.Join(tmp, "ai")
	cfg.Storage.AttackDir = filepath.Join(tmp, "attack")
	cfg.Storage.RiskDir = filepath.Join(tmp, "risk")
	cfg.Storage.ReportDir = filepath.Join(tmp, "reports")

	log, _ := logger.New(cfg.Logging, &bytes.Buffer{})
	ingSvc, err := ingest.NewService(cfg, log)
	if err != nil {
		t.Fatalf("ingest.NewService: %v", err)
	}
	samplePath := filepath.Join(tmp, "sample.bin")
	_ = os.WriteFile(samplePath, []byte("\x7fELF-stage12-e2e"), 0o600)
	ingRes, err := ingSvc.IngestFile(ctx, samplePath)
	if err != nil {
		t.Fatalf("IngestFile: %v", err)
	}

	intelStore, _ := intel.NewStore(cfg)
	feedPath := filepath.Join(tmp, "feed.json")
	_ = os.WriteFile(feedPath, []byte(`{
  "schema_version":"mantis.stage9.feed/v1",
  "source_id":"s12-feed",
  "trust_state":"verified",
  "records":[
    {"type":"domain","value":"report.stage12.test","classification":"suspicious","confidence":75,"valid_until":"2099-01-01T00:00:00Z"}
  ]
}`), 0o600)
	if _, err := intelStore.ImportFile(ctx, feedPath, "auto"); err != nil {
		t.Fatalf("ImportFile: %v", err)
	}

	execID := "exec-stage12-e2e"
	procDir := filepath.Join(cfg.Storage.ProcessingDir, "executions", execID)
	_ = os.MkdirAll(procDir, 0o750)
	events := []correlation.NormalizedEvent{
		{NormalizedID: "n1", CaseID: ingRes.Case.ID, ExecutionID: interfaces.ExecutionID(execID), SourceEvidenceID: ingRes.EvidenceID, Category: "network", DNSQuery: "report.stage12.test"},
	}
	rawEv, _ := json.Marshal(events)
	_ = os.WriteFile(filepath.Join(procDir, "normalized-events.json"), rawEv, 0o600)

	beh := []correlation.BehavioralRecord{
		{RecordID: "beh-s12-1", SchemaVersion: "mantis.stage8.behavior/v1", CaseID: ingRes.Case.ID, ExecutionID: interfaces.ExecutionID(execID), SourceEvidenceIDs: []interfaces.EvidenceID{ingRes.EvidenceID}, RuleIDs: []string{"R003_DNS_NETWORK_PROXIMITY"}, Summary: "Observed DNS query for report.stage12.test.", Provenance: "stage8"},
	}
	rawBeh, _ := json.Marshal(beh)
	_ = os.WriteFile(filepath.Join(procDir, "behavioral-records.json"), rawBeh, 0o600)

	dsStore, _ := attack.NewDatasetStore(cfg)
	dsPath := filepath.Join(tmp, "attack.json")
	_ = os.WriteFile(dsPath, []byte(`{
  "schema_version":"mantis.stage11.attack-dataset/v1",
  "domain":"enterprise-attack",
  "dataset_version":"v15.1",
  "techniques":[
    {"id":"T1071","name":"Application Layer Protocol","tactics":["command-and-control"],"status":"active"}
  ]
}`), 0o600)
	_, _ = dsStore.ImportDatasetFile(ctx, dsPath)

	mapper := attack.NewMapper(cfg, dsStore, ingSvc.Evidence())
	if _, err := mapper.MapExecution(ctx, string(ingRes.Case.ID), execID, nil); err != nil {
		t.Fatalf("MapExecution: %v", err)
	}

	assessor, _ := risk.NewAssessor(cfg, ingSvc.Evidence(), intelStore, mapper)
	if _, err := assessor.AssessExecution(ctx, string(ingRes.Case.ID), execID); err != nil {
		t.Fatalf("AssessExecution: %v", err)
	}

	caseMgr, _ := cases.NewManager(cfg.Storage.CasesDir)
	gen, err := report.NewGenerator(cfg, "1.0.0", caseMgr, ingSvc.Evidence(), intelStore, nil, mapper, assessor)
	if err != nil {
		t.Fatalf("NewGenerator: %v", err)
	}

	meta, xmlBytes, err := gen.GenerateReport(ctx, report.GenerateRequest{
		CaseID:      string(ingRes.Case.ID),
		ExecutionID: execID,
	})
	if err != nil {
		t.Fatalf("GenerateReport: %v", err)
	}
	if meta.ValidationStatus != "xsd_valid" || meta.DerivedEvidenceID == "" {
		t.Fatalf("unexpected report metadata: %+v", meta)
	}
	xmlStr := string(xmlBytes)
	for _, want := range []string{
		"urn:mantis:forensic-report:v1",
		"report.stage12.test",
		"T1071",
		"beh-s12-1",
	} {
		if !strings.Contains(xmlStr, want) {
			t.Fatalf("expected XML report to contain %q", want)
		}
	}

	ver, err := gen.VerifyReport(ctx, meta.ReportID)
	if err != nil || !ver.ValidXSD || !ver.DigestValid {
		t.Fatalf("VerifyReport failed: %+v, err=%v", ver, err)
	}
	if err := ingSvc.Evidence().Verify(ctx, interfaces.EvidenceID(meta.DerivedEvidenceID)); err != nil {
		t.Fatalf("derived report evidence verify failed: %v", err)
	}
}
