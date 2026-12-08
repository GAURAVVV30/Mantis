package mantis_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/ai"
	"github.com/GAURAVVV30/Mantis/internal/analyst"
	"github.com/GAURAVVV30/Mantis/internal/attack"
	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/correlation"
	"github.com/GAURAVVV30/Mantis/internal/execution"
	"github.com/GAURAVVV30/Mantis/internal/health"
	"github.com/GAURAVVV30/Mantis/internal/ingest"
	"github.com/GAURAVVV30/Mantis/internal/intel"
	"github.com/GAURAVVV30/Mantis/internal/interfaces"
	"github.com/GAURAVVV30/Mantis/internal/logger"
	"github.com/GAURAVVV30/Mantis/internal/report"
	"github.com/GAURAVVV30/Mantis/internal/risk"
	"github.com/GAURAVVV30/Mantis/internal/sandbox"
	"github.com/GAURAVVV30/Mantis/internal/telemetry"
)

func stage15Config(t *testing.T, root string) config.Config {
	t.Helper()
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
	cfg.Storage.IntelDir = filepath.Join(root, "data", "intel")
	cfg.Storage.AIDir = filepath.Join(root, "data", "ai")
	cfg.Storage.AttackDir = filepath.Join(root, "data", "attack")
	cfg.Storage.RiskDir = filepath.Join(root, "data", "risk")
	cfg.Storage.ReportDir = filepath.Join(root, "data", "reports")
	if err := cfg.Validate(); err != nil {
		t.Fatalf("cfg.Validate: %v", err)
	}
	return cfg
}

func TestStage15FullEndToEndPipelineAndAnalystUI(t *testing.T) {
	ctx := context.Background()
	root, err := os.MkdirTemp("/tmp", "mantis-s15-")
	if err != nil {
		t.Fatalf("mkdtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })

	cfg := stage15Config(t, root)
	log, _ := logger.New(cfg.Logging, &bytes.Buffer{})

	// Stages 2-3: Sample ingestion, case creation, raw evidence
	ingSvc, err := ingest.NewService(cfg, log)
	if err != nil {
		t.Fatalf("ingest.NewService: %v", err)
	}
	fixture := filepath.Join(root, "benign-s15.bin")
	_ = os.WriteFile(fixture, []byte("\x7fELF-stage15-e2e"), 0o600)
	ingRes, err := ingSvc.IngestFile(ctx, fixture)
	if err != nil {
		t.Fatalf("IngestFile: %v", err)
	}

	// Stages 4-7: Execution & Telemetry (mock runtime/network)
	telMgr, err := telemetry.NewManager(cfg, log, ingSvc.Evidence())
	if err != nil {
		t.Fatalf("telemetry.NewManager: %v", err)
	}
	ctrl, err := execution.NewController(
		cfg, log, ingSvc.Cases(), ingSvc.Evidence(),
		&fakeStage6Sandbox{instances: make(map[interfaces.ExecutionID]sandbox.InstanceInfo)},
		fakeStage6Network{},
		execution.WithTelemetry(telMgr),
	)
	if err != nil {
		t.Fatalf("execution.NewController: %v", err)
	}
	job, err := ctrl.RunJob(ctx, execution.Request{
		CaseID:     ingRes.Case.ID,
		EvidenceID: ingRes.EvidenceID,
		Timeout:    2 * time.Second,
	})
	if err != nil {
		t.Fatalf("RunJob: %v", err)
	}
	if job.State != execution.StateCompleted {
		t.Fatalf("expected COMPLETED job, got %s", job.State)
	}

	// Stage 8: Normalization & Correlation
	proc, err := correlation.NewProcessor(cfg, log, ingSvc.Evidence(), ctrl, telMgr)
	if err != nil {
		t.Fatalf("correlation.NewProcessor: %v", err)
	}
	procRes, err := proc.ProcessExecution(ctx, job.ExecutionID)
	if err != nil || procRes.Status.NormalizedCount == 0 {
		t.Fatalf("ProcessExecution failed: %+v, err=%v", procRes, err)
	}

	// Stage 9: Local Threat Intel
	intelStore, err := intel.NewStore(cfg)
	if err != nil {
		t.Fatalf("intel.NewStore: %v", err)
	}
	if _, err := intelStore.EnrichExecution(ctx, cfg.Storage.ProcessingDir, string(job.ExecutionID), ingSvc.Evidence()); err != nil {
		t.Fatalf("EnrichExecution: %v", err)
	}

	// Stage 10: Local AI + RAG (deterministic fake Ollama HTTP server)
	validAIOut, _ := json.Marshal(ai.ModelOutput{
		SchemaVersion: ai.SchemaVersion,
		Summary:       "Grounded Stage 15 E2E summary.",
		Findings: []ai.Finding{
			{
				FindingID:              "F-S15-1",
				Title:                  "Sample evidence verified",
				Classification:         ai.KindObservation,
				FactualSummary:         "Sample artifact and execution telemetry were recorded.",
				SupportingEvidenceRefs: []string{string(ingRes.EvidenceID)},
			},
		},
	})
	aiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/tags":
			_ = json.NewEncoder(w).Encode(map[string]any{"models": []map[string]any{{"name": "granite4.1:3b", "digest": "sha256:s15"}}})
		case "/api/chat":
			_ = json.NewEncoder(w).Encode(map[string]any{"model": "granite4.1:3b", "done_reason": "stop", "message": map[string]string{"content": string(validAIOut)}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer aiSrv.Close()
	cfg.AI.Endpoint = aiSrv.URL

	aiAnalyzer, err := ai.NewAnalyzer(cfg, nil, ingSvc.Evidence(), intelStore)
	if err != nil {
		t.Fatalf("ai.NewAnalyzer: %v", err)
	}
	aiRec, err := aiAnalyzer.Analyze(ctx, ai.RetrieveFilter{CaseID: string(ingRes.Case.ID), ExecutionID: string(job.ExecutionID)})
	if err != nil || aiRec.Status != ai.StatusCompleted {
		t.Fatalf("Analyze failed: %+v, err=%v", aiRec, err)
	}

	// Stage 11: ATT&CK dataset + mapping + risk assessment
	dsStore, _ := attack.NewDatasetStore(cfg)
	dsPath := filepath.Join(root, "attack.json")
	_ = os.WriteFile(dsPath, []byte(`{"schema_version":"mantis.stage11.attack-dataset/v1","domain":"enterprise-attack","dataset_version":"v15.1","techniques":[{"id":"T1059","name":"Command and Scripting Interpreter","tactics":["execution"],"status":"active"}]}`), 0o600)
	if _, err := dsStore.ImportDatasetFile(ctx, dsPath); err != nil {
		t.Fatalf("ImportDatasetFile: %v", err)
	}
	mapper := attack.NewMapper(cfg, dsStore, ingSvc.Evidence())
	if _, err := mapper.MapExecution(ctx, string(ingRes.Case.ID), string(job.ExecutionID), nil); err != nil {
		t.Fatalf("MapExecution: %v", err)
	}
	assessor, _ := risk.NewAssessor(cfg, ingSvc.Evidence(), intelStore, mapper)
	riskRes, err := assessor.AssessExecution(ctx, string(ingRes.Case.ID), string(job.ExecutionID))
	if err != nil || riskRes.Status != risk.StatusCompleted {
		t.Fatalf("AssessExecution failed: %+v, err=%v", riskRes, err)
	}

	// Stage 12: XML Forensic Report + XSD validation + Digest verification
	gen, err := report.NewGenerator(cfg, "1.0.0-rc1", ingSvc.Cases(), ingSvc.Evidence(), intelStore, aiAnalyzer, mapper, assessor)
	if err != nil {
		t.Fatalf("report.NewGenerator: %v", err)
	}
	repMeta, _, err := gen.GenerateReport(ctx, report.GenerateRequest{CaseID: string(ingRes.Case.ID), ExecutionID: string(job.ExecutionID)})
	if err != nil || repMeta.ValidationStatus != "xsd_valid" {
		t.Fatalf("GenerateReport failed: %+v, err=%v", repMeta, err)
	}
	ver, err := gen.VerifyReport(ctx, repMeta.ReportID)
	if err != nil || !ver.ValidXSD || !ver.DigestValid {
		t.Fatalf("VerifyReport failed: %+v, err=%v", ver, err)
	}

	// Stage 13: Analyst API inspection
	hm := health.NewManager("1.0.0-rc1")
	analystSrv, err := analyst.NewServer(cfg, analyst.BuildMetadata{Version: "1.0.0-rc1"}, hm)
	if err != nil {
		t.Fatalf("analyst.NewServer: %v", err)
	}
	rr := httptest.NewRecorder()
	analystSrv.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/v1/cases/"+string(ingRes.Case.ID), nil))
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), repMeta.ReportID) {
		t.Fatalf("analyst case endpoint missing report: %d %s", rr.Code, rr.Body.String())
	}

	// Final check: all evidence items in case pass SHA-256 verification
	allEv, err := ingSvc.Evidence().ListByCase(ctx, ingRes.Case.ID)
	if err != nil || len(allEv) == 0 {
		t.Fatalf("ListByCase: %v", err)
	}
	for _, ev := range allEv {
		if err := ingSvc.Evidence().Verify(ctx, ev.ID); err != nil {
			t.Fatalf("Verify(%s) failed: %v", ev.ID, err)
		}
	}
}

func TestStage15GracefulDegradationWhenOptionalSubsystemsUnavailable(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	cfg := stage15Config(t, root)
	cfg.AI.Endpoint = "http://127.0.0.1:1" // unreachable local AI

	log, _ := logger.New(cfg.Logging, &bytes.Buffer{})
	ingSvc, _ := ingest.NewService(cfg, log)
	samplePath := filepath.Join(root, "s.bin")
	_ = os.WriteFile(samplePath, []byte("\x7fELF-degrade"), 0o600)
	ingRes, _ := ingSvc.IngestFile(ctx, samplePath)

	dsStore, _ := attack.NewDatasetStore(cfg)
	mapper := attack.NewMapper(cfg, dsStore, ingSvc.Evidence())
	if _, err := mapper.MapExecution(ctx, string(ingRes.Case.ID), "exec-none", nil); !errors.Is(err, attack.ErrDatasetNotLoaded) {
		t.Fatalf("expected ErrDatasetNotLoaded, got %v", err)
	}

	intelStore, _ := intel.NewStore(cfg)
	aiAnalyzer, _ := ai.NewAnalyzer(cfg, nil, ingSvc.Evidence(), intelStore)
	aiRec, err := aiAnalyzer.Analyze(ctx, ai.RetrieveFilter{CaseID: string(ingRes.Case.ID)})
	if err == nil || aiRec.Status != ai.StatusModelUnavailable {
		t.Fatalf("expected StatusModelUnavailable, got %+v (err=%v)", aiRec, err)
	}

	assessor, _ := risk.NewAssessor(cfg, ingSvc.Evidence(), intelStore, mapper)
	riskRes, _ := assessor.AssessExecution(ctx, string(ingRes.Case.ID), "exec-none")
	if riskRes.Status != risk.StatusInsufficientEvidence {
		t.Fatalf("expected insufficient_evidence, got %s", riskRes.Status)
	}

	gen, _ := report.NewGenerator(cfg, "1.0.0-rc1", ingSvc.Cases(), ingSvc.Evidence(), intelStore, aiAnalyzer, mapper, assessor)
	meta, _, err := gen.GenerateReport(ctx, report.GenerateRequest{CaseID: string(ingRes.Case.ID)})
	if err != nil {
		t.Fatalf("GenerateReport in degraded mode failed: %v", err)
	}
	if meta.CompletenessStatus == "complete" {
		t.Fatalf("degraded report must not be marked complete: %+v", meta)
	}
}
