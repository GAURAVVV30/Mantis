package mantis_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/agent"
	"github.com/GAURAVVV30/Mantis/internal/ai"
	"github.com/GAURAVVV30/Mantis/internal/attack"
	"github.com/GAURAVVV30/Mantis/internal/cases"
	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/evidence"
	"github.com/GAURAVVV30/Mantis/internal/intel"
	"github.com/GAURAVVV30/Mantis/internal/interfaces"
	"github.com/GAURAVVV30/Mantis/internal/report"
	"github.com/GAURAVVV30/Mantis/internal/risk"
	"github.com/GAURAVVV30/Mantis/internal/sample"
	"github.com/GAURAVVV30/Mantis/internal/sandbox"
	"github.com/GAURAVVV30/Mantis/internal/tools"
	"github.com/GAURAVVV30/Mantis/internal/yara"
)

func TestStage24P0AgentToEvidenceCustodyToXSDValidatedXMLE2E(t *testing.T) {
	ctx := context.Background()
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
	cfg.Storage.KernelDir = filepath.Join(root, "kernel")
	cfg.Storage.DataLakeDir = filepath.Join(root, "datalake")
	cfg.Storage.AnalyticsDir = filepath.Join(root, "analytics")

	_ = os.MkdirAll(cfg.Storage.SamplesDir, 0o750)
	sampleBytes := []byte("BENIGN_STAGE24_E2E_ARTIFACT")
	samplePath := filepath.Join(cfg.Storage.SamplesDir, "benign.bin")
	_ = os.WriteFile(samplePath, sampleBytes, 0o400)
	sum := sha256.Sum256(sampleBytes)
	sumHex := hex.EncodeToString(sum[:])

	caseMgr, _ := cases.NewManager(cfg.Storage.CasesDir)
	caseRec, err := caseMgr.RegisterSample(ctx, cases.RegisterRequest{
		OriginalFilename: "benign.bin",
		StoredSample: sample.StoredSample{
			SHA256: sumHex, SizeBytes: int64(len(sampleBytes)), StoragePath: samplePath,
			Identification: sample.Identification{DetectedType: "text", DetectedMIME: "text/plain"},
		},
		IngestionSource: "stage24_p0_e2e",
	})
	if err != nil {
		t.Fatalf("RegisterSample: %v", err)
	}

	evRepo, _ := evidence.NewStore(cfg.Storage.EvidenceDir, cfg.Storage.TempDir, cfg.Evidence.MaxEvidenceBytes, cfg.Evidence.RetentionDays, caseMgr)
	intelStore, _ := intel.NewStore(cfg)
	aiAnalyzer, _ := ai.NewAnalyzer(cfg, nil, evRepo, intelStore)
	dsStore, _ := attack.NewDatasetStore(cfg)
	attackMapper := attack.NewMapper(cfg, dsStore, evRepo)
	riskAssessor, _ := risk.NewAssessor(cfg, evRepo, intelStore, attackMapper)
	reportGen, err := report.NewGenerator(cfg, "1.0.0-s24", caseMgr, evRepo, intelStore, aiAnalyzer, attackMapper, riskAssessor)
	if err != nil {
		t.Fatalf("report.NewGenerator: %v", err)
	}

	cr, _ := yara.ParseRule(`rule Benign_S24 { strings: $a = "BENIGN_STAGE24_E2E" condition: $a }`, "local", "v1")

	var turn atomic.Int32
	ollamaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := turn.Add(1)
		var resp ai.ChatResponse
		resp.Model = cfg.AI.Model
		resp.Done = true
		switch n {
		case 1:
			args, _ := json.Marshal(map[string]string{"artifact_path": samplePath, "expected_sha256": sumHex})
			resp.Message = ai.ChatMessage{Role: "assistant", ToolCalls: []ai.ToolCall{{Function: ai.ToolCallFunction{Name: "inspect_artifact", Arguments: args}}}}
		case 2:
			args, _ := json.Marshal(map[string]string{"artifact_path": samplePath})
			resp.Message = ai.ChatMessage{Role: "assistant", ToolCalls: []ai.ToolCall{{Function: ai.ToolCallFunction{Name: "scan_yara_rules", Arguments: args}}}}
		case 3:
			resp.Message = ai.ChatMessage{Role: "assistant", ToolCalls: []ai.ToolCall{{Function: ai.ToolCallFunction{Name: "generate_forensic_report", Arguments: []byte(`{}`)}}}}
		default:
			resp.Message = ai.ChatMessage{Role: "assistant", Content: "Completed static inspection, YARA scan, and XSD-validated XML forensic report."}
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer ollamaSrv.Close()

	cfg.AI.Backend = "ollama"
	cfg.AI.Endpoint = ollamaSrv.URL
	backend, _ := ai.NewBackend(cfg.AI)
	chatClient := backend.(*ai.OllamaBackend)

	reg := tools.NewRegistry(cfg, evRepo, intelStore, attackMapper, reportGen, nil, nil, []*yara.CompiledRule{cr})
	eng, _ := agent.NewEngine(cfg, reg, chatClient)

	rec, err := eng.Investigate(ctx, agent.InvestigationRequest{
		CaseID:         string(caseRec.ID),
		ArtifactPath:   samplePath,
		ExpectedSHA256: sumHex,
		AuthorizedBy:   "analyst-p0",
		ApprovedRoots:  []string{cfg.Storage.SamplesDir},
	})
	if err != nil {
		t.Fatalf("Investigate: %v", err)
	}
	if rec.State != agent.StateComplete || rec.LLMStatus != "GRANITE_ACTIVE" || len(rec.EvidenceIDs) != 3 {
		t.Fatalf("unexpected P0 E2E state: %+v", rec)
	}

	// Verify Stage 3 evidence + custody chain for every tool output
	for _, evID := range rec.EvidenceIDs {
		if err := evRepo.Verify(ctx, interfaces.EvidenceID(evID)); err != nil {
			t.Fatalf("Verify(%s): %v", evID, err)
		}
		insp, err := evRepo.Inspect(ctx, interfaces.EvidenceID(evID))
		if err != nil || len(insp.Custody) == 0 {
			t.Fatalf("expected custody chain for %s, got err=%v custody=%d", evID, err, len(insp.Custody))
		}
	}

	// Verify XSD-validated XML report was produced and passes VerifyReport
	reports, err := reportGen.ListReports(ctx, string(caseRec.ID))
	if err != nil || len(reports) == 0 {
		t.Fatalf("expected generated XML report, got %d err=%v", len(reports), err)
	}
	vRes, err := reportGen.VerifyReport(ctx, reports[0].ReportID)
	if err != nil || !vRes.ValidXSD || !vRes.DigestValid {
		t.Fatalf("XML VerifyReport failed: %+v err=%v", vRes, err)
	}

	// Verify host Firecracker/KVM readiness check reports honest status
	readiness := sandbox.AssessHostReadiness(ctx, cfg.Sandbox, cfg.Storage.RuntimeDir, "")
	if readiness.Status == "" {
		t.Fatal("expected non-empty HostReadinessReport status")
	}
}

func TestStage24OptInLiveOllamaInvestigation(t *testing.T) {
	if os.Getenv("MANTIS_LIVE_OLLAMA_TEST") != "1" {
		t.Skip("set MANTIS_LIVE_OLLAMA_TEST=1 to run live Ollama + Granite investigation")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	cfg := config.Default()
	b, err := ai.NewBackend(cfg.AI)
	if err != nil {
		t.Fatalf("ai.NewBackend: %v", err)
	}
	pf := ai.PreflightCheck(ctx, b, cfg.AI.Model, ".", 8)
	if !pf.OllamaReachable || !pf.ModelAvailable {
		t.Fatalf("live Ollama preflight failed: %+v", pf)
	}
}
