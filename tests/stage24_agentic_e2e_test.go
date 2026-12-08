package mantis_test

import (
	"bytes"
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
	"github.com/GAURAVVV30/Mantis/internal/analyst"
	"github.com/GAURAVVV30/Mantis/internal/cases"
	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/evidence"
	"github.com/GAURAVVV30/Mantis/internal/health"
	"github.com/GAURAVVV30/Mantis/internal/intel"
	"github.com/GAURAVVV30/Mantis/internal/intelacq"
	"github.com/GAURAVVV30/Mantis/internal/interfaces"
	"github.com/GAURAVVV30/Mantis/internal/rag"
	"github.com/GAURAVVV30/Mantis/internal/sample"
	"github.com/GAURAVVV30/Mantis/internal/tools"
	"github.com/GAURAVVV30/Mantis/internal/yara"
)

func TestGraniteOllamaToolCallingAndAgenticInvestigationE2E(t *testing.T) {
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
	sampleBytes := []byte("HARMLESS_SYNTHETIC_FIXTURE C2_BEACON_TEST")
	samplePath := filepath.Join(cfg.Storage.SamplesDir, "fixture.bin")
	_ = os.WriteFile(samplePath, sampleBytes, 0o400)
	sum := sha256.Sum256(sampleBytes)
	sumHex := hex.EncodeToString(sum[:])

	caseMgr, _ := cases.NewManager(cfg.Storage.CasesDir)
	caseRec, err := caseMgr.RegisterSample(ctx, cases.RegisterRequest{
		OriginalFilename: "fixture.bin",
		StoredSample: sample.StoredSample{
			SHA256:      sumHex,
			SizeBytes:   int64(len(sampleBytes)),
			StoragePath: samplePath,
			Identification: sample.Identification{
				DetectedType: "text",
				DetectedMIME: "text/plain",
			},
		},
		IngestionSource: "stage24_e2e",
	})
	if err != nil {
		t.Fatalf("RegisterSample: %v", err)
	}
	evRepo, _ := evidence.NewStore(cfg.Storage.EvidenceDir, cfg.Storage.TempDir, cfg.Evidence.MaxEvidenceBytes, cfg.Evidence.RetentionDays, caseMgr)
	intelStore, _ := intel.NewStore(cfg)

	// Index synthetic YARA + RAG record
	cr, _ := yara.ParseRule(`rule Synth_Beacon { strings: $a = "C2_BEACON_TEST" condition: $a }`, "signator_rules", "v1")
	ragEng, _ := rag.NewEngine(filepath.Join(root, "rag"), nil)
	_, _ = ragEng.IndexRecords(ctx, []intelacq.NormalizedKnowledgeRecord{
		{
			RecordID:    "tf:1",
			RecordType:  "threatfox_ioc",
			Title:       "Synthetic Beacon IOC",
			Description: "Matches C2_BEACON_TEST fixture",
			ExactKeys:   []string{sumHex},
			Provenance:  intelacq.ProvenanceMetadata{SourceName: intelacq.SourceThreatFox, SourceObjectID: "1", RetrievalTime: time.Now().UTC()},
		},
	})

	// Mock Ollama /api/chat server simulating Granite multi-step tool calling
	var turn atomic.Int32
	ollamaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/chat" {
			http.NotFound(w, r)
			return
		}
		n := turn.Add(1)
		var resp ai.ChatResponse
		resp.Model = cfg.AI.Model
		resp.Done = true
		switch n {
		case 1:
			args, _ := json.Marshal(map[string]string{"artifact_path": samplePath, "expected_sha256": sumHex})
			resp.Message = ai.ChatMessage{
				Role:      "assistant",
				ToolCalls: []ai.ToolCall{{Function: ai.ToolCallFunction{Name: "inspect_artifact", Arguments: args}}},
			}
		case 2:
			args, _ := json.Marshal(map[string]string{"artifact_path": samplePath})
			resp.Message = ai.ChatMessage{
				Role:      "assistant",
				ToolCalls: []ai.ToolCall{{Function: ai.ToolCallFunction{Name: "scan_yara_rules", Arguments: args}}},
			}
		case 3:
			args, _ := json.Marshal(map[string]any{"query": sumHex, "top_k": 3})
			resp.Message = ai.ChatMessage{
				Role:      "assistant",
				ToolCalls: []ai.ToolCall{{Function: ai.ToolCallFunction{Name: "search_threat_intelligence", Arguments: args}}},
			}
		default:
			resp.Message = ai.ChatMessage{
				Role:    "assistant",
				Content: "Confirmed static inspection, YARA Synth_Beacon match, and exact ThreatFox RAG hit.",
			}
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer ollamaSrv.Close()

	cfg.AI.Backend = "ollama"
	cfg.AI.Endpoint = ollamaSrv.URL
	backend, err := ai.NewBackend(cfg.AI)
	if err != nil {
		t.Fatalf("ai.NewBackend: %v", err)
	}
	chatClient := backend.(*ai.OllamaBackend)

	reg := tools.NewRegistry(cfg, evRepo, intelStore, nil, nil, nil, ragEng, []*yara.CompiledRule{cr})
	eng, err := agent.NewEngine(cfg, reg, chatClient)
	if err != nil {
		t.Fatalf("agent.NewEngine: %v", err)
	}

	rec, err := eng.Investigate(ctx, agent.InvestigationRequest{
		CaseID:         string(caseRec.ID),
		ArtifactPath:   samplePath,
		ExpectedSHA256: sumHex,
		AuthorizedBy:   "analyst-e2e",
		ApprovedRoots:  []string{cfg.Storage.SamplesDir},
	})
	if err != nil {
		t.Fatalf("Investigate: %v", err)
	}
	if rec.State != agent.StateComplete || rec.ToolCallsUsed != 3 || len(rec.EvidenceIDs) != 3 {
		t.Fatalf("unexpected investigation outcome: state=%s calls=%d ev=%d stop=%s", rec.State, rec.ToolCallsUsed, len(rec.EvidenceIDs), rec.StopReason)
	}

	// Verify Stage 3 evidence integrity for all tool outputs persisted by the registry
	for _, evID := range rec.EvidenceIDs {
		if err := evRepo.Verify(ctx, interfaces.EvidenceID(evID)); err != nil {
			t.Fatalf("Stage 3 Verify failed for %s: %v", evID, err)
		}
	}

	// Verify Go policy blocks unknown/shell tool calls & unauthorized sandbox execution
	badTool := reg.Execute(ctx, tools.ExecutionContext{CaseID: string(caseRec.ID), ApprovedRoots: []string{cfg.Storage.SamplesDir}}, tools.ToolCallRequest{
		Name: "execute_shell", Arguments: []byte(`{"cmd":"id"}`),
	})
	if badTool.Success || badTool.ErrorCategory != "unknown_tool" {
		t.Fatalf("expected execute_shell rejected, got %+v", badTool)
	}
	unauthSB := reg.Execute(ctx, tools.ExecutionContext{CaseID: string(caseRec.ID), AuthorizedBy: "ai:granite", AllowSandbox: false}, tools.ToolCallRequest{
		Name: "submit_to_sandbox", Arguments: []byte(`{}`),
	})
	if unauthSB.Success || unauthSB.ErrorCategory != "unauthorized" {
		t.Fatalf("expected unauthorized sandbox rejected, got %+v", unauthSB)
	}

	// Verify Analyst API endpoints for Stage 24 investigations & knowledge
	hm := health.NewManager("1.0.0-s24")
	srv, err := analyst.NewServer(cfg, analyst.BuildMetadata{Version: "1.0.0-s24", Commit: "dev", Platform: "linux/amd64"}, hm)
	if err != nil {
		t.Fatalf("analyst.NewServer: %v", err)
	}
	for _, path := range []string{"/api/v1/knowledge/status", "/api/v1/knowledge/search?q=T1055", "/api/v1/investigations/" + rec.InvestigationID} {
		r := httptest.NewRecorder()
		srv.Handler().ServeHTTP(r, httptest.NewRequest(http.MethodGet, path, nil))
		if r.Code != http.StatusOK {
			t.Fatalf("GET %s: %d %s", path, r.Code, r.Body.String())
		}
	}

	// Verify offline fallback when chat backend is nil
	engFallback, _ := agent.NewEngine(cfg, reg, nil)
	fbRec, err := engFallback.Investigate(ctx, agent.InvestigationRequest{
		CaseID:        string(caseRec.ID),
		ArtifactPath:  samplePath,
		AuthorizedBy:  "analyst-e2e",
		ApprovedRoots: []string{cfg.Storage.SamplesDir},
	})
	if err != nil || fbRec.State != agent.StateComplete || fbRec.StopReason != "deterministic_fallback_ollama_unavailable" {
		t.Fatalf("expected deterministic fallback, got %+v err=%v", fbRec, err)
	}
	_ = bytes.NewReader(nil)
}
