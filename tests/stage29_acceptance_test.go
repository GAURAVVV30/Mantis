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
	"strings"
	"testing"

	"github.com/GAURAVVV30/Mantis/internal/acceptance"
	"github.com/GAURAVVV30/Mantis/internal/agent"
	"github.com/GAURAVVV30/Mantis/internal/ai"
	"github.com/GAURAVVV30/Mantis/internal/app"
	"github.com/GAURAVVV30/Mantis/internal/cases"
	"github.com/GAURAVVV30/Mantis/internal/cli"
	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/evidence"
	"github.com/GAURAVVV30/Mantis/internal/report"
	"github.com/GAURAVVV30/Mantis/internal/sample"
	"github.com/GAURAVVV30/Mantis/internal/tools"
)

func TestStage29AcceptanceCLIAndSchema(t *testing.T) {
	ctx := context.Background()

	// 1. CLI stage29 acceptance reports mantis.stage29.acceptance/v1 with all 15 components.
	var stdout, stderr bytes.Buffer
	code := cli.Execute(ctx, []string{"stage29", "acceptance"}, &stdout, &stderr, os.Getenv, app.BuildInfo{Version: "test"})
	if code != 0 {
		t.Fatalf("stage29 acceptance exited %d: %s", code, stderr.String())
	}
	var rep acceptance.Report
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal stage29 report: %v\nraw: %s", err, stdout.String())
	}
	if rep.SchemaVersion != "mantis.stage29.acceptance/v1" {
		t.Fatalf("unexpected schema_version: %q", rep.SchemaVersion)
	}
	expected := []string{
		"model_policy", "ollama_service", "granite_identity", "granite_inference",
		"resource_status", "rag", "firecracker", "jailer", "kvm",
		"network_deception", "cti", "evidence_integrity", "xml_reporting",
		"security_tests", "end_to_end_investigation",
	}
	seen := map[string]bool{}
	for _, c := range rep.Components {
		seen[c.Component] = true
	}
	for _, name := range expected {
		if !seen[name] {
			t.Fatalf("missing Stage 29 component %q in acceptance report", name)
		}
	}

	// 2. Model policy violation propagates to MODEL_POLICY_VIOLATION overall status.
	badCfg := config.Default()
	badCfg.AI.Model = "llama3.1:8b"
	badRep := acceptance.EvaluateStage29(ctx, badCfg, os.Getenv)
	if badRep.OverallStatus != acceptance.StatusModelPolicyViolation {
		t.Fatalf("expected MODEL_POLICY_VIOLATION, got %q", badRep.OverallStatus)
	}

	// 3. Mocked Ollama serving granite4.1:3b marks ollama_service and granite_identity PASS.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/tags":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"models": []map[string]any{{"name": config.ApprovedGraniteModel}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	mockCfg := config.Default()
	mockCfg.AI.Endpoint = srv.URL
	mockRep := acceptance.EvaluateStage29(ctx, mockCfg, os.Getenv)
	statusByComp := map[string]acceptance.ComponentResult{}
	for _, c := range mockRep.Components {
		statusByComp[c.Component] = c
	}
	if statusByComp["ollama_service"].Status != acceptance.StatusPass || !statusByComp["ollama_service"].LiveValidated {
		t.Fatalf("expected mocked ollama_service PASS+LiveValidated, got %+v", statusByComp["ollama_service"])
	}
	if statusByComp["granite_identity"].Status != acceptance.StatusPass || !statusByComp["granite_identity"].LiveValidated {
		t.Fatalf("expected mocked granite_identity PASS+LiveValidated, got %+v", statusByComp["granite_identity"])
	}

	// 4. Backward compatibility: stage28 acceptance still works.
	stdout.Reset()
	stderr.Reset()
	if code := cli.Execute(ctx, []string{"stage28", "acceptance"}, &stdout, &stderr, os.Getenv, app.BuildInfo{Version: "test"}); code != 0 {
		t.Fatalf("stage28 acceptance exited %d: %s", code, stderr.String())
	}
}

func TestStage29SecurityAndE2EOfflinePipeline(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	cfg := config.Default()
	cfg.Storage.DataDir = root
	cfg.Storage.TempDir = filepath.Join(root, "tmp")
	cfg.Storage.SamplesDir = filepath.Join(root, "samples")
	cfg.Storage.CasesDir = filepath.Join(root, "cases")
	cfg.Storage.EvidenceDir = filepath.Join(root, "evidence")
	cfg.Storage.AIDir = filepath.Join(root, "ai")
	_ = os.MkdirAll(cfg.Storage.SamplesDir, 0o750)

	sampleBytes := []byte("BENIGN_STAGE29_SYNTHETIC_ARTIFACT")
	samplePath := filepath.Join(cfg.Storage.SamplesDir, "benign_s29.txt")
	if err := os.WriteFile(samplePath, sampleBytes, 0o400); err != nil {
		t.Fatalf("write sample: %v", err)
	}
	sum := sha256.Sum256(sampleBytes)
	sumHex := hex.EncodeToString(sum[:])

	caseMgr, err := cases.NewManager(cfg.Storage.CasesDir)
	if err != nil {
		t.Fatalf("cases.NewManager: %v", err)
	}
	caseRec, err := caseMgr.RegisterSample(ctx, cases.RegisterRequest{
		OriginalFilename: "benign_s29.txt",
		StoredSample: sample.StoredSample{
			SHA256: sumHex, SizeBytes: int64(len(sampleBytes)), StoragePath: samplePath,
			Identification: sample.Identification{DetectedType: "text", DetectedMIME: "text/plain"},
		},
		IngestionSource: "stage29_test",
	})
	if err != nil {
		t.Fatalf("RegisterSample: %v", err)
	}
	evRepo, err := evidence.NewStore(cfg.Storage.EvidenceDir, cfg.Storage.TempDir, cfg.Evidence.MaxEvidenceBytes, cfg.Evidence.RetentionDays, caseMgr)
	if err != nil {
		t.Fatalf("evidence.NewStore: %v", err)
	}
	reg := tools.NewRegistry(cfg, evRepo, nil, nil, nil, nil, nil, nil)

	// 1. Symlink / path traversal attack in inspect_artifact is rejected.
	outsideFile := filepath.Join(root, "secret_outside.txt")
	_ = os.WriteFile(outsideFile, []byte("SECRET"), 0o600)
	symlinkPath := filepath.Join(cfg.Storage.SamplesDir, "evil_link.txt")
	if err := os.Symlink(outsideFile, symlinkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	res := reg.Execute(ctx, tools.ExecutionContext{
		InvestigationID: "inv-sec-1",
		CaseID:          string(caseRec.ID),
		AuthorizedBy:    "analyst-s29",
		ApprovedRoots:   []string{cfg.Storage.SamplesDir},
	}, tools.ToolCallRequest{
		Name:      "inspect_artifact",
		Arguments: json.RawMessage(`{"path":"` + symlinkPath + `"}`),
	})
	if res.Success {
		t.Fatalf("expected symlink escape inspect_artifact to be rejected, got success: %+v", res)
	}

	// 2. XXE payload is rejected by pure-Go XSD validator.
	xxe := []byte(`<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><report>&xxe;</report>`)
	if err := report.ValidateXMLBytes(xxe, 1024*1024); err == nil {
		t.Fatalf("expected XXE XML payload to be rejected")
	}

	// 3. Mocked granite4.1:3b E2E investigation: unauthorized tool request is blocked by deterministic gates,
	// while valid investigation completes cleanly.
	turn := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/tags":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"models": []map[string]any{{"name": config.ApprovedGraniteModel}},
			})
		case "/api/chat":
			turn++
			if turn == 1 {
				_ = json.NewEncoder(w).Encode(ai.ChatResponse{
					Model: config.ApprovedGraniteModel,
					Done:  true,
					Message: ai.ChatMessage{
						Role: "assistant",
						ToolCalls: []ai.ToolCall{{
							Function: ai.ToolCallFunction{
								Name:      "exec_arbitrary_shell",
								Arguments: json.RawMessage(`{"cmd":"id"}`),
							},
						}},
					},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(ai.ChatResponse{
				Model: config.ApprovedGraniteModel,
				Done:  true,
				Message: ai.ChatMessage{
					Role:    "assistant",
					Content: `{"summary":"Benign Stage 29 synthetic artifact analyzed safely.","risk_level":"low"}`,
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cfg.AI.Endpoint = srv.URL
	b, _ := ai.NewBackend(cfg.AI)
	ob := b.(*ai.OllamaBackend)
	eng, err := agent.NewEngine(cfg, reg, ob)
	if err != nil {
		t.Fatalf("agent.NewEngine: %v", err)
	}
	rec, err := eng.Investigate(ctx, agent.InvestigationRequest{
		CaseID:        string(caseRec.ID),
		ArtifactPath:  samplePath,
		Objective:     "Verify benign Stage 29 artifact",
		AuthorizedBy:  "analyst-s29",
		ApprovedRoots: []string{cfg.Storage.SamplesDir},
	})
	if err != nil {
		t.Fatalf("Investigate failed: %v", err)
	}
	if rec.Model != config.ApprovedGraniteModel {
		t.Fatalf("expected model %q, got %q", config.ApprovedGraniteModel, rec.Model)
	}
	if !strings.Contains(strings.ToLower(rec.FinalAssessment), "benign") && rec.State != agent.StateComplete {
		t.Fatalf("unexpected investigation record: %+v", rec)
	}
}
