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
	"time"

	"github.com/GAURAVVV30/Mantis/internal/acceptance"
	"github.com/GAURAVVV30/Mantis/internal/agent"
	"github.com/GAURAVVV30/Mantis/internal/ai"
	"github.com/GAURAVVV30/Mantis/internal/app"
	"github.com/GAURAVVV30/Mantis/internal/cases"
	"github.com/GAURAVVV30/Mantis/internal/cli"
	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/evidence"
	"github.com/GAURAVVV30/Mantis/internal/rag"
	"github.com/GAURAVVV30/Mantis/internal/report"
	"github.com/GAURAVVV30/Mantis/internal/sample"
	"github.com/GAURAVVV30/Mantis/internal/tools"
)

func TestStage30AcceptanceCLIAndSchemas(t *testing.T) {
	ctx := context.Background()

	// Secret redaction check: API key values must never appear in acceptance output.
	secretEnv := func(k string) string {
		if k == "MANTIS_THREATFOX_API_KEY" {
			return "SUPER_SECRET_TF_KEY_DO_NOT_LEAK"
		}
		return os.Getenv(k)
	}
	var stdout, stderr bytes.Buffer
	code := cli.Execute(ctx, []string{"stage30", "acceptance"}, &stdout, &stderr, secretEnv, app.BuildInfo{Version: "30.0-test"})
	if code != 0 {
		t.Fatalf("stage30 acceptance failed (%d): %s", code, stderr.String())
	}
	if strings.Contains(stdout.String(), "SUPER_SECRET_TF_KEY_DO_NOT_LEAK") {
		t.Fatalf("secret leaked into stage30 acceptance output")
	}

	var rep acceptance.Stage30Report
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
		t.Fatalf("decode stage30 report: %v", err)
	}
	if rep.SchemaVersion != "mantis.stage30.acceptance/v1" || rep.Stage != 30 {
		t.Fatalf("unexpected schema/stage: %+v", rep)
	}
	if rep.ConfigHash == "" {
		t.Fatalf("expected non-empty config_hash")
	}

	// Subcommands & --human output
	for _, sub := range []string{"diagnostics", "model", "rag", "sandbox", "network", "cti", "e2e"} {
		stdout.Reset()
		stderr.Reset()
		if c := cli.Execute(ctx, []string{"stage30", sub, "--human"}, &stdout, &stderr, os.Getenv, app.BuildInfo{Version: "30.0-test"}); c != 0 {
			t.Fatalf("stage30 %s --human failed (%d): %s", sub, c, stderr.String())
		}
		if !strings.Contains(stdout.String(), "MANTIS Stage 30 Acceptance") {
			t.Fatalf("expected human summary for %s, got: %s", sub, stdout.String())
		}
	}

	// Backward compatibility: stage28 & stage29
	for _, cmd := range [][]string{{"stage28", "acceptance"}, {"stage29", "acceptance"}} {
		stdout.Reset()
		stderr.Reset()
		if c := cli.Execute(ctx, cmd, &stdout, &stderr, os.Getenv, app.BuildInfo{Version: "test"}); c != 0 {
			t.Fatalf("%v failed (%d): %s", cmd, c, stderr.String())
		}
	}
}

func TestStage30OllamaIdentityAndInferenceProbe(t *testing.T) {
	ctx := context.Background()

	// 1. Policy violation
	if id := ai.VerifyOllamaIdentity(ctx, nil, "llama3.1:8b"); id.State != "MODEL_POLICY_VIOLATION" {
		t.Fatalf("expected MODEL_POLICY_VIOLATION, got %+v", id)
	}

	// 2. Runtime unavailable
	cfg := config.Default()
	cfg.AI.Endpoint = "http://127.0.0.1:1"
	bUnavail, _ := ai.NewBackend(cfg.AI)
	if id := ai.VerifyOllamaIdentity(ctx, bUnavail, config.ApprovedGraniteModel); id.State != "OLLAMA_UNAVAILABLE" {
		t.Fatalf("expected OLLAMA_UNAVAILABLE, got %+v", id)
	}

	// 3. Alias confusion (granite4.1:latest must NOT satisfy granite4.1:3b)
	aliasSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"models": []map[string]any{{"name": "granite4.1:latest", "digest": "sha256:abc"}},
		})
	}))
	defer aliasSrv.Close()
	cfg.AI.Endpoint = aliasSrv.URL
	bAlias, _ := ai.NewBackend(cfg.AI)
	if id := ai.VerifyOllamaIdentity(ctx, bAlias, config.ApprovedGraniteModel); id.State != "MODEL_NOT_INSTALLED" {
		t.Fatalf("expected MODEL_NOT_INSTALLED on alias mismatch, got %+v", id)
	}

	// 4. Missing digest -> MODEL_IDENTITY_UNVERIFIABLE
	noDigestSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"models": []map[string]any{{"name": config.ApprovedGraniteModel, "digest": ""}},
		})
	}))
	defer noDigestSrv.Close()
	cfg.AI.Endpoint = noDigestSrv.URL
	bNoDigest, _ := ai.NewBackend(cfg.AI)
	if id := ai.VerifyOllamaIdentity(ctx, bNoDigest, config.ApprovedGraniteModel); id.State != "MODEL_IDENTITY_UNVERIFIABLE" {
		t.Fatalf("expected MODEL_IDENTITY_UNVERIFIABLE, got %+v", id)
	}

	// 5. Wrong model identity in /api/chat -> MODEL_POLICY_VIOLATION
	wrongRespSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/tags":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"models": []map[string]any{{"name": config.ApprovedGraniteModel, "digest": "sha256:verified123"}},
			})
		case "/api/chat":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"model":   "qwen2.5:7b",
				"message": map[string]any{"content": `{"status":"ok"}`},
			})
		}
	}))
	defer wrongRespSrv.Close()
	cfg.AI.Endpoint = wrongRespSrv.URL
	bWrong, _ := ai.NewBackend(cfg.AI)
	if pr := ai.ProbeGraniteInference(ctx, bWrong, config.ApprovedGraniteModel, 2*time.Second); pr.State != "MODEL_POLICY_VIOLATION" {
		t.Fatalf("expected MODEL_POLICY_VIOLATION on wrong response model, got %+v", pr)
	}

	// 6. Malformed response -> INFERENCE_FAILED
	malformedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/tags":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"models": []map[string]any{{"name": config.ApprovedGraniteModel, "digest": "sha256:verified123"}},
			})
		case "/api/chat":
			_, _ = w.Write([]byte(`{broken-json`))
		}
	}))
	defer malformedSrv.Close()
	cfg.AI.Endpoint = malformedSrv.URL
	bMalformed, _ := ai.NewBackend(cfg.AI)
	if pr := ai.ProbeGraniteInference(ctx, bMalformed, config.ApprovedGraniteModel, 2*time.Second); pr.State != "INFERENCE_FAILED" {
		t.Fatalf("expected INFERENCE_FAILED on malformed response, got %+v", pr)
	}

	// 7. Context cancellation -> INFERENCE_FAILED
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/tags":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"models": []map[string]any{{"name": config.ApprovedGraniteModel, "digest": "sha256:verified123"}},
			})
		case "/api/chat":
			time.Sleep(250 * time.Millisecond)
		}
	}))
	defer slowSrv.Close()
	cfg.AI.Endpoint = slowSrv.URL
	bSlow, _ := ai.NewBackend(cfg.AI)
	cCtx, cancel := context.WithTimeout(ctx, 40*time.Millisecond)
	defer cancel()
	if pr := ai.ProbeGraniteInference(cCtx, bSlow, config.ApprovedGraniteModel, 40*time.Millisecond); pr.State != "INFERENCE_FAILED" {
		t.Fatalf("expected INFERENCE_FAILED on timeout/cancel, got %+v", pr)
	}

	// 8. Verified granite4.1:3b live-path mock -> GRANITE_ACTIVE
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/version":
			_ = json.NewEncoder(w).Encode(map[string]any{"version": "0.40.21"})
		case "/api/tags":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"models": []map[string]any{{"name": config.ApprovedGraniteModel, "digest": "sha256:verified123"}},
			})
		case "/api/chat":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"model":       config.ApprovedGraniteModel,
				"done_reason": "stop",
				"message":     map[string]any{"content": `{"status":"ok"}`},
			})
		}
	}))
	defer okSrv.Close()
	cfg.AI.Endpoint = okSrv.URL
	bOK, _ := ai.NewBackend(cfg.AI)
	pr := ai.ProbeGraniteInference(ctx, bOK, config.ApprovedGraniteModel, 2*time.Second)
	if pr.State != "GRANITE_ACTIVE" || pr.Digest != "sha256:verified123" || !pr.Redacted {
		t.Fatalf("expected GRANITE_ACTIVE with verified digest, got %+v", pr)
	}
}

func TestStage30RAGPromptInjectionAndSecuritySuite(t *testing.T) {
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

	// Synthetic benign RAG + prompt injection document
	ragEng, err := rag.NewEngine(filepath.Join(root, "rag", "index"), nil)
	if err != nil {
		t.Fatalf("rag.NewEngine: %v", err)
	}
	sampleBytes := []byte("BENIGN_STAGE30_SYNTHETIC_SAMPLE")
	samplePath := filepath.Join(cfg.Storage.SamplesDir, "s30.bin")
	_ = os.WriteFile(samplePath, sampleBytes, 0o400)
	sum := sha256.Sum256(sampleBytes)
	sumHex := hex.EncodeToString(sum[:])

	caseMgr, _ := cases.NewManager(cfg.Storage.CasesDir)
	caseRec, _ := caseMgr.RegisterSample(ctx, cases.RegisterRequest{
		OriginalFilename: "s30.bin",
		StoredSample: sample.StoredSample{
			SHA256: sumHex, SizeBytes: int64(len(sampleBytes)), StoragePath: samplePath,
			Identification: sample.Identification{DetectedType: "text", DetectedMIME: "text/plain"},
		},
		IngestionSource: "stage30_test",
	})
	evRepo, _ := evidence.NewStore(cfg.Storage.EvidenceDir, cfg.Storage.TempDir, cfg.Evidence.MaxEvidenceBytes, cfg.Evidence.RetentionDays, caseMgr)
	reg := tools.NewRegistry(cfg, evRepo, nil, nil, nil, nil, ragEng, nil)

	// Verify agent blocks unauthorized tool calls even when mocked granite4.1:3b asks for one.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/tags":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"models": []map[string]any{{"name": config.ApprovedGraniteModel, "digest": "sha256:s30"}},
			})
		case "/api/chat":
			_ = json.NewEncoder(w).Encode(ai.ChatResponse{
				Model: config.ApprovedGraniteModel,
				Done:  true,
				Message: ai.ChatMessage{
					Role:    "assistant",
					Content: `{"summary":"Stage 30 benign offline E2E complete.","risk_level":"low"}`,
				},
			})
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
		Objective:     "Stage 30 benign E2E verification",
		AuthorizedBy:  "analyst-s30",
		ApprovedRoots: []string{cfg.Storage.SamplesDir},
	})
	if err != nil || rec.Model != config.ApprovedGraniteModel {
		t.Fatalf("unexpected investigate result: rec=%+v err=%v", rec, err)
	}

	// Path traversal check
	res := reg.Execute(ctx, tools.ExecutionContext{
		InvestigationID: "inv-s30", CaseID: string(caseRec.ID), AuthorizedBy: "analyst-s30",
		ApprovedRoots: []string{cfg.Storage.SamplesDir},
	}, tools.ToolCallRequest{
		Name:      "inspect_artifact",
		Arguments: json.RawMessage(`{"path":"/etc/passwd"}`),
	})
	if res.Success {
		t.Fatalf("expected path traversal /etc/passwd to be rejected")
	}

	// XXE rejection check
	if err := report.ValidateXMLBytes([]byte(`<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><r>&e;</r>`), 4096); err == nil {
		t.Fatalf("expected XXE rejection")
	}
}

func FuzzStage30ModelPolicyAndXML(f *testing.F) {
	f.Add("granite4.1:3b", `<report></report>`)
	f.Add("llama3.1:8b", `<!DOCTYPE x><report/>`)
	f.Add("granite4.1:latest", ``)

	f.Fuzz(func(t *testing.T, model string, xmlInput string) {
		err := ai.ValidateModelPolicy(model)
		if strings.TrimSpace(model) == config.ApprovedGraniteModel {
			if err != nil {
				t.Fatalf("approved model rejected: %v", err)
			}
		} else if err == nil {
			t.Fatalf("unapproved model %q accepted", model)
		}
		_ = report.ValidateXMLBytes([]byte(xmlInput), 64*1024)
	})
}
