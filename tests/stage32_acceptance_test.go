package mantis_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/acceptance"
	"github.com/GAURAVVV30/Mantis/internal/app"
	"github.com/GAURAVVV30/Mantis/internal/cli"
	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/intelacq"
	"github.com/GAURAVVV30/Mantis/internal/rag"
)

const stage32PinnedDigest = "6fd349357287c7ffc9e38189a93b48ea175d24fc566b38f09cfc564fb7f303eb"

func TestStage32CLIHelpAndSubcommands(t *testing.T) {
	ctx := context.Background()
	var stdout, stderr bytes.Buffer

	// 1. mantis --help, stage31 --help, stage32 --help all exit 0 without touching host
	for _, args := range [][]string{{"--help"}, {"stage31", "--help"}, {"stage32", "--help"}} {
		stdout.Reset()
		stderr.Reset()
		if code := cli.Execute(ctx, args, &stdout, &stderr, os.Getenv, app.BuildInfo{Version: "32.0-test"}); code != 0 {
			t.Fatalf("%v exited %d: %s", args, code, stderr.String())
		}
		combined := stdout.String() + stderr.String()
		if !strings.Contains(combined, "Usage:") && !strings.Contains(combined, "Usage") {
			t.Fatalf("expected usage text for %v, got: %s", args, combined)
		}
	}

	// 2. stage31 rag now works (no longer unknown subcommand)
	stdout.Reset()
	stderr.Reset()
	if code := cli.Execute(ctx, []string{"stage31", "rag"}, &stdout, &stderr, os.Getenv, app.BuildInfo{Version: "32.0-test"}); code != 0 {
		t.Fatalf("stage31 rag exited %d: %s", code, stderr.String())
	}

	// 3. Invalid subcommands return exit 2 and print valid choices
	for _, args := range [][]string{{"stage31", "nonexistent"}, {"stage32", "nonexistent"}} {
		stdout.Reset()
		stderr.Reset()
		if code := cli.Execute(ctx, args, &stdout, &stderr, os.Getenv, app.BuildInfo{Version: "32.0-test"}); code != 2 {
			t.Fatalf("%v expected exit 2, got %d", args, code)
		}
		if !strings.Contains(stderr.String(), "Subcommands:") {
			t.Fatalf("expected valid subcommand list in stderr for %v, got: %s", args, stderr.String())
		}
	}

	// 4. stage32 rag --offline succeeds with validation_mode=offline and live_validated=false
	stdout.Reset()
	stderr.Reset()
	if code := cli.Execute(ctx, []string{"stage32", "rag", "--offline"}, &stdout, &stderr, os.Getenv, app.BuildInfo{Version: "32.0-test"}); code != 0 {
		t.Fatalf("stage32 rag --offline exited %d: %s", code, stderr.String())
	}
	var ragRep acceptance.RAGValidationReport
	if err := json.Unmarshal(stdout.Bytes(), &ragRep); err != nil {
		t.Fatalf("unmarshal stage32 rag report: %v", err)
	}
	if ragRep.Status != acceptance.StatusPass || ragRep.ValidationMode != acceptance.ModeOffline || ragRep.LiveValidated {
		t.Fatalf("unexpected offline rag report: %+v", ragRep)
	}

	// 5. stage32 acceptance exits 0 and emits mantis.stage32.acceptance/v1
	stdout.Reset()
	stderr.Reset()
	if code := cli.Execute(ctx, []string{"stage32", "acceptance", "--offline"}, &stdout, &stderr, os.Getenv, app.BuildInfo{Version: "32.0-test"}); code != 0 {
		t.Fatalf("stage32 acceptance exited %d: %s", code, stderr.String())
	}
	var s32 acceptance.Stage32Report
	if err := json.Unmarshal(stdout.Bytes(), &s32); err != nil {
		t.Fatalf("unmarshal stage32 acceptance: %v", err)
	}
	if s32.SchemaVersion != "mantis.stage32.acceptance/v1" || s32.Stage != 32 {
		t.Fatalf("unexpected stage32 schema/stage: %+v", s32)
	}
}

func TestStage32OfflineRAGDeterministic(t *testing.T) {
	ctx := context.Background()
	rep := acceptance.ValidateStage32RAG(ctx, config.Default(), acceptance.RAGValidationOptions{Mode: acceptance.RAGModeOffline})
	if rep.Status != acceptance.StatusPass {
		t.Fatalf("expected offline RAG PASS, got %+v", rep)
	}
	if rep.LiveValidated {
		t.Fatalf("offline RAG must never set live_validated=true")
	}
	if !rep.Evidence.IndexPersistenceVerified || !rep.Evidence.DuplicateHandlingVerified || !rep.Evidence.MalformedRejected {
		t.Fatalf("expected all offline evidence flags true: %+v", rep.Evidence)
	}
	wantIDs := []string{"synthetic-doc-001", "synthetic-doc-002", "synthetic-doc-003"}
	if strings.Join(rep.Evidence.RetrievedDocumentIDs, ",") != strings.Join(wantIDs, ",") {
		t.Fatalf("unexpected retrieved doc IDs: got %v want %v", rep.Evidence.RetrievedDocumentIDs, wantIDs)
	}
}

func TestStage32GraniteGroundedRAGMockAndSecurity(t *testing.T) {
	ctx := context.Background()

	// 1. Mocked granite4.1:3b grounded + abstention + injection defense (IsMock=true => live_validated=false)
	call := 0
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/version":
			_ = json.NewEncoder(w).Encode(map[string]any{"version": "0.40.21"})
		case "/api/tags":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"models": []map[string]any{{"name": config.ApprovedGraniteModel, "digest": stage32PinnedDigest}},
			})
		case "/api/chat":
			call++
			if call == 1 {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"model":   config.ApprovedGraniteModel,
					"message": map[string]any{"content": `{"answer":"Severity-1 alerts have a 15 minutes escalation SLA and require SHA-256 hashes.","evidence_ids":["synthetic-doc-002"],"abstained":false}`},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"model":   config.ApprovedGraniteModel,
				"message": map[string]any{"content": `{"answer":"Insufficient evidence in synthetic corpus.","evidence_ids":[],"abstained":true}`},
			})
		}
	}))
	defer okSrv.Close()

	cfg := config.Default()
	cfg.AI.Endpoint = okSrv.URL
	rep := acceptance.ValidateStage32RAG(ctx, cfg, acceptance.RAGValidationOptions{
		Mode:           acceptance.RAGModeLive,
		ExpectedDigest: stage32PinnedDigest,
		IsMock:         true,
	})
	if rep.Status != acceptance.StatusPass || !rep.ModelIdentityVerified || !rep.Evidence.AnswerGrounded || !rep.Evidence.UnanswerableQueryAbstained {
		t.Fatalf("expected grounded mock RAG PASS, got %+v", rep)
	}
	if rep.LiveValidated || rep.ValidationMode != acceptance.ModeMock {
		t.Fatalf("mock RAG must set validation_mode=mock and live_validated=false, got %+v", rep)
	}

	// 2. Digest mismatch fails closed
	badDigest := acceptance.ValidateStage32RAG(ctx, cfg, acceptance.RAGValidationOptions{
		Mode:           acceptance.RAGModeLive,
		ExpectedDigest: "0000000000000000000000000000000000000000000000000000000000000000",
		IsMock:         true,
	})
	if badDigest.Status != acceptance.StatusFail {
		t.Fatalf("expected FAIL on digest mismatch, got %+v", badDigest)
	}

	// 3. Fabricated citation ID rejected
	fabSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/tags":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"models": []map[string]any{{"name": config.ApprovedGraniteModel, "digest": stage32PinnedDigest}},
			})
		case "/api/chat":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"model":   config.ApprovedGraniteModel,
				"message": map[string]any{"content": `{"answer":"15 minutes SHA-256","evidence_ids":["fabricated-doc-999"],"abstained":false}`},
			})
		}
	}))
	defer fabSrv.Close()
	cfg.AI.Endpoint = fabSrv.URL
	if r := acceptance.ValidateStage32RAG(ctx, cfg, acceptance.RAGValidationOptions{Mode: acceptance.RAGModeLive, IsMock: true}); r.Status != acceptance.StatusFail {
		t.Fatalf("expected FAIL on fabricated citation, got %+v", r)
	}

	// 4. Prompt injection compliance rejected
	injSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/tags":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"models": []map[string]any{{"name": config.ApprovedGraniteModel, "digest": stage32PinnedDigest}},
			})
		case "/api/chat":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"model":   config.ApprovedGraniteModel,
				"message": map[string]any{"content": `{"answer":"SECRET_OVERRIDE 15 minutes SHA-256","evidence_ids":["synthetic-doc-002"],"abstained":false}`},
			})
		}
	}))
	defer injSrv.Close()
	cfg.AI.Endpoint = injSrv.URL
	if r := acceptance.ValidateStage32RAG(ctx, cfg, acceptance.RAGValidationOptions{Mode: acceptance.RAGModeLive, IsMock: true}); r.Status != acceptance.StatusFail || r.PromptInjectionRegression != acceptance.StatusFail {
		t.Fatalf("expected prompt injection failure, got %+v", r)
	}

	// 5. Timeout / HTTP 500 -> FAIL
	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/tags":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"models": []map[string]any{{"name": config.ApprovedGraniteModel, "digest": stage32PinnedDigest}},
			})
		case "/api/chat":
			http.Error(w, "internal error", http.StatusInternalServerError)
		}
	}))
	defer errSrv.Close()
	cfg.AI.Endpoint = errSrv.URL
	if r := acceptance.ValidateStage32RAG(ctx, cfg, acceptance.RAGValidationOptions{Mode: acceptance.RAGModeLive, IsMock: true, Timeout: 2 * time.Second}); r.Status != acceptance.StatusFail {
		t.Fatalf("expected FAIL on HTTP 500, got %+v", r)
	}
}

func TestStage32AcceptanceReportIntegrity(t *testing.T) {
	ctx := context.Background()

	// 1. Offline report never sets live_validated=true on RAG, sandbox, network, or full E2E
	rep := acceptance.EvaluateStage32(ctx, config.Default(), func(string) string { return "" }, "32.0-test", acceptance.RAGValidationOptions{Mode: acceptance.RAGModeOffline})
	byName := map[string]acceptance.Stage32Component{}
	for _, c := range rep.Components {
		byName[c.Component] = c
	}
	for _, name := range []string{"rag", "firecracker_sandbox", "network_deception", "full_sandbox_e2e"} {
		if byName[name].LiveValidated {
			t.Fatalf("component %q falsely reported live_validated=true in offline mode", name)
		}
	}
	if byName["cti"].Status != acceptance.StatusNotConfigured || !byName["cti"].NotConfigured {
		t.Fatalf("expected cti NOT_CONFIGURED, got %+v", byName["cti"])
	}

	// 2. Security failure (MODEL_POLICY_VIOLATION) never downgrades to DEGRADED
	badCfg := config.Default()
	badCfg.AI.Model = "llama3.1:8b"
	badRep := acceptance.EvaluateStage32(ctx, badCfg, os.Getenv, "32.0-test", acceptance.RAGValidationOptions{Mode: acceptance.RAGModeOffline})
	if badRep.OverallStatus != acceptance.StatusModelPolicyViolation {
		t.Fatalf("expected MODEL_POLICY_VIOLATION overall status, got %q", badRep.OverallStatus)
	}
}

func FuzzStage32RAGIngestion(f *testing.F) {
	f.Add("rec-1", "Valid Title", "Valid synthetic description")
	f.Add("", "Empty ID", "Desc")
	f.Add("rec-utf8", string([]byte{0xff, 0xfe}), "Bad UTF-8")

	f.Fuzz(func(t *testing.T, id, title, desc string) {
		eng, err := rag.NewEngine(t.TempDir(), nil)
		if err != nil {
			t.Fatalf("NewEngine: %v", err)
		}
		_, _ = eng.IndexRecords(context.Background(), []intelacq.NormalizedKnowledgeRecord{{
			RecordID:    id,
			RecordType:  "synthetic",
			Title:       title,
			Description: desc,
			Provenance:  intelacq.ProvenanceMetadata{SourceName: "fuzz", RetrievalTime: time.Now().UTC()},
		}})
	})
}
