package mantis_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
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
	"github.com/GAURAVVV30/Mantis/internal/sample"
	"github.com/GAURAVVV30/Mantis/internal/tools"
)

func TestStage28SingleModelPolicyEnforcementAndCLI(t *testing.T) {
	ctx := context.Background()

	// 1. Config validation rejects alternative models
	for _, forbidden := range []string{"llama3.1:8b", "granite3.2:8b", "qwen2.5:7b", "gemma2:9b", ""} {
		cfg := config.Default()
		cfg.AI.Model = forbidden
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "MODEL_POLICY_VIOLATION") {
			t.Fatalf("expected MODEL_POLICY_VIOLATION for %q, got: %v", forbidden, err)
		}
	}

	// 2. PreflightCheck, ChatWithTools, Generate reject alternative models
	cfg := config.Default()
	b, _ := ai.NewBackend(cfg.AI)
	ob := b.(*ai.OllamaBackend)
	pf := ai.PreflightCheck(ctx, ob, "granite3.2:8b", ".", 6)
	if pf.ExecutionMode != "MODEL_POLICY_VIOLATION" {
		t.Fatalf("expected MODEL_POLICY_VIOLATION from PreflightCheck, got %+v", pf)
	}
	if _, err := ob.ChatWithTools(ctx, ai.ChatRequest{Model: "llama3.1:8b"}); !errors.Is(err, ai.ErrModelPolicyViolation) {
		t.Fatalf("expected ErrModelPolicyViolation in ChatWithTools, got: %v", err)
	}
	if _, err := ob.Generate(ctx, ai.GenerateRequest{Model: "qwen2.5:7b"}); !errors.Is(err, ai.ErrModelPolicyViolation) {
		t.Fatalf("expected ErrModelPolicyViolation in Generate, got: %v", err)
	}

	// 3. Agent Investigate fails closed on unapproved model (never falls back to another model)
	root := t.TempDir()
	cfg.Storage.DataDir = root
	cfg.Storage.TempDir = filepath.Join(root, "tmp")
	cfg.Storage.SamplesDir = filepath.Join(root, "samples")
	cfg.Storage.CasesDir = filepath.Join(root, "cases")
	cfg.Storage.EvidenceDir = filepath.Join(root, "evidence")
	cfg.Storage.AIDir = filepath.Join(root, "ai")
	_ = os.MkdirAll(cfg.Storage.SamplesDir, 0o750)
	sampleBytes := []byte("BENIGN_S28")
	samplePath := filepath.Join(cfg.Storage.SamplesDir, "s28.bin")
	_ = os.WriteFile(samplePath, sampleBytes, 0o400)
	sum := sha256.Sum256(sampleBytes)
	sumHex := hex.EncodeToString(sum[:])

	caseMgr, _ := cases.NewManager(cfg.Storage.CasesDir)
	caseRec, _ := caseMgr.RegisterSample(ctx, cases.RegisterRequest{
		OriginalFilename: "s28.bin",
		StoredSample: sample.StoredSample{
			SHA256: sumHex, SizeBytes: int64(len(sampleBytes)), StoragePath: samplePath,
			Identification: sample.Identification{DetectedType: "text", DetectedMIME: "text/plain"},
		},
		IngestionSource: "s28_test",
	})
	evRepo, _ := evidence.NewStore(cfg.Storage.EvidenceDir, cfg.Storage.TempDir, cfg.Evidence.MaxEvidenceBytes, cfg.Evidence.RetentionDays, caseMgr)
	reg := tools.NewRegistry(cfg, evRepo, nil, nil, nil, nil, nil, nil)

	badCfg := cfg
	badCfg.AI.Model = "granite3.2:8b"
	badEng, _ := agent.NewEngine(badCfg, reg, nil)
	badRec, err := badEng.Investigate(ctx, agent.InvestigationRequest{
		CaseID:        string(caseRec.ID),
		ArtifactPath:  samplePath,
		AuthorizedBy:  "analyst-s28",
		ApprovedRoots: []string{cfg.Storage.SamplesDir},
	})
	if !errors.Is(err, ai.ErrModelPolicyViolation) || badRec.ExecutionMode != "MODEL_POLICY_VIOLATION" {
		t.Fatalf("expected agent MODEL_POLICY_VIOLATION fail-closed, got rec=%+v err=%v", badRec, err)
	}

	// 4. Mocked granite4.1:3b live-path simulation succeeds
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(ai.ChatResponse{
			Model:   config.ApprovedGraniteModel,
			Done:    true,
			Message: ai.ChatMessage{Role: "assistant", Content: "granite4.1:3b investigation complete."},
		})
	}))
	defer srv.Close()
	cfg.AI.Endpoint = srv.URL
	goodBackend, _ := ai.NewBackend(cfg.AI)
	goodEng, _ := agent.NewEngine(cfg, reg, goodBackend.(*ai.OllamaBackend))
	okRec, err := goodEng.Investigate(ctx, agent.InvestigationRequest{
		CaseID:        string(caseRec.ID),
		ArtifactPath:  samplePath,
		AuthorizedBy:  "analyst-s28",
		ApprovedRoots: []string{cfg.Storage.SamplesDir},
	})
	if err != nil || okRec.Model != "granite4.1:3b" || okRec.ExecutionMode != "GRANITE_ACTIVE" {
		t.Fatalf("expected granite4.1:3b GRANITE_ACTIVE, got %+v err=%v", okRec, err)
	}

	// 5. CLI `mantis stage28 acceptance`
	var stdout, stderr bytes.Buffer
	code := cli.Execute(ctx, []string{"stage28", "acceptance"}, &stdout, &stderr, os.Getenv, app.BuildInfo{Version: "1.0.0-s28"})
	if code != 0 {
		t.Fatalf("cli stage28 acceptance failed: %s", stderr.String())
	}
	var rep acceptance.Report
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil || rep.SchemaVersion != "mantis.stage28.acceptance/v1" {
		t.Fatalf("unexpected stage28 acceptance output: %v", err)
	}
}
