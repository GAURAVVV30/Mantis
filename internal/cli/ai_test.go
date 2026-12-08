package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GAURAVVV30/Mantis/internal/ai"
	"github.com/GAURAVVV30/Mantis/internal/app"
	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/ingest"
	"github.com/GAURAVVV30/Mantis/internal/logger"
)

func TestCLIAIWorkflow(t *testing.T) {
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

	log, _ := logger.New(cfg.Logging, &bytes.Buffer{})
	ingSvc, err := ingest.NewService(cfg, log)
	if err != nil {
		t.Fatalf("ingest.NewService: %v", err)
	}
	samplePath := filepath.Join(tmp, "sample.bin")
	_ = os.WriteFile(samplePath, []byte("\x7fELF-cli-ai"), 0o600)
	ingRes, err := ingSvc.IngestFile(context.Background(), samplePath)
	if err != nil {
		t.Fatalf("IngestFile: %v", err)
	}

	validOut, _ := json.Marshal(ai.ModelOutput{
		SchemaVersion: ai.SchemaVersion,
		Summary:       "Grounded CLI analysis.",
		Findings: []ai.Finding{
			{
				FindingID:              "F-001",
				Title:                  "Ingested sample",
				Classification:         ai.KindObservation,
				FactualSummary:         "Sample evidence exists.",
				SupportingEvidenceRefs: []string{string(ingRes.EvidenceID)},
			},
		},
	})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/tags":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"models": []map[string]any{{"name": "granite4.1:3b", "digest": "sha256:cli", "size": 100}},
			})
		case "/api/chat":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"model":       "granite4.1:3b",
				"done_reason": "stop",
				"message":     map[string]string{"content": string(validOut)},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cfgPath := filepath.Join(tmp, "mantis.yaml")
	cfgYAML := "app:\n  name: mantis\n  environment: test\nstorage:\n  data_dir: " + tmp + "\nai:\n  endpoint: " + srv.URL + "\n"
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	run := func(args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		code := Execute(context.Background(), args, &out, &errBuf, func(string) string { return "" }, app.BuildInfo{Version: "test"})
		return code, out.String(), errBuf.String()
	}

	if code, out, errOut := run("ai", "status", "--config", cfgPath, "--json"); code != 0 || !strings.Contains(out, `"model_loaded": true`) {
		t.Fatalf("ai status failed (%d): %s %s", code, out, errOut)
	}
	if code, out, errOut := run("ai", "models", "--config", cfgPath, "--json"); code != 0 || !strings.Contains(out, "granite4.1:3b") {
		t.Fatalf("ai models failed (%d): %s %s", code, out, errOut)
	}

	code, out, errOut := run("ai", "analyze", "--config", cfgPath, "--json", "--case", string(ingRes.Case.ID))
	if code != 0 {
		t.Fatalf("ai analyze failed (%d): %s %s", code, out, errOut)
	}
	var rec ai.AnalysisRecord
	if err := json.Unmarshal([]byte(out), &rec); err != nil || rec.Status != ai.StatusCompleted {
		t.Fatalf("unexpected ai analyze output: %s (err=%v)", out, err)
	}

	if code, out2, errOut2 := run("ai", "analysis", "--config", cfgPath, "--json", rec.AnalysisID); code != 0 || !strings.Contains(out2, rec.AnalysisID) {
		t.Fatalf("ai analysis failed (%d): %s %s", code, out2, errOut2)
	}
}
