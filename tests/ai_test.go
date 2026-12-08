package mantis_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/ai"
	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/correlation"
	"github.com/GAURAVVV30/Mantis/internal/ingest"
	"github.com/GAURAVVV30/Mantis/internal/intel"
	"github.com/GAURAVVV30/Mantis/internal/interfaces"
	"github.com/GAURAVVV30/Mantis/internal/logger"
)

func TestStage10RAGAndLocalAIAnalysisIntegration(t *testing.T) {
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

	log, _ := logger.New(cfg.Logging, &bytes.Buffer{})
	ingSvc, err := ingest.NewService(cfg, log)
	if err != nil {
		t.Fatalf("ingest.NewService: %v", err)
	}
	samplePath := filepath.Join(tmp, "sample.bin")
	_ = os.WriteFile(samplePath, []byte("\x7fELF-stage10-e2e"), 0o600)
	ingRes, err := ingSvc.IngestFile(ctx, samplePath)
	if err != nil {
		t.Fatalf("IngestFile: %v", err)
	}

	// Stage 9 local intel
	intelStore, err := intel.NewStore(cfg)
	if err != nil {
		t.Fatalf("intel.NewStore: %v", err)
	}
	feedPath := filepath.Join(tmp, "feed.json")
	_ = os.WriteFile(feedPath, []byte(`{
  "schema_version": "mantis.stage9.feed/v1",
  "source_id": "s10-feed",
  "trust_state": "verified",
  "records": [
    {"type":"domain","value":"telemetry.stage10.test","classification":"suspicious","confidence":70}
  ]
}`), 0o600)
	if _, err := intelStore.ImportFile(ctx, feedPath, "auto"); err != nil {
		t.Fatalf("ImportFile: %v", err)
	}

	// Stage 8 normalized + behavioral artifacts
	execID := "exec-stage10-001"
	execProcDir := filepath.Join(cfg.Storage.ProcessingDir, "executions", execID)
	_ = os.MkdirAll(execProcDir, 0o750)
	events := []correlation.NormalizedEvent{
		{
			NormalizedID:        "norm-s10-1",
			CaseID:              ingRes.Case.ID,
			ExecutionID:         interfaces.ExecutionID(execID),
			SourceEvidenceID:    ingRes.EvidenceID,
			Category:            "network",
			DNSQuery:            "telemetry.stage10.test",
			NormalizedTimestamp: time.Now().UTC(),
		},
	}
	rawEvents, _ := json.Marshal(events)
	_ = os.WriteFile(filepath.Join(execProcDir, "normalized-events.json"), rawEvents, 0o600)

	beh := []correlation.BehavioralRecord{
		{
			RecordID:           "beh-s10-1",
			SchemaVersion:      "mantis.stage8.behavior/v1",
			CaseID:             ingRes.Case.ID,
			ExecutionID:        interfaces.ExecutionID(execID),
			NormalizedEventIDs: []string{"norm-s10-1"},
			SourceEvidenceIDs:  []interfaces.EvidenceID{ingRes.EvidenceID},
			RuleIDs:            []string{"R003_DNS_NETWORK_PROXIMITY"},
			Summary:            "Observed DNS query for telemetry.stage10.test.",
		},
	}
	rawBeh, _ := json.Marshal(beh)
	_ = os.WriteFile(filepath.Join(execProcDir, "behavioral-records.json"), rawBeh, 0o600)

	// Deterministic local fake Ollama HTTP server
	validOut, _ := json.Marshal(ai.ModelOutput{
		SchemaVersion: ai.SchemaVersion,
		Summary:       "Grounded analysis of observed DNS query and contextual intel.",
		Findings: []ai.Finding{
			{
				FindingID:              "F-001",
				Title:                  "Observed DNS query with contextual intel match",
				Classification:         ai.KindObservation,
				FactualSummary:         "DNS query telemetry.stage10.test observed in Stage 8 behavioral record.",
				SupportingEvidenceRefs: []string{"beh-s10-1", string(ingRes.EvidenceID)},
				CorrelatedEventRefs:    []string{"norm-s10-1"},
				Limitations:            []string{"Contextual intel match is not proof of C2."},
			},
		},
		Limitations: []string{"Synthetic execution telemetry only."},
	})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/tags":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"models": []map[string]any{{"name": "granite4.1:3b", "digest": "sha256:s10"}},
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

	cfg.AI.Endpoint = srv.URL
	analyzer, err := ai.NewAnalyzer(cfg, nil, ingSvc.Evidence(), intelStore)
	if err != nil {
		t.Fatalf("ai.NewAnalyzer: %v", err)
	}

	rec, err := analyzer.Analyze(ctx, ai.RetrieveFilter{
		CaseID:      string(ingRes.Case.ID),
		ExecutionID: execID,
	})
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if rec.Status != ai.StatusCompleted || rec.DerivedEvidenceID == "" || rec.Retrieval.RetrievedCount < 3 {
		t.Fatalf("unexpected Stage 10 integration result: %+v", rec)
	}
	if err := ingSvc.Evidence().Verify(ctx, interfaces.EvidenceID(rec.DerivedEvidenceID)); err != nil {
		t.Fatalf("derived AI evidence verify failed: %v", err)
	}
}

func TestStage10LiveOllamaIntegration(t *testing.T) {
	if os.Getenv("MANTIS_RUN_LIVE_AI_TEST") != "1" {
		t.Skip("live Ollama integration test requires MANTIS_RUN_LIVE_AI_TEST=1 and a running local Ollama server")
	}
	if _, err := exec.LookPath("ollama"); err != nil {
		t.Skip("ollama binary not found in PATH")
	}
	cfg := config.Default()
	b, err := ai.NewBackend(cfg.AI)
	if err != nil {
		t.Fatalf("NewBackend: %v", err)
	}
	avail, loaded, _, msg := b.CheckAvailability(context.Background(), cfg.AI.Model)
	if !avail || !loaded {
		t.Skipf("local Ollama model not ready: %s", msg)
	}
}
