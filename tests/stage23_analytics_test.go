package mantis_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/analyst"
	"github.com/GAURAVVV30/Mantis/internal/analytics"
	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/datalake"
	"github.com/GAURAVVV30/Mantis/internal/health"
)

func TestStage22ToStage23AnalyticsAndAnalystIntegration(t *testing.T) {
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

	// 1. Stage 22: ingest synthetic telemetry into Parquet
	lake, err := datalake.NewPipeline(cfg)
	if err != nil {
		t.Fatalf("datalake.NewPipeline: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	_ = lake.SubmitBatch(ctx, []datalake.RawSubmission{
		{
			CaseID: "CASE-S23", AnalysisJobID: "JOB-S23", ArtifactID: "ART-S23",
			Source: "guest_exec", SourceClass: "dynamic", SourceEventID: "p1",
			EventType: "exec", EventCategory: "process",
			EventTimestamp: &now, TrustLevel: datalake.TrustGuestAgentReported, EvidenceReference: "ev-p1",
		},
		{
			CaseID: "CASE-S23", AnalysisJobID: "JOB-S23", ArtifactID: "ART-S23",
			Source: "inetsim_http", SourceClass: "network", SourceEventID: "n1",
			EventType: "http_get", EventCategory: "network",
			EventTimestamp: &now, TrustLevel: datalake.TrustSimulated, EvidenceReference: "ev-n1",
			Attributes: map[string]string{"object_ref": "evil.example.invalid"},
		},
	})
	if err := lake.Close(ctx); err != nil {
		t.Fatalf("lake.Close: %v", err)
	}

	// Verify Stage 22 Parquet hashes before Stage 23
	datasets, _ := lake.Catalog().ListDatasets(ctx, datalake.DatasetFilter{CaseID: "CASE-S23"})
	if len(datasets) != 2 {
		t.Fatalf("expected 2 Stage 22 datasets, got %d", len(datasets))
	}

	// 2. Stage 13 Analyst Server exposing Stage 23 endpoints
	hm := health.NewManager("1.0.0-s23")
	srv, err := analyst.NewServer(cfg, analyst.BuildMetadata{Version: "1.0.0-s23", Commit: "dev", Platform: "linux/amd64"}, hm)
	if err != nil {
		t.Fatalf("analyst.NewServer: %v", err)
	}

	// GET /api/v1/analytics/catalog
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/analytics/catalog", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/analytics/catalog: %d %s", rec.Code, rec.Body.String())
	}

	// POST /api/v1/analytics/query (cross-origin must be rejected)
	qBody, _ := json.Marshal(analytics.QueryRequest{Template: analytics.TemplateNetworkSummary, CaseID: "CASE-S23"})
	crossReq := httptest.NewRequest(http.MethodPost, "/api/v1/analytics/query", bytes.NewReader(qBody))
	crossReq.Header.Set("Origin", "https://evil.example")
	crossRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(crossRec, crossReq)
	if crossRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-origin POST, got %d", crossRec.Code)
	}

	// POST /api/v1/analytics/query (same-origin valid)
	okReq := httptest.NewRequest(http.MethodPost, "/api/v1/analytics/query", bytes.NewReader(qBody))
	okReq.Host = "127.0.0.1:8080"
	okReq.Header.Set("Origin", "http://127.0.0.1:8080")
	okRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/analytics/query: %d %s", okRec.Code, okRec.Body.String())
	}

	// POST /api/v1/analytics/features (same-origin)
	fBody, _ := json.Marshal(map[string]any{"case_id": "CASE-S23", "analysis_job_id": "JOB-S23"})
	fReq := httptest.NewRequest(http.MethodPost, "/api/v1/analytics/features", bytes.NewReader(fBody))
	fReq.Host = "127.0.0.1:8080"
	fReq.Header.Set("Origin", "http://127.0.0.1:8080")
	fRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(fRec, fReq)
	if fRec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/analytics/features: %d %s", fRec.Code, fRec.Body.String())
	}

	// GET /api/v1/analytics/datasets and /api/v1/analytics/metrics
	for _, path := range []string{"/api/v1/analytics/datasets", "/api/v1/analytics/metrics"} {
		r := httptest.NewRecorder()
		srv.Handler().ServeHTTP(r, httptest.NewRequest(http.MethodGet, path, nil))
		if r.Code != http.StatusOK {
			t.Fatalf("GET %s: %d %s", path, r.Code, r.Body.String())
		}
	}

	// Verify Stage 22 Parquet files remain immutable & untouched
	for _, ds := range datasets {
		if err := lake.Catalog().VerifyDatasetIntegrity(ctx, ds.DatasetID); err != nil {
			t.Fatalf("Stage 22 Parquet integrity violated after Stage 23: %v", err)
		}
	}
}
