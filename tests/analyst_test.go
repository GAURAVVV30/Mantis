package mantis_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GAURAVVV30/Mantis/internal/app"
	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/ingest"
	"github.com/GAURAVVV30/Mantis/internal/logger"
)

func TestStage13AppServesAnalystUIAndAPI(t *testing.T) {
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
	cfg.Storage.AttackDir = filepath.Join(tmp, "attack")
	cfg.Storage.RiskDir = filepath.Join(tmp, "risk")
	cfg.Storage.ReportDir = filepath.Join(tmp, "reports")

	log, _ := logger.New(cfg.Logging, &bytes.Buffer{})
	ingSvc, err := ingest.NewService(cfg, log)
	if err != nil {
		t.Fatalf("ingest.NewService: %v", err)
	}
	samplePath := filepath.Join(tmp, "<img src=x onerror=alert(1)>.bin")
	_ = os.WriteFile(samplePath, []byte("\x7fELF-stage13-e2e"), 0o600)
	ingRes, err := ingSvc.IngestFile(context.Background(), samplePath)
	if err != nil {
		t.Fatalf("IngestFile: %v", err)
	}

	application, err := app.New(cfg, log, app.DefaultBuildInfo("1.0.0", "test", "now"))
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}

	// Verify / serves the offline UI
	rrUI := httptest.NewRecorder()
	application.Handler().ServeHTTP(rrUI, httptest.NewRequest(http.MethodGet, "/", nil))
	if rrUI.Code != http.StatusOK || !strings.Contains(rrUI.Body.String(), "MANTIS") {
		t.Fatalf("expected UI HTML on /, got %d", rrUI.Code)
	}

	// Verify /healthz still works
	rrHealth := httptest.NewRecorder()
	application.Handler().ServeHTTP(rrHealth, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rrHealth.Code != http.StatusOK {
		t.Fatalf("expected /healthz 200, got %d", rrHealth.Code)
	}

	// Verify /api/v1/cases/{id} returns case JSON safely
	rrCase := httptest.NewRecorder()
	application.Handler().ServeHTTP(rrCase, httptest.NewRequest(http.MethodGet, "/api/v1/cases/"+string(ingRes.Case.ID), nil))
	if rrCase.Code != http.StatusOK || !strings.Contains(rrCase.Body.String(), string(ingRes.Case.ID)) {
		t.Fatalf("expected case JSON, got %d: %s", rrCase.Code, rrCase.Body.String())
	}
}
