package analyst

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

	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/correlation"
	"github.com/GAURAVVV30/Mantis/internal/health"
	"github.com/GAURAVVV30/Mantis/internal/ingest"
	"github.com/GAURAVVV30/Mantis/internal/interfaces"
	"github.com/GAURAVVV30/Mantis/internal/logger"
)

func testAnalystConfig(t *testing.T) config.Config {
	t.Helper()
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
	return cfg
}

func TestAnalystAPIEndpointsAndSecurityHeaders(t *testing.T) {
	ctx := context.Background()
	cfg := testAnalystConfig(t)

	log, _ := logger.New(cfg.Logging, &bytes.Buffer{})
	ingSvc, err := ingest.NewService(cfg, log)
	if err != nil {
		t.Fatalf("ingest.NewService: %v", err)
	}
	// XSS payload in filename (without '/' path separator)
	samplePath := filepath.Join(t.TempDir(), "<img src=x onerror=alert(1)>.bin")
	_ = os.WriteFile(samplePath, []byte("\x7fELF-stage13"), 0o600)
	ingRes, err := ingSvc.IngestFile(ctx, samplePath)
	if err != nil {
		t.Fatalf("IngestFile: %v", err)
	}

	// Stage 8 telemetry fixture
	execID := "exec-s13-1"
	procDir := filepath.Join(cfg.Storage.ProcessingDir, "executions", execID)
	_ = os.MkdirAll(procDir, 0o750)
	events := []correlation.NormalizedEvent{
		{NormalizedID: "n1", CaseID: ingRes.Case.ID, ExecutionID: interfaces.ExecutionID(execID), SourceEvidenceID: ingRes.EvidenceID, Category: "network", DNSQuery: "s13.test"},
		{NormalizedID: "n2", CaseID: ingRes.Case.ID, ExecutionID: interfaces.ExecutionID(execID), SourceEvidenceID: ingRes.EvidenceID, Category: "process", Subtype: "exec"},
	}
	rawEv, _ := json.Marshal(events)
	_ = os.WriteFile(filepath.Join(procDir, "normalized-events.json"), rawEv, 0o600)

	hm := health.NewManager("1.0.0-test")
	srv, err := NewServer(cfg, BuildMetadata{Version: "1.0.0-test", Commit: "abc", Platform: "linux/amd64"}, hm)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	h := srv.Handler()

	req := func(method, target string, body string) *httptest.ResponseRecorder {
		var r *http.Request
		if body != "" {
			r = httptest.NewRequest(method, target, strings.NewReader(body))
			r.Header.Set("Content-Type", "application/json")
		} else {
			r = httptest.NewRequest(method, target, nil)
		}
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, r)
		return rr
	}

	// 1. Dashboard + security headers
	rr := req(http.MethodGet, "/api/v1/dashboard", "")
	if rr.Code != http.StatusOK {
		t.Fatalf("dashboard status=%d body=%s", rr.Code, rr.Body.String())
	}
	if rr.Header().Get("Content-Security-Policy") == "" || rr.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing security headers: %v", rr.Header())
	}

	// 2. Cases & Sample
	if rr := req(http.MethodGet, "/api/v1/cases/"+string(ingRes.Case.ID), ""); rr.Code != http.StatusOK {
		t.Fatalf("case detail failed: %d", rr.Code)
	}
	if rr := req(http.MethodGet, "/api/v1/samples/"+string(ingRes.Case.SampleSHA256), ""); rr.Code != http.StatusOK {
		t.Fatalf("sample detail failed: %d", rr.Code)
	}

	// 3. Telemetry filtering & pagination
	rrTel := req(http.MethodGet, "/api/v1/telemetry/"+execID+"?category=network&limit=1", "")
	if rrTel.Code != http.StatusOK || !strings.Contains(rrTel.Body.String(), `"total_events":1`) {
		t.Fatalf("telemetry filter failed (%d): %s", rrTel.Code, rrTel.Body.String())
	}

	// 4. Report generate, XML download, and verify
	rrGen := req(http.MethodPost, "/api/v1/reports/generate", `{"case_id":"`+string(ingRes.Case.ID)+`"}`)
	if rrGen.Code != http.StatusCreated {
		t.Fatalf("report generate failed (%d): %s", rrGen.Code, rrGen.Body.String())
	}
	var meta map[string]any
	_ = json.Unmarshal(rrGen.Body.Bytes(), &meta)
	rid, _ := meta["report_id"].(string)
	if rid == "" {
		t.Fatalf("missing report_id")
	}

	rrXML := req(http.MethodGet, "/api/v1/reports/"+rid+"/xml", "")
	if rrXML.Code != http.StatusOK || !strings.Contains(rrXML.Header().Get("Content-Disposition"), "attachment") {
		t.Fatalf("report xml download failed (%d): headers=%v", rrXML.Code, rrXML.Header())
	}
	if rrVer := req(http.MethodPost, "/api/v1/reports/"+rid+"/verify", ""); rrVer.Code != http.StatusOK {
		t.Fatalf("report verify failed (%d): %s", rrVer.Code, rrVer.Body.String())
	}

	// 5. Security guards: invalid IDs, traversal, 404, 405
	if rrBad := req(http.MethodGet, "/api/v1/cases/..%2Fsecret", ""); rrBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid case id, got %d", rrBad.Code)
	}
	if rrNotFound := req(http.MethodGet, "/api/v1/cases/CASE-DOES-NOT-EXIST", ""); rrNotFound.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", rrNotFound.Code)
	}
	if rrMethod := req(http.MethodPost, "/api/v1/cases", "{}"); rrMethod.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", rrMethod.Code)
	}
}

func TestEmbeddedStaticUIXSSSAndAccessibilityInvariants(t *testing.T) {
	indexBytes, err := staticFS.ReadFile("static/index.html")
	if err != nil {
		t.Fatalf("read index.html: %v", err)
	}
	indexStr := string(indexBytes)
	for _, want := range []string{`class="skip-link"`, `aria-label="Primary"`, `aria-live="polite"`, `id="main-content"`} {
		if !strings.Contains(indexStr, want) {
			t.Fatalf("index.html missing accessibility attribute %q", want)
		}
	}

	appBytes, err := staticFS.ReadFile("static/app.js")
	if err != nil {
		t.Fatalf("read app.js: %v", err)
	}
	if strings.Contains(string(appBytes), ".innerHTML") {
		t.Fatalf("app.js must never use .innerHTML")
	}
}
