package mantis_test

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GAURAVVV30/Mantis/internal/analyst"
	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/health"
	"github.com/GAURAVVV30/Mantis/internal/ingest"
	"github.com/GAURAVVV30/Mantis/internal/intake"
	"github.com/GAURAVVV30/Mantis/internal/logger"
)

func TestStage17AnalystAPIArchiveUploadAndNoPathDisclosure(t *testing.T) {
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
	cfg.Storage.AttackDir = filepath.Join(tmp, "attack")
	cfg.Storage.RiskDir = filepath.Join(tmp, "risk")
	cfg.Storage.ReportDir = filepath.Join(tmp, "reports")
	cfg.Storage.IntakeDir = filepath.Join(tmp, "intake")

	log, _ := logger.New(cfg.Logging, &bytes.Buffer{})
	ingSvc, err := ingest.NewService(cfg, log)
	if err != nil {
		t.Fatalf("ingest.NewService: %v", err)
	}
	seed := filepath.Join(tmp, "seed.bin")
	_ = os.WriteFile(seed, []byte("\x7fELF-s17-api"), 0o600)
	ingRes, err := ingSvc.IngestFile(ctx, seed)
	if err != nil {
		t.Fatalf("IngestFile: %v", err)
	}

	hm := health.NewManager("1.0.0")
	srv, err := analyst.NewServer(cfg, analyst.BuildMetadata{Version: "1.0.0"}, hm)
	if err != nil {
		t.Fatalf("analyst.NewServer: %v", err)
	}
	h := srv.Handler()

	// Build a benign ZIP archive in memory
	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	w, _ := zw.Create("benign.txt")
	_, _ = w.Write([]byte("stage17-synthetic"))
	_ = zw.Close()

	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	_ = mw.WriteField("case_id", string(ingRes.Case.ID))
	fw, _ := mw.CreateFormFile("file", "../../hostile.zip")
	_, _ = fw.Write(zipBuf.Bytes())
	_ = mw.Close()

	req := httptest.NewRequest(http.MethodPost, "/api/v1/intake/upload", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusCreated {
		t.Fatalf("upload failed (%d): %s", rr.Code, rr.Body.String())
	}
	if strings.Contains(rr.Body.String(), tmp) {
		t.Fatalf("upload response leaked host storage path %q: %s", tmp, rr.Body.String())
	}

	var rec intake.ArtifactRecord
	if err := json.Unmarshal(rr.Body.Bytes(), &rec); err != nil {
		t.Fatalf("decode ArtifactRecord: %v", err)
	}
	if rec.State != intake.StateValidated || rec.SanitizedFilename != "hostile.zip" || rec.Archive.Format != "zip" {
		t.Fatalf("unexpected artifact record: %+v", rec)
	}

	// Verify GET /api/v1/intake/artifacts/{id}
	rrGet := httptest.NewRecorder()
	h.ServeHTTP(rrGet, httptest.NewRequest(http.MethodGet, "/api/v1/intake/artifacts/"+rec.ArtifactID, nil))
	if rrGet.Code != http.StatusOK || strings.Contains(rrGet.Body.String(), tmp) {
		t.Fatalf("artifact inspect failed or leaked path (%d): %s", rrGet.Code, rrGet.Body.String())
	}
}
