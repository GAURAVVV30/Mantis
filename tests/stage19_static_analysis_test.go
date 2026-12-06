package mantis_test

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/guestextract"
	"github.com/GAURAVVV30/Mantis/internal/staticanalysis"
)

func TestStage18ToStage19StaticAnalysisIntegration(t *testing.T) {
	ctx := context.Background()
	wsRoot := t.TempDir()
	jobID := "exec-s19-e2e"

	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	for _, f := range []struct {
		name string
		data []byte
	}{
		{"readme.txt", []byte("Visit https://benign.example.test/info")},
		{"truncated.exe", []byte{'M', 'Z', 0x00, 0x00}},
	} {
		w, _ := zw.Create(f.name)
		_, _ = w.Write(f.data)
	}
	_ = zw.Close()

	inputDir := filepath.Join(wsRoot, jobID, "input")
	_ = os.MkdirAll(inputDir, 0o750)
	archPath := filepath.Join(inputDir, "bundle.zip")
	_ = os.WriteFile(archPath, zipBuf.Bytes(), 0o400)
	sum := sha256.Sum256(zipBuf.Bytes())

	guestSvc, err := guestextract.NewService(wsRoot, guestextract.ExtractionPolicy{
		AllowedFormats:         []string{"zip"},
		MaxCompressedBytes:     1 << 20,
		MaxTotalExtractedBytes: 1 << 20,
		MaxEntryBytes:          512 << 10,
		MaxEntries:             16,
		MaxDirectoryDepth:      8,
		MaxNestedDepth:         1,
		MaxNestedArchives:      2,
		Timeout:                10 * time.Second,
	})
	if err != nil {
		t.Fatalf("guestextract.NewService: %v", err)
	}

	manifest, err := guestSvc.ProcessArtifact(ctx, guestextract.ProcessRequest{
		CaseID:         "CASE-S19",
		JobID:          jobID,
		ArtifactID:     "ART-S19",
		ArchivePath:    archPath,
		ExpectedSHA256: hex.EncodeToString(sum[:]),
		ExpectedSize:   int64(zipBuf.Len()),
	})
	if err != nil || manifest.ExtractedCount != 2 {
		t.Fatalf("ProcessArtifact failed: %+v, err=%v", manifest, err)
	}

	pipe := staticanalysis.NewPipeline(config.Default().StaticAnalysis)
	batch, err := pipe.AnalyzeExtractionManifest(ctx, manifest, filepath.Join(wsRoot, jobID, "extracted"))
	if err != nil {
		t.Fatalf("AnalyzeExtractionManifest: %v", err)
	}
	if batch.ArtifactsTotal != 2 || batch.Succeeded != 1 || batch.Partial != 1 || batch.Failed != 0 {
		t.Fatalf("expected 1 succeeded + 1 partial (isolated truncated PE), got %+v", batch)
	}
	rawJSON, err := staticanalysis.MarshalBatchReportJSON(batch)
	if err != nil || len(rawJSON) == 0 {
		t.Fatalf("MarshalBatchReportJSON failed: %v", err)
	}
}
