package mantis_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/GAURAVVV30/Mantis/internal/app"
	"github.com/GAURAVVV30/Mantis/internal/cli"
	"github.com/GAURAVVV30/Mantis/internal/ingest"
	"github.com/GAURAVVV30/Mantis/internal/sample"
)

func TestStage2EndToEndCLIIngestionWithExampleConfig(t *testing.T) {
	root := t.TempDir()
	exampleCfg := filepath.Join("..", "configs", "config.example.yaml")
	envMap := map[string]string{
		"MANTIS_DATA_DIR": filepath.Join(root, "data"),
		"MANTIS_TEMP_DIR": filepath.Join(root, "tmp"),
	}
	getenv := func(k string) string { return envMap[k] }

	fixturePath := filepath.Join(root, "benign.pdf")
	payload := []byte("%PDF-1.7\n%benign-mantis-stage2-test\n")
	if err := os.WriteFile(fixturePath, payload, 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}

	sum := sha256.Sum256(payload)
	wantHash := hex.EncodeToString(sum[:])

	var stdout, stderr bytes.Buffer
	code := cli.Execute(
		context.Background(),
		[]string{"sample", "ingest", "--config", exampleCfg, "--json", fixturePath},
		&stdout,
		&stderr,
		getenv,
		app.DefaultBuildInfo("0.1.0-test", "local", "2026-12-05"),
	)
	if code != 0 {
		t.Fatalf("sample ingest failed (code=%d): stderr=%s", code, stderr.String())
	}

	var res ingest.Result
	if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
		t.Fatalf("decode json: %v", err)
	}
	if res.Case.SampleSHA256 != wantHash {
		t.Errorf("SHA256 = %q, want %q", res.Case.SampleSHA256, wantHash)
	}
	if res.Case.DetectedType != "pdf" {
		t.Errorf("DetectedType = %q, want pdf", res.Case.DetectedType)
	}
	if _, err := sample.VerifyFile(res.Case.StoragePath, wantHash); err != nil {
		t.Fatalf("VerifyFile() failed: %v", err)
	}
}
