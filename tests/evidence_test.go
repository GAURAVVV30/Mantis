package mantis_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/GAURAVVV30/Mantis/internal/app"
	"github.com/GAURAVVV30/Mantis/internal/cli"
	"github.com/GAURAVVV30/Mantis/internal/evidence"
	"github.com/GAURAVVV30/Mantis/internal/ingest"
)

func TestStage3EvidenceLifecycleAndTamperDetectionIntegration(t *testing.T) {
	root := t.TempDir()
	exampleCfg := filepath.Join("..", "configs", "config.example.yaml")
	envMap := map[string]string{
		"MANTIS_DATA_DIR": filepath.Join(root, "data"),
		"MANTIS_TEMP_DIR": filepath.Join(root, "tmp"),
	}
	getenv := func(k string) string { return envMap[k] }
	build := app.DefaultBuildInfo("0.1.0-test", "local", "2026-12-05")

	fixturePath := filepath.Join(root, "fixture.bin")
	if err := os.WriteFile(fixturePath, []byte("\x7fELF-stage3-evidence-fixture"), 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}

	// 1. Ingest sample (creates Stage 2 case + Stage 3 raw evidence record).
	var stdout, stderr bytes.Buffer
	code := cli.Execute(context.Background(), []string{"sample", "ingest", "--config", exampleCfg, "--json", fixturePath}, &stdout, &stderr, getenv, build)
	if code != 0 {
		t.Fatalf("sample ingest failed (code=%d): %s", code, stderr.String())
	}

	var ingRes ingest.Result
	if err := json.Unmarshal(stdout.Bytes(), &ingRes); err != nil {
		t.Fatalf("decode ingest json: %v", err)
	}
	if ingRes.EvidenceID == "" {
		t.Fatal("expected EvidenceID from Stage 2->3 ingestion")
	}

	// 2. Finalize evidence via CLI.
	stdout.Reset()
	stderr.Reset()
	code = cli.Execute(context.Background(), []string{"evidence", "finalize", "--config", exampleCfg, "--json", string(ingRes.EvidenceID)}, &stdout, &stderr, getenv, build)
	if code != 0 {
		t.Fatalf("evidence finalize failed (code=%d): %s", code, stderr.String())
	}

	// 3. Verify passes before tampering.
	stdout.Reset()
	stderr.Reset()
	code = cli.Execute(context.Background(), []string{"evidence", "verify", "--config", exampleCfg, "--json", string(ingRes.EvidenceID)}, &stdout, &stderr, getenv, build)
	if code != 0 {
		t.Fatalf("evidence verify before tamper failed (code=%d): %s", code, stderr.String())
	}

	var rep evidence.VerificationReport
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
		t.Fatalf("decode verify report: %v", err)
	}
	if !rep.BlobValid || !rep.CustodyValid || rep.Status != evidence.VerificationVerified {
		t.Fatalf("unexpected verification report: %+v", rep)
	}

	// 4. Tamper the evidence blob directly on disk and confirm `evidence verify` fails!
	stdout.Reset()
	stderr.Reset()
	code = cli.Execute(context.Background(), []string{"evidence", "inspect", "--config", exampleCfg, "--json", string(ingRes.EvidenceID)}, &stdout, &stderr, getenv, build)
	if code != 0 {
		t.Fatalf("evidence inspect failed: %s", stderr.String())
	}
	var insp evidence.InspectResult
	if err := json.Unmarshal(stdout.Bytes(), &insp); err != nil {
		t.Fatalf("decode inspect json: %v", err)
	}

	blobPath := filepath.Join(envMap["MANTIS_DATA_DIR"], "evidence", filepath.FromSlash(insp.Record.StorageRef))
	if err := os.Chmod(blobPath, 0o600); err != nil {
		t.Fatalf("chmod blob: %v", err)
	}
	if err := os.WriteFile(blobPath, []byte("unauthorized-modification"), 0o400); err != nil {
		t.Fatalf("tamper blob: %v", err)
	}

	stdout.Reset()
	stderr.Reset()
	code = cli.Execute(context.Background(), []string{"evidence", "verify", "--config", exampleCfg, "--json", string(ingRes.EvidenceID)}, &stdout, &stderr, getenv, build)
	if code == 0 {
		t.Fatalf("expected non-zero exit code after blob tampering, stdout=%s", stdout.String())
	}
	var tamperRep evidence.VerificationReport
	if err := json.Unmarshal(stdout.Bytes(), &tamperRep); err != nil {
		t.Fatalf("decode tampered verify report: %v", err)
	}
	if tamperRep.BlobValid || tamperRep.Status != evidence.VerificationMismatch {
		t.Fatalf("expected mismatch report after tamper, got %+v", tamperRep)
	}
}
