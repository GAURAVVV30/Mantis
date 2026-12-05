package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GAURAVVV30/Mantis/internal/app"
	"github.com/GAURAVVV30/Mantis/internal/evidence"
	"github.com/GAURAVVV30/Mantis/internal/ingest"
	"github.com/GAURAVVV30/Mantis/internal/network"
	"github.com/GAURAVVV30/Mantis/internal/sandbox"
	"github.com/GAURAVVV30/Mantis/internal/telemetry"
)

func TestCLIVersion(t *testing.T) {
	var stdout, stderr bytes.Buffer
	build := app.DefaultBuildInfo("1.2.3", "deadbeef", "2026-12-05")
	code := Execute(context.Background(), []string{"version", "--json"}, &stdout, &stderr, nil, build)
	if code != 0 {
		t.Fatalf("exit code = %d, stderr = %s", code, stderr.String())
	}

	var got app.BuildInfo
	if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
		t.Fatalf("decode json: %v", err)
	}
	if got.Version != "1.2.3" || got.Commit != "deadbeef" {
		t.Errorf("unexpected version payload: %+v", got)
	}
}

func TestCLIConfigValidate(t *testing.T) {
	dir := t.TempDir()
	validPath := filepath.Join(dir, "valid.yaml")
	if err := os.WriteFile(validPath, []byte("logging:\n  level: debug\n"), 0o600); err != nil {
		t.Fatalf("write valid config: %v", err)
	}

	var stdout, stderr bytes.Buffer
	code := Execute(context.Background(), []string{"config", "validate", "--config", validPath}, &stdout, &stderr, nil, app.DefaultBuildInfo("", "", ""))
	if code != 0 {
		t.Fatalf("expected exit 0, got %d (stderr: %s)", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "configuration valid") {
		t.Errorf("unexpected stdout: %q", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	code = Execute(context.Background(), []string{"config", "validate", "--config", filepath.Join(dir, "missing.yaml")}, &stdout, &stderr, nil, app.DefaultBuildInfo("", "", ""))
	if code == 0 {
		t.Fatal("expected non-zero exit code for missing config file")
	}
}

func TestCLIDoctorAndServeCancellation(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := Execute(context.Background(), []string{"doctor", "--json"}, &stdout, &stderr, nil, app.DefaultBuildInfo("", "", ""))
	if code != 0 {
		t.Fatalf("doctor exit code = %d, stderr = %s", code, stderr.String())
	}
	var report app.DoctorReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("decode doctor json: %v", err)
	}
	if !report.Healthy {
		t.Errorf("expected doctor Healthy=true, got %+v", report)
	}

	// Verify serve exits cleanly when context is already canceled.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	stdout.Reset()
	stderr.Reset()
	env := func(k string) string {
		if k == "MANTIS_SERVER_LISTEN_ADDR" {
			return "127.0.0.1:0"
		}
		return ""
	}
	code = Execute(ctx, []string{"serve"}, &stdout, &stderr, env, app.DefaultBuildInfo("", "", ""))
	if code != 0 {
		t.Fatalf("serve exit code = %d, stderr = %s", code, stderr.String())
	}
}

func TestCLIUnknownCommand(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := Execute(context.Background(), []string{"nonexistent"}, &stdout, &stderr, nil, app.DefaultBuildInfo("", "", ""))
	if code != 2 {
		t.Fatalf("expected exit code 2, got %d", code)
	}
}

func TestCLISampleIngestAndCaseCommands(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	tempDir := filepath.Join(root, "tmp")
	envMap := map[string]string{
		"MANTIS_DATA_DIR": dataDir,
		"MANTIS_TEMP_DIR": tempDir,
	}
	getenv := func(k string) string { return envMap[k] }

	sampleFile := filepath.Join(root, "fixture.txt")
	if err := os.WriteFile(sampleFile, []byte("benign-cli-sample"), 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}

	var stdout, stderr bytes.Buffer
	code := Execute(context.Background(), []string{"sample", "ingest", "--json", sampleFile}, &stdout, &stderr, getenv, app.DefaultBuildInfo("", "", ""))
	if code != 0 {
		t.Fatalf("sample ingest failed (code=%d): stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}

	var res ingest.Result
	if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
		t.Fatalf("decode ingest json (%q): %v", stdout.String(), err)
	}
	if res.Duplicate || res.Case.ID == "" {
		t.Fatalf("unexpected ingest result: %+v", res)
	}

	// Second ingest of identical content reports duplicate=true.
	stdout.Reset()
	stderr.Reset()
	code = Execute(context.Background(), []string{"sample", "ingest", "--json", sampleFile}, &stdout, &stderr, getenv, app.DefaultBuildInfo("", "", ""))
	if code != 0 {
		t.Fatalf("duplicate sample ingest failed (code=%d): %s", code, stderr.String())
	}
	var dupRes ingest.Result
	if err := json.Unmarshal(stdout.Bytes(), &dupRes); err != nil {
		t.Fatalf("decode duplicate json: %v", err)
	}
	if !dupRes.Duplicate || dupRes.CanonicalCaseID != res.Case.ID {
		t.Fatalf("expected duplicate pointing to %s, got %+v", res.Case.ID, dupRes)
	}

	// Verify `mantis case get` and `mantis case list`.
	stdout.Reset()
	stderr.Reset()
	code = Execute(context.Background(), []string{"case", "get", string(res.Case.ID)}, &stdout, &stderr, getenv, app.DefaultBuildInfo("", "", ""))
	if code != 0 || !strings.Contains(stdout.String(), string(res.Case.ID)) {
		t.Fatalf("case get failed (code=%d): stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	code = Execute(context.Background(), []string{"case", "list", "--json"}, &stdout, &stderr, getenv, app.DefaultBuildInfo("", "", ""))
	if code != 0 {
		t.Fatalf("case list failed (code=%d): %s", code, stderr.String())
	}
	var listPayload struct {
		Cases []any `json:"cases"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &listPayload); err != nil {
		t.Fatalf("decode case list json: %v", err)
	}
	if len(listPayload.Cases) != 2 {
		t.Errorf("expected 2 cases in list, got %d", len(listPayload.Cases))
	}

	// Missing file returns non-zero exit code.
	stdout.Reset()
	stderr.Reset()
	code = Execute(context.Background(), []string{"sample", "ingest", filepath.Join(root, "missing.bin")}, &stdout, &stderr, getenv, app.DefaultBuildInfo("", "", ""))
	if code != 1 {
		t.Fatalf("expected exit 1 for missing sample, got %d", code)
	}

	// Stage 3 CLI: evidence list, inspect, verify, manifest, finalize.
	stdout.Reset()
	stderr.Reset()
	code = Execute(context.Background(), []string{"evidence", "list", "--case", string(res.Case.ID), "--json"}, &stdout, &stderr, getenv, app.DefaultBuildInfo("", "", ""))
	if code != 0 {
		t.Fatalf("evidence list failed (code=%d): %s", code, stderr.String())
	}
	var evList struct {
		Evidence []evidence.Record `json:"evidence"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &evList); err != nil {
		t.Fatalf("decode evidence list: %v", err)
	}
	if len(evList.Evidence) != 1 || evList.Evidence[0].ID != res.EvidenceID {
		t.Fatalf("unexpected evidence list: %+v", evList.Evidence)
	}

	stdout.Reset()
	stderr.Reset()
	code = Execute(context.Background(), []string{"evidence", "inspect", "--json", string(res.EvidenceID)}, &stdout, &stderr, getenv, app.DefaultBuildInfo("", "", ""))
	if code != 0 || !strings.Contains(stdout.String(), `"custody_valid": true`) {
		t.Fatalf("evidence inspect failed (code=%d): stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	code = Execute(context.Background(), []string{"evidence", "verify", "--json", string(res.EvidenceID)}, &stdout, &stderr, getenv, app.DefaultBuildInfo("", "", ""))
	if code != 0 || !strings.Contains(stdout.String(), `"blob_valid": true`) {
		t.Fatalf("evidence verify failed (code=%d): stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	code = Execute(context.Background(), []string{"evidence", "manifest", "--json", string(res.Case.ID)}, &stdout, &stderr, getenv, app.DefaultBuildInfo("", "", ""))
	if code != 0 || !strings.Contains(stdout.String(), `"all_verified": true`) {
		t.Fatalf("evidence manifest failed (code=%d): stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	code = Execute(context.Background(), []string{"evidence", "finalize", "--json", string(res.EvidenceID)}, &stdout, &stderr, getenv, app.DefaultBuildInfo("", "", ""))
	if code != 0 || !strings.Contains(stdout.String(), `"state": "finalized"`) {
		t.Fatalf("evidence finalize failed (code=%d): stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
}

func TestCLISandboxStatusAndCheck(t *testing.T) {
	root := t.TempDir()
	envMap := map[string]string{
		"MANTIS_DATA_DIR": filepath.Join(root, "data"),
		"MANTIS_TEMP_DIR": filepath.Join(root, "tmp"),
	}
	getenv := func(k string) string { return envMap[k] }

	var stdout, stderr bytes.Buffer
	code := Execute(context.Background(), []string{"sandbox", "status", "--json"}, &stdout, &stderr, getenv, app.DefaultBuildInfo("", "", ""))
	if code != 0 {
		t.Fatalf("sandbox status failed (code=%d): %s", code, stderr.String())
	}
	var st sandbox.RuntimeStatus
	if err := json.Unmarshal(stdout.Bytes(), &st); err != nil {
		t.Fatalf("decode sandbox status json: %v", err)
	}
	if st.Runtime != "firecracker" || st.ActiveInstances != 0 {
		t.Errorf("unexpected runtime status: %+v", st)
	}

	// Without configured kernel/rootfs (and firecracker), sandbox check fails closed with exit 1.
	stdout.Reset()
	stderr.Reset()
	code = Execute(context.Background(), []string{"sandbox", "check", "--json"}, &stdout, &stderr, getenv, app.DefaultBuildInfo("", "", ""))
	if code != 1 {
		t.Fatalf("expected exit 1 from sandbox check when assets unconfigured, got %d", code)
	}
}

func TestCLINetworkStatusAndCheck(t *testing.T) {
	root := t.TempDir()
	envMap := map[string]string{
		"MANTIS_DATA_DIR": filepath.Join(root, "data"),
		"MANTIS_TEMP_DIR": filepath.Join(root, "tmp"),
	}
	getenv := func(k string) string { return envMap[k] }

	var stdout, stderr bytes.Buffer
	code := Execute(context.Background(), []string{"network", "status", "--json"}, &stdout, &stderr, getenv, app.DefaultBuildInfo("", "", ""))
	if code != 0 {
		t.Fatalf("network status failed (code=%d): %s", code, stderr.String())
	}
	var st network.NetworkStatus
	if err := json.Unmarshal(stdout.Bytes(), &st); err != nil {
		t.Fatalf("decode network status json: %v", err)
	}
	if st.Backend != "nftables" || st.ActiveInstances != 0 {
		t.Errorf("unexpected network status: %+v", st)
	}

	// On unprivileged host or without inetsim, network check fails closed with exit 1.
	stdout.Reset()
	stderr.Reset()
	code = Execute(context.Background(), []string{"network", "check", "--json"}, &stdout, &stderr, getenv, app.DefaultBuildInfo("", "", ""))
	if !st.Ready && code != 1 {
		t.Fatalf("expected exit 1 from network check when prerequisites missing, got %d", code)
	}
}

func TestCLIExecutionListAndFailClosedStart(t *testing.T) {
	root := t.TempDir()
	envMap := map[string]string{
		"MANTIS_DATA_DIR": filepath.Join(root, "data"),
		"MANTIS_TEMP_DIR": filepath.Join(root, "tmp"),
	}
	getenv := func(k string) string { return envMap[k] }

	var stdout, stderr bytes.Buffer
	code := Execute(context.Background(), []string{"execution", "list", "--json"}, &stdout, &stderr, getenv, app.DefaultBuildInfo("", "", ""))
	if code != 0 {
		t.Fatalf("execution list failed (code=%d): %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"executions": []`) {
		t.Errorf("expected empty executions list, got %s", stdout.String())
	}

	// Starting execution with missing case/prereqs fails closed (exit 1).
	stdout.Reset()
	stderr.Reset()
	code = Execute(context.Background(), []string{"execution", "start", "--case", "CASE-missing", "--evidence", "EVD-missing", "--json"}, &stdout, &stderr, getenv, app.DefaultBuildInfo("", "", ""))
	if code != 1 {
		t.Fatalf("expected exit 1 for fail-closed execution start, got %d", code)
	}
}

func TestCLITelemetryStatusAndSources(t *testing.T) {
	root := t.TempDir()
	envMap := map[string]string{
		"MANTIS_DATA_DIR": filepath.Join(root, "data"),
		"MANTIS_TEMP_DIR": filepath.Join(root, "tmp"),
	}
	getenv := func(k string) string { return envMap[k] }

	var stdout, stderr bytes.Buffer
	code := Execute(context.Background(), []string{"telemetry", "status", "--json"}, &stdout, &stderr, getenv, app.DefaultBuildInfo("", "", ""))
	if code != 0 {
		t.Fatalf("telemetry status failed (code=%d): %s", code, stderr.String())
	}
	var st telemetry.TelemetryStatus
	if err := json.Unmarshal(stdout.Bytes(), &st); err != nil {
		t.Fatalf("decode telemetry status json: %v", err)
	}
	if !st.Enabled || len(st.Sources) != 4 {
		t.Errorf("unexpected telemetry status: %+v", st)
	}

	stdout.Reset()
	stderr.Reset()
	code = Execute(context.Background(), []string{"telemetry", "sources", "--json"}, &stdout, &stderr, getenv, app.DefaultBuildInfo("", "", ""))
	if code != 0 || !strings.Contains(stdout.String(), `"guest_vsock"`) {
		t.Fatalf("telemetry sources failed (code=%d): stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}

	// Read-only processing-status on missing ID returns exit 1 without triggering processing.
	stdout.Reset()
	stderr.Reset()
	code = Execute(context.Background(), []string{"telemetry", "processing-status", "--json", "exec-missing"}, &stdout, &stderr, getenv, app.DefaultBuildInfo("", "", ""))
	if code != 1 {
		t.Fatalf("expected exit 1 for missing processing-status, got %d", code)
	}
}
