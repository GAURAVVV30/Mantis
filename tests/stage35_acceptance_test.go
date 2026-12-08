package mantis_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GAURAVVV30/Mantis/internal/acceptance"
	"github.com/GAURAVVV30/Mantis/internal/app"
	"github.com/GAURAVVV30/Mantis/internal/cli"
	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/evidencegraph"
	"github.com/GAURAVVV30/Mantis/internal/sandbox"
	"github.com/GAURAVVV30/Mantis/internal/telemetry"
)

func TestStage35ArtifactVerificationAndJailerIsolation(t *testing.T) {
	dir := t.TempDir()
	artPath := filepath.Join(dir, "kernel.bin")
	data := []byte("SYNTHETIC_KERNEL_BYTES")
	if err := os.WriteFile(artPath, data, 0o400); err != nil {
		t.Fatalf("write artifact: %v", err)
	}
	sum := sha256.Sum256(data)
	sumHex := hex.EncodeToString(sum[:])

	// 1. Valid immutable artifact
	v, err := sandbox.VerifyArtifactImmutable(artPath, sumHex, 1024*1024)
	if err != nil || v.SHA256 != sumHex {
		t.Fatalf("expected valid artifact, got err=%v v=%+v", err, v)
	}

	// 2. Digest mismatch rejected
	if _, err := sandbox.VerifyArtifactImmutable(artPath, strings.Repeat("0", 64), 1024*1024); err == nil {
		t.Fatalf("expected digest mismatch rejection")
	}

	// 3. Symlink rejected
	linkPath := filepath.Join(dir, "evil_link.bin")
	_ = os.Symlink(artPath, linkPath)
	if _, err := sandbox.VerifyArtifactImmutable(linkPath, sumHex, 1024*1024); err == nil || !strings.Contains(err.Error(), "SYMLINK_REJECTED") {
		t.Fatalf("expected SYMLINK_REJECTED, got %v", err)
	}

	// 4. Path traversal rejected
	if _, err := sandbox.VerifyArtifactImmutable(filepath.Join(dir, "../kernel.bin"), sumHex, 1024*1024); err == nil {
		t.Fatalf("expected traversal rejection")
	}

	// 5. World-writable rejected
	wwPath := filepath.Join(dir, "ww.bin")
	_ = os.WriteFile(wwPath, data, 0o666)
	_ = os.Chmod(wwPath, 0o666)
	if _, err := sandbox.VerifyArtifactImmutable(wwPath, sumHex, 1024*1024); err == nil || !strings.Contains(err.Error(), "INSECURE_PERMISSIONS") {
		t.Fatalf("expected INSECURE_PERMISSIONS, got %v", err)
	}

	// 6. Isolation check fails closed without jailer
	cfg := config.Default()
	isoNoJailer := sandbox.VerifyJailerIsolation(cfg.Sandbox, cfg.Network, "")
	if isoNoJailer.IsolationReady {
		t.Fatalf("expected isolation_ready=false when jailer missing")
	}
	isoOK := sandbox.VerifyJailerIsolation(cfg.Sandbox, cfg.Network, "/usr/local/bin/jailer")
	if !isoOK.IsolationReady {
		t.Fatalf("expected isolation_ready=true with valid config + jailer, got %+v", isoOK)
	}
}

func TestStage35TelemetryIntegrityAndGraphBridge(t *testing.T) {
	ctx := context.Background()
	const caseID = "CASE-S35-T"
	const runID = "INV-S35-T"
	const vmID = "vm-1"

	g, _ := evidencegraph.NewGraph(caseID, runID)
	ing := telemetry.NewTelemetryIngestor(caseID, runID, vmID, 2)

	p1 := map[string]string{"process_instance_id": "pi-1", "comm": "benign"}
	raw1, _ := json.Marshal(telemetry.GuestTelemetryEnvelope{
		EventID: "e1", CaseID: caseID, AnalysisRunID: runID, VMID: vmID,
		SourceComponent: "agent", EventType: telemetry.CatProcessLifecycle,
		SequenceNumber: 1, PayloadDigest: telemetry.ComputePayloadDigest(p1), Payload: p1,
	})
	env1, err := ing.IngestRaw(ctx, raw1, g)
	if err != nil || env1.TimestampQuality != "host_received" || env1.ValidationState != "HOST_VERIFIED" {
		t.Fatalf("IngestRaw e1 failed: err=%v env=%+v", err, env1)
	}

	// Replay rejected
	if _, err := ing.IngestRaw(ctx, raw1, g); err == nil || !strings.Contains(err.Error(), "REPLAY_OR_OUT_OF_ORDER") {
		t.Fatalf("expected REPLAY_OR_OUT_OF_ORDER, got %v", err)
	}

	// Cross-case & cross-VM rejected
	badCase, _ := json.Marshal(telemetry.GuestTelemetryEnvelope{
		EventID: "e2", CaseID: "OTHER-CASE", AnalysisRunID: runID, VMID: vmID,
		SourceComponent: "agent", EventType: telemetry.CatFileActivity, SequenceNumber: 2,
	})
	if _, err := ing.IngestRaw(ctx, badCase, g); err == nil || !strings.Contains(err.Error(), "CROSS_CASE_TELEMETRY_REJECTED") {
		t.Fatalf("expected CROSS_CASE_TELEMETRY_REJECTED, got %v", err)
	}
	badVM, _ := json.Marshal(telemetry.GuestTelemetryEnvelope{
		EventID: "e2", CaseID: caseID, AnalysisRunID: runID, VMID: "vm-other",
		SourceComponent: "agent", EventType: telemetry.CatFileActivity, SequenceNumber: 2,
	})
	if _, err := ing.IngestRaw(ctx, badVM, g); err == nil || !strings.Contains(err.Error(), "CROSS_VM_TELEMETRY_REJECTED") {
		t.Fatalf("expected CROSS_VM_TELEMETRY_REJECTED, got %v", err)
	}

	// Digest mismatch rejected
	badDig, _ := json.Marshal(telemetry.GuestTelemetryEnvelope{
		EventID: "e2", CaseID: caseID, AnalysisRunID: runID, VMID: vmID,
		SourceComponent: "agent", EventType: telemetry.CatNetworkActivity, SequenceNumber: 2,
		PayloadDigest: strings.Repeat("f", 64), Payload: map[string]string{"ip": "192.0.2.1"},
	})
	if _, err := ing.IngestRaw(ctx, badDig, g); err == nil || !strings.Contains(err.Error(), "PAYLOAD_DIGEST_MISMATCH") {
		t.Fatalf("expected PAYLOAD_DIGEST_MISMATCH, got %v", err)
	}

	// Second valid frame succeeds, third hits MaxEvents budget (2)
	p2 := map[string]string{"process_instance_id": "pi-1", "ip": "192.0.2.1"}
	raw2, _ := json.Marshal(telemetry.GuestTelemetryEnvelope{
		EventID: "e2", CaseID: caseID, AnalysisRunID: runID, VMID: vmID,
		SourceComponent: "agent", EventType: telemetry.CatNetworkActivity, SequenceNumber: 2,
		PayloadDigest: telemetry.ComputePayloadDigest(p2), Payload: p2,
	})
	if _, err := ing.IngestRaw(ctx, raw2, g); err != nil {
		t.Fatalf("IngestRaw e2 failed: %v", err)
	}
	if err := evidencegraph.EvaluateRules(ctx, g); err != nil {
		t.Fatalf("EvaluateRules: %v", err)
	}
	if len(g.Edges) == 0 {
		t.Fatalf("expected COMMUNICATES_WITH edge in evidence graph")
	}

	raw3, _ := json.Marshal(telemetry.GuestTelemetryEnvelope{
		EventID: "e3", CaseID: caseID, AnalysisRunID: runID, VMID: vmID,
		SourceComponent: "agent", EventType: telemetry.CatAgentHealth, SequenceNumber: 3,
	})
	if _, err := ing.IngestRaw(ctx, raw3, g); err == nil || !strings.Contains(err.Error(), "RESOURCE_EXHAUSTED") {
		t.Fatalf("expected RESOURCE_EXHAUSTED, got %v", err)
	}
}

func TestStage35CLIAndAcceptance(t *testing.T) {
	ctx := context.Background()
	var stdout, stderr bytes.Buffer

	if code := cli.Execute(ctx, []string{"stage35", "--help"}, &stdout, &stderr, os.Getenv, app.BuildInfo{Version: "35.0-test"}); code != 0 {
		t.Fatalf("stage35 --help exited %d: %s", code, stderr.String())
	}
	for _, sub := range []string{"runtime", "telemetry", "readiness", "acceptance"} {
		stdout.Reset()
		stderr.Reset()
		if code := cli.Execute(ctx, []string{"stage35", sub, "--offline"}, &stdout, &stderr, os.Getenv, app.BuildInfo{Version: "35.0-test"}); code != 0 {
			t.Fatalf("stage35 %s --offline exited %d: %s", sub, code, stderr.String())
		}
	}
	var rep acceptance.Stage35Report
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
		t.Fatalf("decode stage35 report: %v", err)
	}
	if rep.SchemaVersion != "mantis.stage35.acceptance/v1" || rep.Stage != 35 || rep.LiveValidated {
		t.Fatalf("unexpected stage35 report: %+v", rep)
	}
	// --live must fail closed (exit 1) when Firecracker/Jailer are absent
	stdout.Reset()
	stderr.Reset()
	if code := cli.Execute(ctx, []string{"stage35", "acceptance", "--live"}, &stdout, &stderr, os.Getenv, app.BuildInfo{Version: "35.0-test"}); code != 1 {
		t.Fatalf("expected stage35 acceptance --live exit 1 when runtime absent, got %d", code)
	}
}

func FuzzStage35TelemetryIngestor(f *testing.F) {
	f.Add([]byte(`{"event_id":"e1","case_id":"c1","analysis_run_id":"r1","vm_id":"v1","source_component":"a","event_type":"agent_health","sequence_number":1}`))
	f.Add([]byte(`{bad`))
	f.Add([]byte{0xff, 0xfe})

	f.Fuzz(func(t *testing.T, raw []byte) {
		ing := telemetry.NewTelemetryIngestor("c1", "r1", "v1", 10)
		g, _ := evidencegraph.NewGraph("c1", "r1")
		_, _ = ing.IngestRaw(context.Background(), raw, g)
	})
}
