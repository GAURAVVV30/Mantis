package correlation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/cases"
	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/evidence"
	"github.com/GAURAVVV30/Mantis/internal/interfaces"
	"github.com/GAURAVVV30/Mantis/internal/logger"
	"github.com/GAURAVVV30/Mantis/internal/sample"
	"github.com/GAURAVVV30/Mantis/internal/telemetry"
)

func TestNormalizeStreamEdgeCases(t *testing.T) {
	cfg := config.Default().Processing
	cfg.MaxClockSkew = 2 * time.Second

	caseID := interfaces.CaseID("CASE-20261205-0001")
	execID := interfaces.ExecutionID("exec-norm-1")
	evID := interfaces.EvidenceID("EVD-20261205-0001")
	baseTS := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	skewTS := baseTS.Add(-30 * time.Second)

	lines := []string{
		// 1. Valid guest process event (with clock skew).
		mustJSON(t, telemetry.Event{
			EventID: "TEL-1", SchemaVersion: telemetry.SchemaVersion, CaseID: caseID, ExecutionID: execID,
			Source: "guest_vsock", Category: telemetry.CategoryProcess, EventType: "proc_exec",
			SourceTimestamp: &skewTS, HostReceiptTimestamp: baseTS, GuestSequence: 1, HostSequence: 1,
			PID: 10, PPID: 1, TrustLevel: telemetry.TrustGuestUntrusted,
			Metadata: map[string]string{"comm": "worker"},
		}),
		// 2. Exact duplicate of TEL-1.
		mustJSON(t, telemetry.Event{
			EventID: "TEL-2", SchemaVersion: telemetry.SchemaVersion, CaseID: caseID, ExecutionID: execID,
			Source: "guest_vsock", Category: telemetry.CategoryProcess, EventType: "proc_exec",
			SourceTimestamp: &skewTS, HostReceiptTimestamp: baseTS.Add(10 * time.Millisecond), GuestSequence: 1, HostSequence: 2,
			PID: 10, PPID: 1, TrustLevel: telemetry.TrustGuestUntrusted,
			Metadata: map[string]string{"comm": "worker"},
		}),
		// 3. Malformed JSON line.
		`{not-valid-json`,
		// 4. Unsupported schema version.
		mustJSON(t, telemetry.Event{
			EventID: "TEL-3", SchemaVersion: "mantis.stage99/v9", CaseID: caseID, ExecutionID: execID,
			Source: "guest_vsock", Category: telemetry.CategoryFile, EventType: "file_open",
			HostReceiptTimestamp: baseTS.Add(20 * time.Millisecond), HostSequence: 3,
		}),
		// 5. Cross-case event (must be rejected).
		mustJSON(t, telemetry.Event{
			EventID: "TEL-4", SchemaVersion: telemetry.SchemaVersion, CaseID: "CASE-OTHER", ExecutionID: execID,
			Source: "guest_vsock", Category: telemetry.CategoryFile, EventType: "file_open",
			HostReceiptTimestamp: baseTS.Add(30 * time.Millisecond), HostSequence: 4,
		}),
		// 6. Valid file event with sequence gap (HostSequence 1 -> 5).
		mustJSON(t, telemetry.Event{
			EventID: "TEL-5", SchemaVersion: telemetry.SchemaVersion, CaseID: caseID, ExecutionID: execID,
			Source: "guest_vsock", Category: telemetry.CategoryFile, EventType: "file_write",
			HostReceiptTimestamp: baseTS.Add(40 * time.Millisecond), GuestSequence: 5, HostSequence: 5,
			PID: 10, TrustLevel: telemetry.TrustGuestUntrusted,
			Metadata: map[string]string{"path": "/tmp/out.txt"},
		}),
	}

	input := strings.Join(lines, "\n") + "\n"
	out, err := NormalizeStream(context.Background(), strings.NewReader(input), evID, "abc", caseID, execID, cfg)
	if err != nil {
		t.Fatalf("NormalizeStream() failed: %v", err)
	}

	if len(out.Events) != 2 {
		t.Fatalf("expected 2 unique normalized events, got %d", len(out.Events))
	}
	if out.DuplicateCount != 1 || out.Events[0].DuplicateCount != 1 {
		t.Errorf("expected 1 duplicate counted, got total=%d first=%d", out.DuplicateCount, out.Events[0].DuplicateCount)
	}
	if out.MalformedCount != 2 { // bad JSON + cross-case scope_mismatch
		t.Errorf("MalformedCount = %d, want 2", out.MalformedCount)
	}
	if out.UnsupportedSchemaCount != 1 {
		t.Errorf("UnsupportedSchemaCount = %d, want 1", out.UnsupportedSchemaCount)
	}
	if out.ClockSkewCount != 1 || !out.Events[0].ClockSkewDetected {
		t.Errorf("expected clock skew detected, got count=%d", out.ClockSkewCount)
	}
	if out.SequenceGaps == 0 || !out.OrderingUncertain {
		t.Errorf("expected sequence gap and OrderingUncertain=true, got gaps=%d uncertain=%t", out.SequenceGaps, out.OrderingUncertain)
	}

	// Verify truncation limit.
	smallCfg := cfg
	smallCfg.MaxEvents = 1
	truncOut, err := NormalizeStream(context.Background(), strings.NewReader(input), evID, "abc", caseID, execID, smallCfg)
	if err != nil {
		t.Fatalf("NormalizeStream(trunc) failed: %v", err)
	}
	if !truncOut.Truncated {
		t.Error("expected Truncated=true when MaxEvents=1")
	}
}

func TestCorrelateDeterminismAndFactualSummaries(t *testing.T) {
	cfg := config.Default().Processing
	caseID := interfaces.CaseID("CASE-20261205-0002")
	execID := interfaces.ExecutionID("exec-cor-1")
	evID := interfaces.EvidenceID("EVD-20261205-0002")
	t0 := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

	events := []NormalizedEvent{
		{NormalizedID: "NRM-1", CaseID: caseID, ExecutionID: execID, SourceEvidenceID: evID, TrustLevel: telemetry.TrustHostObserved, Category: telemetry.CategoryExecution, Subtype: "execution_started", NormalizedTimestamp: t0},
		{NormalizedID: "NRM-2", CaseID: caseID, ExecutionID: execID, SourceEvidenceID: evID, TrustLevel: telemetry.TrustHostObserved, Category: telemetry.CategoryRuntime, Subtype: "sandbox_started", NormalizedTimestamp: t0.Add(10 * time.Millisecond)},
		{NormalizedID: "NRM-3", CaseID: caseID, ExecutionID: execID, SourceEvidenceID: evID, TrustLevel: telemetry.TrustGuestUntrusted, Category: telemetry.CategoryProcess, Subtype: "proc_exec", PID: 100, PPID: 1, NormalizedTimestamp: t0.Add(20 * time.Millisecond)},
		{NormalizedID: "NRM-4", CaseID: caseID, ExecutionID: execID, SourceEvidenceID: evID, TrustLevel: telemetry.TrustGuestUntrusted, Category: telemetry.CategoryProcess, Subtype: "proc_exec", PID: 200, PPID: 100, NormalizedTimestamp: t0.Add(30 * time.Millisecond)},
		{NormalizedID: "NRM-5", CaseID: caseID, ExecutionID: execID, SourceEvidenceID: evID, TrustLevel: telemetry.TrustGuestUntrusted, Category: telemetry.CategoryFile, Subtype: "file_write", PID: 200, FileRef: "/tmp/a", NormalizedTimestamp: t0.Add(40 * time.Millisecond)},
		{NormalizedID: "NRM-6", CaseID: caseID, ExecutionID: execID, SourceEvidenceID: evID, TrustLevel: telemetry.TrustGuestUntrusted, Category: telemetry.CategoryNetwork, Subtype: "dns_query", DNSQuery: "example.sim", NormalizedTimestamp: t0.Add(50 * time.Millisecond)},
		{NormalizedID: "NRM-7", CaseID: caseID, ExecutionID: execID, SourceEvidenceID: evID, TrustLevel: telemetry.TrustGuestUntrusted, Category: telemetry.CategoryNetwork, Subtype: "tcp_connect", NetworkEndpoint: "172.30.0.1:80", NormalizedTimestamp: t0.Add(100 * time.Millisecond)},
	}

	c1, b1, trunc1 := Correlate(events, caseID, execID, evID, cfg)
	c2, b2, trunc2 := Correlate(events, caseID, execID, evID, cfg)
	if trunc1 || trunc2 {
		t.Fatal("unexpected truncation")
	}
	if len(c1) != 4 || len(b1) != 4 {
		t.Fatalf("expected 4 correlations and 4 behavioral records, got %d / %d", len(c1), len(b1))
	}
	for i := range c1 {
		if c1[i].CorrelationID != c2[i].CorrelationID || b1[i].RecordID != b2[i].RecordID {
			t.Fatal("correlation output is not deterministic")
		}
		lowerSum := strings.ToLower(b1[i].Summary)
		if strings.Contains(lowerSum, "malicious") || strings.Contains(lowerSum, "command-and-control") {
			t.Errorf("summary must not contain unsupported verdict: %q", b1[i].Summary)
		}
	}
}

func TestProcessorEndToEndAndIdempotency(t *testing.T) {
	root := t.TempDir()
	cfg := config.Default()
	cfg.Storage.CasesDir = filepath.Join(root, "cases")
	cfg.Storage.EvidenceDir = filepath.Join(root, "ev")
	cfg.Storage.TempDir = filepath.Join(root, "tmp")
	cfg.Storage.TelemetryDir = filepath.Join(root, "tel")
	cfg.Storage.ProcessingDir = filepath.Join(root, "proc")

	log, _ := logger.New(cfg.Logging, io.Discard)
	caseMgr, _ := cases.NewManager(cfg.Storage.CasesDir)
	sum := sha256.Sum256([]byte("fixture"))
	caseRec, _ := caseMgr.RegisterSample(context.Background(), cases.RegisterRequest{
		OriginalFilename: "fixture.bin",
		StoredSample: sample.StoredSample{
			SHA256:         hex.EncodeToString(sum[:]),
			SizeBytes:      7,
			StoragePath:    filepath.Join(root, "fixture"),
			Identification: sample.Identification{DetectedType: "text", DetectedMIME: "text/plain"},
		},
	})
	evStore, _ := evidence.NewStore(cfg.Storage.EvidenceDir, cfg.Storage.TempDir, cfg.Evidence.MaxEvidenceBytes, 30, caseMgr)
	telMgr, _ := telemetry.NewManager(cfg, log, evStore)

	execID := interfaces.ExecutionID("exec-proc-1")
	if _, _, err := telMgr.StartSession(context.Background(), caseRec.ID, execID); err != nil {
		t.Fatalf("StartSession() failed: %v", err)
	}
	telMgr.IngestHostEvent(execID, "execution_lifecycle", telemetry.CategoryExecution, "execution_started", nil)
	telMgr.IngestHostEvent(execID, "host_runtime", telemetry.CategoryRuntime, "sandbox_started", nil)
	if _, err := telMgr.StopSession(context.Background(), execID); err != nil {
		t.Fatalf("StopSession() failed: %v", err)
	}

	proc, err := NewProcessor(cfg, log, evStore, nil, telMgr)
	if err != nil {
		t.Fatalf("NewProcessor() failed: %v", err)
	}

	res1, err := proc.ProcessExecution(context.Background(), execID)
	if err != nil {
		t.Fatalf("ProcessExecution(1) failed: %v", err)
	}
	if res1.Status.State != "complete" || len(res1.Status.DerivedEvidenceIDs) != 3 {
		t.Fatalf("unexpected first ProcessExecution status: %+v", res1.Status)
	}

	// Idempotent reprocessing returns same DerivedEvidenceIDs without duplicates.
	res2, err := proc.ProcessExecution(context.Background(), execID)
	if err != nil {
		t.Fatalf("ProcessExecution(2) failed: %v", err)
	}
	if res2.Status.DerivedEvidenceIDs[0] != res1.Status.DerivedEvidenceIDs[0] {
		t.Fatal("expected idempotent reprocessing to reuse existing derived evidence IDs")
	}

	// Query methods return persisted results.
	st, err := proc.Status(context.Background(), execID)
	if err != nil || st.State != "complete" {
		t.Fatalf("Status() failed: err=%v st=%+v", err, st)
	}
	cors, err := proc.Correlations(context.Background(), execID)
	if err != nil || len(cors) != 1 {
		t.Fatalf("Correlations() failed: err=%v len=%d", err, len(cors))
	}
	behs, err := proc.Behaviors(context.Background(), execID)
	if err != nil || len(behs) != 1 {
		t.Fatalf("Behaviors() failed: err=%v len=%d", err, len(behs))
	}

	var unused bytes.Buffer
	_ = unused
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal json: %v", err)
	}
	return string(b)
}
