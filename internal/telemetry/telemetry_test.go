package telemetry

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"os"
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
)

func setupTelemetryEnv(t *testing.T) (config.Config, *evidence.Store, interfaces.CaseID, string) {
	t.Helper()
	// Use short /tmp path so Unix socket path stays <= 107 bytes.
	root, err := os.MkdirTemp("/tmp", "mantis-tel-")
	if err != nil {
		t.Fatalf("mkdtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })

	cfg := config.Default()
	cfg.Storage.CasesDir = filepath.Join(root, "cases")
	cfg.Storage.EvidenceDir = filepath.Join(root, "ev")
	cfg.Storage.TempDir = filepath.Join(root, "tmp")
	cfg.Storage.TelemetryDir = filepath.Join(root, "tel")

	caseMgr, err := cases.NewManager(cfg.Storage.CasesDir)
	if err != nil {
		t.Fatalf("NewManager() failed: %v", err)
	}
	sum := sha256.Sum256([]byte("fixture"))
	rec, err := caseMgr.RegisterSample(context.Background(), cases.RegisterRequest{
		OriginalFilename: "fixture.bin",
		StoredSample: sample.StoredSample{
			SHA256:         hex.EncodeToString(sum[:]),
			SizeBytes:      7,
			StoragePath:    filepath.Join(root, "fixture"),
			Identification: sample.Identification{DetectedType: "text", DetectedMIME: "text/plain"},
		},
	})
	if err != nil {
		t.Fatalf("RegisterSample() failed: %v", err)
	}

	evStore, err := evidence.NewStore(cfg.Storage.EvidenceDir, cfg.Storage.TempDir, cfg.Evidence.MaxEvidenceBytes, 30, caseMgr)
	if err != nil {
		t.Fatalf("NewStore() failed: %v", err)
	}
	return cfg, evStore, rec.ID, root
}

func TestValidateGuestFrame(t *testing.T) {
	_, meta, err := ValidateGuestFrame(GuestFrame{
		MessageType: "telemetry_event",
		Category:    "process",
		EventType:   "proc_exec",
		PID:         100,
		PPID:        1,
		Metadata:    map[string]string{"exe": "/bin/true"},
	})
	if err != nil || meta["exe"] != "/bin/true" {
		t.Fatalf("expected valid frame, got err=%v meta=%v", err, meta)
	}

	// Reject arbitrary command attempt.
	if _, _, err := ValidateGuestFrame(GuestFrame{
		MessageType: "exec_host_shell",
		Category:    "process",
		EventType:   "proc_exec",
	}); err == nil {
		t.Fatal("expected error for unsupported message_type")
	}

	// Reject unknown category.
	if _, _, err := ValidateGuestFrame(GuestFrame{
		MessageType: "telemetry_event",
		Category:    "unknown_cat",
		EventType:   "x",
	}); err == nil {
		t.Fatal("expected error for unsupported category")
	}
}

func TestSessionLifecycleGuestTransportAndEvidence(t *testing.T) {
	cfg, evStore, caseID, _ := setupTelemetryEnv(t)
	cfg.Telemetry.MaxEventBytes = 512
	log, _ := logger.New(cfg.Logging, io.Discard)

	mgr, err := NewManager(cfg, log, evStore)
	if err != nil {
		t.Fatalf("NewManager() failed: %v", err)
	}

	execID := interfaces.ExecutionID("exec-tel-1")
	st, token, err := mgr.StartSession(context.Background(), caseID, execID)
	if err != nil {
		t.Fatalf("StartSession() failed: %v", err)
	}

	var iface interfaces.TelemetryCollector = mgr
	streamCh, err := iface.Collect(context.Background(), execID)
	if err != nil {
		t.Fatalf("Collect() failed: %v", err)
	}

	conn, err := net.Dial("unix", st.SocketPath)
	if err != nil {
		t.Fatalf("dial guest socket: %v", err)
	}
	defer func() { _ = conn.Close() }()

	// 1. Unauthenticated frame -> rejected_auth.
	_, _ = conn.Write([]byte(`{"auth_token":"wrong","message_type":"telemetry_event","category":"process","event_type":"exec"}` + "\n"))
	// 2. Malformed JSON -> rejected_malformed.
	_, _ = conn.Write([]byte("{bad-json\n"))
	// 3. Unknown command -> rejected_malformed.
	bCmd, _ := json.Marshal(GuestFrame{AuthToken: token, MessageType: "run_cmd", Category: "process", EventType: "exec"})
	_, _ = conn.Write(append(bCmd, '\n'))
	// 4. Oversized frame -> rejected_oversized (server closes conn deterministically after recording rejection).
	_, _ = conn.Write([]byte(strings.Repeat("A", 600) + "\n"))
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var eofBuf [1]byte
	_, _ = conn.Read(eofBuf[:]) // blocks until server handleConn processes all 4 frames and closes conn
	_ = conn.Close()

	// Reconnect and send valid authenticated guest frame.
	conn2, err := net.Dial("unix", st.SocketPath)
	if err != nil {
		t.Fatalf("redial guest socket: %v", err)
	}
	defer func() { _ = conn2.Close() }()
	guestTS := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	validFrame, _ := json.Marshal(GuestFrame{
		AuthToken:   token,
		MessageType: "telemetry_event",
		Category:    "process",
		EventType:   "process_created",
		Timestamp:   &guestTS,
		Sequence:    7,
		PID:         42,
		PPID:        1,
		Metadata:    map[string]string{"comm": "benign"},
	})
	_, _ = conn2.Write(append(validFrame, '\n'))

	// Also emit a host-observed event.
	mgr.IngestHostEvent(execID, "host_runtime", CategoryRuntime, "vm_running", map[string]string{"pid": "1234"})

	// Wait for at least 2 accepted events on streamCh.
	received := 0
	deadline := time.After(2 * time.Second)
	for received < 2 {
		select {
		case <-streamCh:
			received++
		case <-deadline:
			t.Fatalf("timed out waiting for accepted events (got %d)", received)
		}
	}

	finalSt, err := mgr.StopSession(context.Background(), execID)
	if err != nil {
		t.Fatalf("StopSession() failed: %v", err)
	}
	if finalSt.AcceptedEvents != 2 {
		t.Errorf("AcceptedEvents = %d, want 2", finalSt.AcceptedEvents)
	}
	if finalSt.Loss.RejectedAuth == 0 || finalSt.Loss.RejectedMalformed == 0 || finalSt.Loss.RejectedOversized == 0 || finalSt.Loss.Complete {
		t.Errorf("expected explicit rejection counts and Complete=false, got %+v", finalSt.Loss)
	}
	if finalSt.RawEvidenceID == "" || finalSt.SummaryEvidenceID == "" {
		t.Fatalf("expected raw and summary evidence IDs, got %+v", finalSt)
	}
	if err := evStore.Verify(context.Background(), finalSt.RawEvidenceID); err != nil {
		t.Fatalf("Verify(raw telemetry) failed: %v", err)
	}
	if err := evStore.Verify(context.Background(), finalSt.SummaryEvidenceID); err != nil {
		t.Fatalf("Verify(summary telemetry) failed: %v", err)
	}
}

func TestRateLimitDiskLimitAndConcurrentIsolation(t *testing.T) {
	cfg, evStore, caseID, _ := setupTelemetryEnv(t)
	cfg.Telemetry.MaxEventsPerSec = 3
	cfg.Telemetry.BufferCapacity = 2
	cfg.Telemetry.MaxConcurrentSessions = 2
	log, _ := logger.New(cfg.Logging, io.Discard)

	mgr, _ := NewManager(cfg, log, evStore)

	// Two concurrent sessions isolated.
	_, tok1, err := mgr.StartSession(context.Background(), caseID, "exec-c1")
	if err != nil {
		t.Fatalf("StartSession(c1) failed: %v", err)
	}
	_, tok2, err := mgr.StartSession(context.Background(), caseID, "exec-c2")
	if err != nil {
		t.Fatalf("StartSession(c2) failed: %v", err)
	}
	if tok1 == tok2 {
		t.Fatal("expected distinct per-session auth tokens")
	}
	// Third concurrent session hits MaxConcurrentSessions.
	if _, _, err := mgr.StartSession(context.Background(), caseID, "exec-c3"); err == nil {
		t.Fatal("expected ErrTooManySessions")
	}

	// Flood c1 beyond MaxEventsPerSec (3).
	for range 10 {
		mgr.IngestHostEvent("exec-c1", "host_runtime", CategoryRuntime, "tick", nil)
	}
	st1, _ := mgr.StopSession(context.Background(), "exec-c1")
	st2, _ := mgr.StopSession(context.Background(), "exec-c2")
	if st1.Loss.DroppedRateLimit == 0 || st1.Loss.Complete {
		t.Errorf("expected rate-limit drops on c1, got %+v", st1.Loss)
	}
	if st2.AcceptedEvents != 0 || !st2.Loss.Complete {
		t.Errorf("expected c2 isolated from c1 flood, got %+v", st2)
	}
}
