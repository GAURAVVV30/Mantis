package intake

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/cases"
	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/evidence"
	"github.com/GAURAVVV30/Mantis/internal/execution"
	"github.com/GAURAVVV30/Mantis/internal/ingest"
	"github.com/GAURAVVV30/Mantis/internal/interfaces"
	"github.com/GAURAVVV30/Mantis/internal/logger"
	"github.com/GAURAVVV30/Mantis/internal/sample"
)

func testIntakeConfig(t *testing.T) config.Config {
	t.Helper()
	tmp := t.TempDir()
	cfg := config.Default()
	cfg.Storage.DataDir = tmp
	cfg.Storage.TempDir = filepath.Join(tmp, "tmp")
	cfg.Storage.SamplesDir = filepath.Join(tmp, "samples")
	cfg.Storage.CasesDir = filepath.Join(tmp, "cases")
	cfg.Storage.EvidenceDir = filepath.Join(tmp, "evidence")
	cfg.Storage.ExecutionDir = filepath.Join(tmp, "executions")
	cfg.Storage.IntakeDir = filepath.Join(tmp, "intake")
	cfg.Storage.RuntimeDir = filepath.Join(tmp, "runtime")
	return cfg
}

func makeZipBytes(t *testing.T, entries map[string]string, encrypted bool) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range entries {
		hdr := &zip.FileHeader{Name: name, Method: zip.Deflate}
		if encrypted {
			hdr.Flags |= 0x1
		}
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			t.Fatalf("zip CreateHeader: %v", err)
		}
		_, _ = w.Write([]byte(content))
	}
	_ = zw.Close()
	return buf.Bytes()
}

func makeTarBytes(t *testing.T, entries map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for name, content := range entries {
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(content)), Format: tar.FormatUSTAR})
		_, _ = tw.Write([]byte(content))
	}
	_ = tw.Close()
	return buf.Bytes()
}

func makeGzipBytes(t *testing.T, content string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	_, _ = gw.Write([]byte(content))
	_ = gw.Close()
	return buf.Bytes()
}

func setupIntakeService(t *testing.T, cfg config.Config) (*Service, interfaces.CaseID, *evidence.Store) {
	t.Helper()
	log, _ := logger.New(cfg.Logging, &bytes.Buffer{})
	ingSvc, err := ingest.NewService(cfg, log)
	if err != nil {
		t.Fatalf("ingest.NewService: %v", err)
	}
	seed := filepath.Join(t.TempDir(), "seed.bin")
	_ = os.WriteFile(seed, []byte("\x7fELF-seed-case"), 0o600)
	res, err := ingSvc.IngestFile(context.Background(), seed)
	if err != nil {
		t.Fatalf("IngestFile: %v", err)
	}
	sStore, err := sample.NewStore(cfg.Storage.SamplesDir, cfg.Storage.TempDir, cfg.Intake.MaxUploadBytes, false)
	if err != nil {
		t.Fatalf("sample.NewStore: %v", err)
	}
	svc, err := NewService(cfg, log, sStore, ingSvc.Cases(), ingSvc.Evidence())
	if err != nil {
		t.Fatalf("intake.NewService: %v", err)
	}
	return svc, res.Case.ID, ingSvc.Evidence()
}

func TestArchiveValidationAndUploadLifecycle(t *testing.T) {
	ctx := context.Background()
	cfg := testIntakeConfig(t)
	cfg.Intake.MaxUploadBytes = 4096
	cfg.Intake.MaxArchiveEntries = 3
	cfg.Intake.MaxDeclaredUncompressedBytes = 2048

	svc, caseID, evStore := setupIntakeService(t, cfg)

	// 1. Valid ZIP with traversal & nested indicator flagged in metadata (never extracted!)
	zipBytes := makeZipBytes(t, map[string]string{"../inner.zip": "harmless-payload"}, false)
	artZip, err := svc.UploadArchive(ctx, UploadRequest{
		CaseID:   string(caseID),
		Filename: "../../evil.zip",
		Analyst:  "tester",
		Reader:   bytes.NewReader(zipBytes),
	})
	if err != nil {
		t.Fatalf("UploadArchive zip: %v", err)
	}
	if artZip.State != StateValidated || artZip.Archive.Format != "zip" || artZip.SanitizedFilename != "evil.zip" {
		t.Fatalf("unexpected zip artifact: %+v", artZip)
	}
	if len(artZip.Archive.TraversalIndicators) == 0 || len(artZip.Archive.NestedArchiveIndicators) == 0 {
		t.Fatalf("expected traversal & nested archive indicators, got %+v", artZip.Archive)
	}
	if err := evStore.Verify(ctx, interfaces.EvidenceID(artZip.EvidenceID)); err != nil {
		t.Fatalf("evidence Verify failed: %v", err)
	}

	// 2. Valid TAR & GZIP
	if artTar, err := svc.UploadArchive(ctx, UploadRequest{CaseID: string(caseID), Filename: "b.tar", Reader: bytes.NewReader(makeTarBytes(t, map[string]string{"a.txt": "hello"}))}); err != nil || artTar.Archive.Format != "tar" {
		t.Fatalf("tar upload failed: %+v, err=%v", artTar, err)
	}
	if artGz, err := svc.UploadArchive(ctx, UploadRequest{CaseID: string(caseID), Filename: "c.gz", Reader: bytes.NewReader(makeGzipBytes(t, "hello gzip"))}); err != nil || artGz.Archive.Format != "gzip" {
		t.Fatalf("gzip upload failed: %+v, err=%v", artGz, err)
	}

	// 3. Duplicate upload preserves immutable storage
	dupArt, err := svc.UploadArchive(ctx, UploadRequest{CaseID: string(caseID), Filename: "dup.zip", Reader: bytes.NewReader(zipBytes)})
	if err != nil || !dupArt.Duplicate {
		t.Fatalf("expected duplicate flag, got %+v (err=%v)", dupArt, err)
	}

	// 4. Rejections: empty, oversized, misleading extension, encrypted zip, entry limit
	if _, err := svc.UploadArchive(ctx, UploadRequest{CaseID: string(caseID), Filename: "empty.zip", Reader: bytes.NewReader(nil)}); !errors.Is(err, sample.ErrEmptySample) {
		t.Fatalf("expected ErrEmptySample, got %v", err)
	}
	if _, err := svc.UploadArchive(ctx, UploadRequest{CaseID: string(caseID), Filename: "big.zip", Reader: bytes.NewReader(bytes.Repeat([]byte("A"), 5000))}); !errors.Is(err, sample.ErrSampleTooLarge) {
		t.Fatalf("expected ErrSampleTooLarge, got %v", err)
	}
	if _, err := svc.UploadArchive(ctx, UploadRequest{CaseID: string(caseID), Filename: "fake.zip", Reader: bytes.NewReader([]byte("not-a-zip"))}); !errors.Is(err, ErrUnsupportedArchive) {
		t.Fatalf("expected ErrUnsupportedArchive for misleading extension, got %v", err)
	}
	if _, err := svc.UploadArchive(ctx, UploadRequest{CaseID: string(caseID), Filename: "enc.zip", Reader: bytes.NewReader(makeZipBytes(t, map[string]string{"a": "b"}, true))}); !errors.Is(err, ErrEncryptedArchive) {
		t.Fatalf("expected ErrEncryptedArchive, got %v", err)
	}
	if _, err := svc.UploadArchive(ctx, UploadRequest{CaseID: string(caseID), Filename: "many.zip", Reader: bytes.NewReader(makeZipBytes(t, map[string]string{"1": "a", "2": "b", "3": "c", "4": "d"}, false))}); !errors.Is(err, ErrInvalidArchive) {
		t.Fatalf("expected ErrInvalidArchive for entry limit, got %v", err)
	}

	// 5. Concurrent uploads do not collide
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			b := makeZipBytes(t, map[string]string{"f": strings.Repeat("x", idx+1)}, false)
			if _, err := svc.UploadArchive(ctx, UploadRequest{CaseID: string(caseID), Filename: "c.zip", Reader: bytes.NewReader(b)}); err != nil {
				t.Errorf("concurrent upload %d failed: %v", idx, err)
			}
		}(i)
	}
	wg.Wait()
}

func TestControlledGuestTransferAndStateMachine(t *testing.T) {
	ctx := context.Background()
	cfg := testIntakeConfig(t)
	cfg.Intake.MaxTransferRetries = 1
	cfg.Intake.TransferTimeout = 2 * time.Second

	svc, caseID, _ := setupIntakeService(t, cfg)
	zipBytes := makeZipBytes(t, map[string]string{"sample.bin": "payload"}, false)
	art, err := svc.UploadArchive(ctx, UploadRequest{CaseID: string(caseID), Filename: "payload.zip", Reader: bytes.NewReader(zipBytes)})
	if err != nil {
		t.Fatalf("UploadArchive: %v", err)
	}

	// Create authorized Stage 6 job record
	execID := "exec-s17-1"
	jobDir := filepath.Join(cfg.Storage.ExecutionDir, "jobs", execID)
	_ = os.MkdirAll(jobDir, 0o750)
	jobRaw, _ := json.Marshal(execution.Job{ExecutionID: interfaces.ExecutionID(execID), CaseID: caseID, State: execution.StateReady})
	_ = os.WriteFile(filepath.Join(jobDir, "job.json"), jobRaw, 0o600)

	// Start fake authenticated guest UDS server
	sockDir, _ := os.MkdirTemp("/tmp", "mantis-s17-sock-")
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "transfer.sock")

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	const expectedToken = "secret-guest-token"
	var failFirstAttempt sync.Mutex
	attemptNum := 0
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				hdrLine, err := br.ReadBytes('\n')
				if err != nil {
					return
				}
				var hdr struct {
					AuthToken string `json:"auth_token"`
					SizeBytes int64  `json:"size_bytes"`
				}
				_ = json.Unmarshal(hdrLine, &hdr)
				if hdr.AuthToken != expectedToken {
					_ = json.NewEncoder(c).Encode(TransferAck{Accepted: false, Error: "bad token"})
					return
				}
				failFirstAttempt.Lock()
				attemptNum++
				cur := attemptNum
				failFirstAttempt.Unlock()
				if cur == 1 {
					return // simulate transient drop on attempt 1 to test deterministic retry
				}
				h := sha256.New()
				n, _ := io.Copy(h, io.LimitReader(br, hdr.SizeBytes))
				_ = json.NewEncoder(c).Encode(TransferAck{
					Accepted:      true,
					BytesReceived: n,
					SHA256:        hex.EncodeToString(h.Sum(nil)),
					GuestRef:      "/guest/workspace/payload.zip",
				})
			}(conn)
		}
	}()

	// 1. Unauthorized case rejected
	if _, err := svc.InitiateTransfer(ctx, TransferRequest{
		CaseID: "CASE-WRONG", ArtifactID: art.ArtifactID, ExecutionID: execID,
		Transport: &UDSGuestTransport{SocketPath: sockPath, AuthToken: expectedToken},
	}); !errors.Is(err, ErrTransferUnauthorized) {
		t.Fatalf("expected ErrTransferUnauthorized, got %v", err)
	}

	// 2. Guest auth failure rejected
	if _, err := svc.InitiateTransfer(ctx, TransferRequest{
		CaseID: string(caseID), ArtifactID: art.ArtifactID, ExecutionID: execID,
		Transport: &UDSGuestTransport{SocketPath: sockPath, AuthToken: "wrong-token"},
	}); !errors.Is(err, ErrTransferUnauthorized) {
		t.Fatalf("expected guest auth failure, got %v", err)
	}

	// 3. Valid transfer retries transient drop on attempt 1 and succeeds on attempt 2
	tr, err := svc.InitiateTransfer(ctx, TransferRequest{
		CaseID: string(caseID), ArtifactID: art.ArtifactID, ExecutionID: execID,
		Transport: &UDSGuestTransport{SocketPath: sockPath, AuthToken: expectedToken},
	})
	if err != nil {
		t.Fatalf("InitiateTransfer failed: %v", err)
	}
	if tr.State != StateTransferVerified || tr.Attempts != 2 || tr.VerifiedSHA != art.SHA256 {
		t.Fatalf("unexpected transfer result: %+v", tr)
	}

	// 4. Duplicate transfer request is idempotent
	trDup, err := svc.InitiateTransfer(ctx, TransferRequest{
		CaseID: string(caseID), ArtifactID: art.ArtifactID, ExecutionID: execID,
		Transport: &UDSGuestTransport{SocketPath: sockPath, AuthToken: expectedToken},
	})
	if err != nil || trDup.TransferID != tr.TransferID {
		t.Fatalf("expected idempotent transfer %s, got %+v (err=%v)", tr.TransferID, trDup, err)
	}

	// 5. Invalid state transition rejected
	if ValidTransition(StateRejected, StateTransferring) {
		t.Fatalf("expected REJECTED -> TRANSFERRING to be invalid")
	}
	var _ = cases.Manager{}
}

func BenchmarkStreamingArchiveUpload(b *testing.B) {
	cfg := config.Default()
	tmp := b.TempDir()
	cfg.Storage.DataDir = tmp
	cfg.Storage.TempDir = filepath.Join(tmp, "tmp")
	cfg.Storage.SamplesDir = filepath.Join(tmp, "samples")
	cfg.Storage.CasesDir = filepath.Join(tmp, "cases")
	cfg.Storage.EvidenceDir = filepath.Join(tmp, "evidence")
	cfg.Storage.IntakeDir = filepath.Join(tmp, "intake")

	log, _ := logger.New(cfg.Logging, io.Discard)
	ingSvc, _ := ingest.NewService(cfg, log)
	seed := filepath.Join(tmp, "seed.bin")
	_ = os.WriteFile(seed, []byte("\x7fELF-bench"), 0o600)
	res, _ := ingSvc.IngestFile(context.Background(), seed)
	sStore, _ := sample.NewStore(cfg.Storage.SamplesDir, cfg.Storage.TempDir, cfg.Intake.MaxUploadBytes, false)
	svc, _ := NewService(cfg, log, sStore, ingSvc.Cases(), ingSvc.Evidence())

	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	_, _ = gw.Write(bytes.Repeat([]byte("MANTIS"), 4096))
	_ = gw.Close()
	payload := buf.Bytes()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := svc.UploadArchive(context.Background(), UploadRequest{
			CaseID:   string(res.Case.ID),
			Filename: "bench.gz",
			Reader:   bytes.NewReader(payload),
		})
		if err != nil {
			b.Fatalf("UploadArchive: %v", err)
		}
	}
}
