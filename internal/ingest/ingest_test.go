package ingest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/logger"
	"github.com/GAURAVVV30/Mantis/internal/sample"
)

func newTestConfig(root string) config.Config {
	cfg := config.Default()
	cfg.Storage.DataDir = filepath.Join(root, "data")
	cfg.Storage.TempDir = filepath.Join(root, "tmp")
	cfg.Storage.SamplesDir = filepath.Join(root, "data", "samples")
	cfg.Storage.CasesDir = filepath.Join(root, "data", "cases")
	cfg.Storage.EvidenceDir = filepath.Join(root, "data", "evidence")
	cfg.Ingestion.MaxSampleBytes = 4096
	return cfg
}

func TestIngestFileValidAndAuditLogging(t *testing.T) {
	root := t.TempDir()
	cfg := newTestConfig(root)

	var logBuf bytes.Buffer
	log, err := logger.New(cfg.Logging, &logBuf)
	if err != nil {
		t.Fatalf("logger.New() failed: %v", err)
	}

	svc, err := NewService(cfg, log)
	if err != nil {
		t.Fatalf("NewService() failed: %v", err)
	}

	srcDir := filepath.Join(root, "input")
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatalf("mkdir input: %v", err)
	}
	samplePath := filepath.Join(srcDir, "benign_elf.bin")
	payload := []byte("\x7fELF-benign-payload-do-not-execute")
	if err := os.WriteFile(samplePath, payload, 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}

	res, err := svc.IngestFile(context.Background(), samplePath)
	if err != nil {
		t.Fatalf("IngestFile() failed: %v", err)
	}

	wantHashBytes := sha256.Sum256(payload)
	wantHash := hex.EncodeToString(wantHashBytes[:])
	if res.Case.SampleSHA256 != wantHash {
		t.Errorf("SHA256 = %q, want %q", res.Case.SampleSHA256, wantHash)
	}
	if res.Duplicate {
		t.Error("expected Duplicate=false")
	}
	if res.Case.DetectedType != "elf" {
		t.Errorf("DetectedType = %q, want elf", res.Case.DetectedType)
	}

	// Verify stored bytes equal original bytes and are read-only.
	storedBytes, err := os.ReadFile(res.Case.StoragePath)
	if err != nil {
		t.Fatalf("read stored sample: %v", err)
	}
	if !bytes.Equal(storedBytes, payload) {
		t.Fatal("stored sample bytes mutated")
	}
	stInfo, err := os.Stat(res.Case.StoragePath)
	if err != nil {
		t.Fatalf("stat stored sample: %v", err)
	}
	if stInfo.Mode().Perm()&0o111 != 0 {
		t.Errorf("stored sample must not have execute bits, mode=%o", stInfo.Mode().Perm())
	}

	// Audit log contains structured events and NEVER sample payload text.
	logs := logBuf.String()
	if !strings.Contains(logs, "sample_ingestion_started") || !strings.Contains(logs, "sample_ingestion_completed") {
		t.Errorf("missing expected audit events in logs: %s", logs)
	}
	if strings.Contains(logs, "benign-payload-do-not-execute") {
		t.Error("audit log leaked sample contents")
	}
}

func TestIngestFileDuplicateAndFilenameCollision(t *testing.T) {
	root := t.TempDir()
	cfg := newTestConfig(root)
	log, _ := logger.New(cfg.Logging, &bytes.Buffer{})
	svc, err := NewService(cfg, log)
	if err != nil {
		t.Fatalf("NewService() failed: %v", err)
	}

	dirA := filepath.Join(root, "a")
	dirB := filepath.Join(root, "b")
	_ = os.MkdirAll(dirA, 0o700)
	_ = os.MkdirAll(dirB, 0o700)

	// Identical content with different filenames -> duplicate detection.
	sameBytes := []byte("identical-benign-sample-content")
	file1 := filepath.Join(dirA, "sample.bin")
	file2 := filepath.Join(dirB, "renamed.dat")
	_ = os.WriteFile(file1, sameBytes, 0o600)
	_ = os.WriteFile(file2, sameBytes, 0o600)

	r1, err := svc.IngestFile(context.Background(), file1)
	if err != nil {
		t.Fatalf("ingest file1: %v", err)
	}
	r2, err := svc.IngestFile(context.Background(), file2)
	if err != nil {
		t.Fatalf("ingest file2: %v", err)
	}
	if !r2.Duplicate || r2.CanonicalCaseID != r1.Case.ID {
		t.Fatalf("expected duplicate linked to %s, got %+v", r1.Case.ID, r2)
	}

	// Different content with same basename ("sample.bin") -> no storage overwrite.
	otherBytes := []byte("different-benign-sample-content")
	file3 := filepath.Join(dirB, "sample.bin")
	_ = os.WriteFile(file3, otherBytes, 0o600)

	r3, err := svc.IngestFile(context.Background(), file3)
	if err != nil {
		t.Fatalf("ingest file3: %v", err)
	}
	if r3.Duplicate {
		t.Fatal("different content with same filename should not be marked duplicate")
	}
	if r3.Case.StoragePath == r1.Case.StoragePath {
		t.Fatal("filename collision caused storage path collision")
	}
	if got, _ := os.ReadFile(r1.Case.StoragePath); !bytes.Equal(got, sameBytes) {
		t.Fatal("original sample bytes were overwritten on filename collision")
	}
	if got, _ := os.ReadFile(r3.Case.StoragePath); !bytes.Equal(got, otherBytes) {
		t.Fatal("second sample bytes were not preserved")
	}
}

func TestIngestSecurityAndFailureCases(t *testing.T) {
	root := t.TempDir()
	cfg := newTestConfig(root)
	cfg.Ingestion.MaxSampleBytes = 32
	log, _ := logger.New(cfg.Logging, &bytes.Buffer{})
	svc, err := NewService(cfg, log)
	if err != nil {
		t.Fatalf("NewService() failed: %v", err)
	}

	inDir := filepath.Join(root, "inputs")
	_ = os.MkdirAll(inDir, 0o700)

	emptyFile := filepath.Join(inDir, "empty.bin")
	_ = os.WriteFile(emptyFile, nil, 0o600)
	if _, err := svc.IngestFile(context.Background(), emptyFile); !errors.Is(err, sample.ErrEmptySample) {
		t.Errorf("empty file err = %v, want ErrEmptySample", err)
	}

	bigFile := filepath.Join(inDir, "big.bin")
	_ = os.WriteFile(bigFile, bytes.Repeat([]byte("X"), 33), 0o600)
	if _, err := svc.IngestFile(context.Background(), bigFile); !errors.Is(err, sample.ErrSampleTooLarge) {
		t.Errorf("oversized file err = %v, want ErrSampleTooLarge", err)
	}

	if _, err := svc.IngestFile(context.Background(), filepath.Join(inDir, "does-not-exist.bin")); !errors.Is(err, ErrFileNotFound) {
		t.Errorf("missing file err = %v, want ErrFileNotFound", err)
	}

	// Directory instead of regular file.
	if _, err := svc.IngestFile(context.Background(), inDir); !errors.Is(err, ErrNotRegularFile) {
		t.Errorf("directory err = %v, want ErrNotRegularFile", err)
	}

	// Path traversal and NUL byte (raw uncleaned paths).
	if _, err := svc.IngestFile(context.Background(), inDir+"/../inputs/empty.bin"); !errors.Is(err, ErrInvalidInputPath) {
		t.Errorf("traversal path err = %v, want ErrInvalidInputPath", err)
	}
	if _, err := svc.IngestFile(context.Background(), "../escape.bin"); !errors.Is(err, ErrInvalidInputPath) {
		t.Errorf("relative traversal path err = %v, want ErrInvalidInputPath", err)
	}
	if _, err := svc.IngestFile(context.Background(), "bad\x00file.bin"); !errors.Is(err, ErrInvalidInputPath) {
		t.Errorf("nul path err = %v, want ErrInvalidInputPath", err)
	}

	// Symlink file escape.
	target := filepath.Join(inDir, "real.bin")
	_ = os.WriteFile(target, []byte("real"), 0o600)
	symFile := filepath.Join(inDir, "link.bin")
	if err := os.Symlink(target, symFile); err != nil {
		t.Fatalf("create file symlink: %v", err)
	}
	if _, err := svc.IngestFile(context.Background(), symFile); !errors.Is(err, ErrSymlinkNotAllowed) {
		t.Errorf("symlink file err = %v, want ErrSymlinkNotAllowed", err)
	}

	// Symlink directory escape.
	symDir := filepath.Join(root, "symdir")
	if err := os.Symlink(inDir, symDir); err != nil {
		t.Fatalf("create dir symlink: %v", err)
	}
	if _, err := svc.IngestFile(context.Background(), filepath.Join(symDir, "real.bin")); !errors.Is(err, ErrSymlinkNotAllowed) {
		t.Errorf("symlink dir err = %v, want ErrSymlinkNotAllowed", err)
	}

	// Permission error (skip if running as root).
	if os.Geteuid() != 0 {
		noRead := filepath.Join(inDir, "noread.bin")
		_ = os.WriteFile(noRead, []byte("secret"), 0o000)
		t.Cleanup(func() { _ = os.Chmod(noRead, 0o600) })
		if _, err := svc.IngestFile(context.Background(), noRead); !errors.Is(err, ErrPermissionDenied) {
			t.Errorf("permission denied err = %v, want ErrPermissionDenied", err)
		}
	}

	// No cases should have been registered from failed attempts.
	allCases, err := svc.Cases().ListCases(context.Background())
	if err != nil {
		t.Fatalf("ListCases() failed: %v", err)
	}
	if len(allCases) != 0 {
		t.Errorf("expected 0 cases after rejected ingestions, got %d", len(allCases))
	}
}

func TestIngestAllowedBaseDirAndInterruptedStream(t *testing.T) {
	root := t.TempDir()
	allowed := filepath.Join(root, "dropzone")
	outside := filepath.Join(root, "outside")
	_ = os.MkdirAll(allowed, 0o700)
	_ = os.MkdirAll(outside, 0o700)

	outsideFile := filepath.Join(outside, "sample.bin")
	_ = os.WriteFile(outsideFile, []byte("outside"), 0o600)

	cfg := newTestConfig(root)
	cfg.Ingestion.AllowedBaseDir = allowed
	log, _ := logger.New(cfg.Logging, &bytes.Buffer{})
	svc, err := NewService(cfg, log)
	if err != nil {
		t.Fatalf("NewService() failed: %v", err)
	}

	if _, err := svc.IngestFile(context.Background(), outsideFile); !errors.Is(err, ErrOutsideAllowedBase) {
		t.Errorf("expected ErrOutsideAllowedBase, got %v", err)
	}

	// Interrupted stream via canceled context leaves no case record.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := svc.Ingest(ctx, "interrupted.bin", bytes.NewReader([]byte("abc"))); !errors.Is(err, sample.ErrInterrupted) {
		t.Errorf("expected ErrInterrupted, got %v", err)
	}

	list, err := svc.Cases().ListCases(context.Background())
	if err != nil {
		t.Fatalf("ListCases() failed: %v", err)
	}
	if len(list) != 0 {
		t.Errorf("expected 0 cases after failures, got %d", len(list))
	}
}

func TestConcurrentIngestion(t *testing.T) {
	root := t.TempDir()
	cfg := newTestConfig(root)
	log, _ := logger.New(cfg.Logging, &bytes.Buffer{})
	svc, err := NewService(cfg, log)
	if err != nil {
		t.Fatalf("NewService() failed: %v", err)
	}

	srcDir := filepath.Join(root, "concurrent")
	_ = os.MkdirAll(srcDir, 0o700)

	const workers = 16
	paths := make([]string, workers)
	for i := range workers {
		p := filepath.Join(srcDir, fmt.Sprintf("sample-%d.bin", i))
		// Half unique, half duplicate of sample-0.
		content := []byte("shared-benign-content")
		if i%2 == 1 {
			content = []byte(fmt.Sprintf("unique-benign-content-%d", i))
		}
		_ = os.WriteFile(p, content, 0o600)
		paths[i] = p
	}

	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if _, err := svc.IngestFile(context.Background(), paths[idx]); err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)

	for err := range errs {
		t.Fatalf("concurrent ingestion failed: %v", err)
	}

	recs, err := svc.Cases().ListCases(context.Background())
	if err != nil {
		t.Fatalf("ListCases() failed: %v", err)
	}
	if len(recs) != workers {
		t.Fatalf("expected %d case records, got %d", workers, len(recs))
	}

	dupCount := 0
	for _, r := range recs {
		if r.Duplicate {
			dupCount++
		}
	}
	// Out of 8 identical copies, 1 is canonical and 7 are duplicates.
	if dupCount != 7 {
		t.Errorf("expected 7 duplicate cases, got %d", dupCount)
	}
}
