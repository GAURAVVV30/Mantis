package sample

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestIdentifyHeader(t *testing.T) {
	cases := []struct {
		name     string
		data     []byte
		wantType string
		wantExec bool
	}{
		{name: "elf", data: []byte{0x7f, 'E', 'L', 'F', 0x02, 0x01}, wantType: "elf", wantExec: true},
		{name: "pe", data: []byte{'M', 'Z', 0x90, 0x00}, wantType: "pe", wantExec: true},
		{name: "macho", data: []byte{0xcf, 0xfa, 0xed, 0xfe, 0x07}, wantType: "macho", wantExec: true},
		{name: "pdf", data: []byte("%PDF-1.7\n"), wantType: "pdf", wantExec: false},
		{name: "zip", data: []byte{'P', 'K', 0x03, 0x04, 0x14}, wantType: "zip", wantExec: false},
		{name: "gzip", data: []byte{0x1f, 0x8b, 0x08, 0x00}, wantType: "gzip", wantExec: false},
		{name: "script", data: []byte("#!/bin/sh\necho hi\n"), wantType: "script", wantExec: true},
		{name: "text", data: []byte("hello forensic world\n"), wantType: "text", wantExec: false},
		{name: "unknown", data: []byte{0x00, 0x01, 0xff, 0xfe}, wantType: "unknown", wantExec: false},
		{name: "empty", data: nil, wantType: "empty", wantExec: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			id := IdentifyHeader(tc.data)
			if id.DetectedType != tc.wantType {
				t.Errorf("DetectedType = %q, want %q", id.DetectedType, tc.wantType)
			}
			if id.IsExecutableFormat != tc.wantExec {
				t.Errorf("IsExecutableFormat = %v, want %v", id.IsExecutableFormat, tc.wantExec)
			}
		})
	}
}

func TestSanitizeFilename(t *testing.T) {
	if got := SanitizeFilename("../../evil\x00name:test.exe"); got != "evilname_test.exe" {
		t.Errorf("SanitizeFilename = %q", got)
	}
	if got := SanitizeFilename(".."); got != "unnamed_sample" {
		t.Errorf("SanitizeFilename('..') = %q", got)
	}
}

func TestStorePutStreamAndIntegrity(t *testing.T) {
	root := t.TempDir()
	samplesDir := filepath.Join(root, "samples")
	tempDir := filepath.Join(root, "tmp")

	st, err := NewStore(samplesDir, tempDir, 1024, false)
	if err != nil {
		t.Fatalf("NewStore() failed: %v", err)
	}

	payload := []byte("\x7fELF-benign-test-fixture-bytes")
	sumBytes := sha256.Sum256(payload)
	wantHash := hex.EncodeToString(sumBytes[:])

	first, err := st.PutStream(context.Background(), bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("PutStream(first) failed: %v", err)
	}
	if first.SHA256 != wantHash {
		t.Errorf("SHA256 = %q, want %q", first.SHA256, wantHash)
	}
	if first.AlreadyExisted {
		t.Error("expected AlreadyExisted=false on first store")
	}
	if first.Identification.DetectedType != "elf" {
		t.Errorf("DetectedType = %q, want elf", first.Identification.DetectedType)
	}

	info, err := os.Stat(first.StoragePath)
	if err != nil {
		t.Fatalf("stat stored file: %v", err)
	}
	if info.Mode().Perm() != storedFileMode {
		t.Errorf("stored file perm = %o, want %o", info.Mode().Perm(), storedFileMode)
	}

	gotBytes, err := os.ReadFile(first.StoragePath)
	if err != nil {
		t.Fatalf("read stored file: %v", err)
	}
	if !bytes.Equal(gotBytes, payload) {
		t.Fatal("stored sample bytes do not match original")
	}

	// Second identical stream reuses existing sample without overwriting.
	second, err := st.PutStream(context.Background(), bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("PutStream(second) failed: %v", err)
	}
	if !second.AlreadyExisted {
		t.Error("expected AlreadyExisted=true on duplicate store")
	}
	if second.StoragePath != first.StoragePath {
		t.Errorf("StoragePath mismatch: %q vs %q", second.StoragePath, first.StoragePath)
	}

	// Verify tempDir has no orphaned temp files.
	tmpEntries, err := os.ReadDir(tempDir)
	if err != nil {
		t.Fatalf("readdir tempDir: %v", err)
	}
	if len(tmpEntries) != 0 {
		t.Errorf("expected 0 leftover temp files, got %d", len(tmpEntries))
	}
}

type failingReader struct {
	sent bool
}

func (f *failingReader) Read(p []byte) (int, error) {
	if !f.sent {
		f.sent = true
		copy(p, "partial-bytes")
		return len("partial-bytes"), nil
	}
	return 0, errors.New("simulated read interruption")
}

func TestStoreRejectionsAndCleanup(t *testing.T) {
	root := t.TempDir()
	samplesDir := filepath.Join(root, "samples")
	tempDir := filepath.Join(root, "tmp")

	st, err := NewStore(samplesDir, tempDir, 16, false)
	if err != nil {
		t.Fatalf("NewStore() failed: %v", err)
	}

	if _, err := st.PutStream(context.Background(), bytes.NewReader(nil)); !errors.Is(err, ErrEmptySample) {
		t.Errorf("empty sample err = %v, want ErrEmptySample", err)
	}

	if _, err := st.PutStream(context.Background(), bytes.NewReader(bytes.Repeat([]byte("A"), 17))); !errors.Is(err, ErrSampleTooLarge) {
		t.Errorf("oversized sample err = %v, want ErrSampleTooLarge", err)
	}

	if _, err := st.PutStream(context.Background(), &failingReader{}); !errors.Is(err, ErrInterrupted) {
		t.Errorf("interrupted sample err = %v, want ErrInterrupted", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := st.PutStream(ctx, io.NopCloser(bytes.NewReader([]byte("abc")))); !errors.Is(err, ErrInterrupted) {
		t.Errorf("canceled context err = %v, want ErrInterrupted", err)
	}

	tmpEntries, err := os.ReadDir(tempDir)
	if err != nil {
		t.Fatalf("readdir tempDir: %v", err)
	}
	if len(tmpEntries) != 0 {
		t.Errorf("expected 0 leftover temp files after failures, got %d", len(tmpEntries))
	}
}
