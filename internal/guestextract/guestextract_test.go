package guestextract

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func defaultTestPolicy() ExtractionPolicy {
	return ExtractionPolicy{
		AllowedFormats:         []string{"zip", "tar", "gzip"},
		MaxCompressedBytes:     10 << 20,
		MaxTotalExtractedBytes: 16384,
		MaxEntryBytes:          8192,
		MaxEntries:             32,
		MaxDirectoryDepth:      8,
		MaxNestedDepth:         2,
		MaxNestedArchives:      4,
		Timeout:                10 * time.Second,
	}
}

func shaHex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestSafeExtractionTraversalSymlinksCollisionsAndNestedArchives(t *testing.T) {
	ctx := context.Background()
	wsRoot := t.TempDir()
	svc, err := NewService(wsRoot, defaultTestPolicy())
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	// Build a nested TAR inside a ZIP (using misleading .dat extension to verify content-signature detection)
	var innerTar bytes.Buffer
	tw := tar.NewWriter(&innerTar)
	_ = tw.WriteHeader(&tar.Header{Name: "nested-ok.txt", Mode: 0o755, Size: 5, Typeflag: tar.TypeReg, Format: tar.FormatUSTAR})
	_, _ = tw.Write([]byte("hello"))
	_ = tw.WriteHeader(&tar.Header{Name: "evil-link", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd", Format: tar.FormatUSTAR})
	_ = tw.WriteHeader(&tar.Header{Name: "evil-hard", Typeflag: tar.TypeLink, Linkname: "/etc/shadow", Format: tar.FormatUSTAR})
	_ = tw.Close()

	var outerZip bytes.Buffer
	zw := zip.NewWriter(&outerZip)
	for _, item := range []struct {
		name string
		data []byte
	}{
		{"../escape.txt", []byte("nope")},
		{"/abs/passwd", []byte("nope")},
		{"safe/File.txt", []byte("one")},
		{"safe/file.txt", []byte("collision")},
		{"inner.dat", innerTar.Bytes()},
	} {
		w, _ := zw.Create(item.name)
		_, _ = w.Write(item.data)
	}
	_ = zw.Close()

	jobID := "job-s18-1"
	inputDir := filepath.Join(wsRoot, jobID, "input")
	_ = os.MkdirAll(inputDir, 0o750)
	archPath := filepath.Join(inputDir, "archive.zip")
	_ = os.WriteFile(archPath, outerZip.Bytes(), 0o400)

	m, err := svc.ProcessArtifact(ctx, ProcessRequest{
		CaseID:         "CASE-1",
		JobID:          jobID,
		ArtifactID:     "ART-1",
		ArchivePath:    archPath,
		ExpectedSHA256: shaHex(outerZip.Bytes()),
		ExpectedSize:   int64(outerZip.Len()),
	})
	if err != nil {
		t.Fatalf("ProcessArtifact: %v", err)
	}
	if m.State != StatePartial || m.ExtractedCount != 3 || m.RejectedCount != 5 || m.NestedArchivesFound != 1 {
		t.Fatalf("unexpected manifest summary: %+v", m)
	}

	// Verify extracted file is non-executable (0400)
	nestedFile := filepath.Join(wsRoot, jobID, "extracted", "_nested")
	entries, _ := os.ReadDir(nestedFile)
	if len(entries) != 1 {
		t.Fatalf("expected 1 nested dir, got %d", len(entries))
	}
	info, err := os.Stat(filepath.Join(nestedFile, entries[0].Name(), "nested-ok.txt"))
	if err != nil || info.Mode().Perm()&0o111 != 0 {
		t.Fatalf("extracted file must not retain executable bits: mode=%v err=%v", info.Mode(), err)
	}

	// Idempotent cleanup preserves meta/ and removes extracted/
	if err := svc.CleanupWorkspace(ctx, jobID); err != nil {
		t.Fatalf("CleanupWorkspace: %v", err)
	}
	if err := svc.CleanupWorkspace(ctx, jobID); err != nil {
		t.Fatalf("CleanupWorkspace idempotent: %v", err)
	}
	if _, err := os.Stat(filepath.Join(wsRoot, jobID, "extracted")); !os.IsNotExist(err) {
		t.Fatalf("expected extracted dir to be removed")
	}
	if _, err := os.Stat(filepath.Join(wsRoot, jobID, "meta", "manifest.json")); err != nil {
		t.Fatalf("expected manifest.json to be preserved: %v", err)
	}
}

func TestDecompressionBombIntegrityMismatchAndRPC(t *testing.T) {
	ctx := context.Background()
	wsRoot := t.TempDir()
	policy := defaultTestPolicy()
	policy.MaxEntryBytes = 512
	policy.MaxTotalExtractedBytes = 1024
	svc, _ := NewService(wsRoot, policy)

	// 1. Decompression bomb (gzip expanding to 4096 bytes > MaxEntryBytes 512)
	var gzBomb bytes.Buffer
	gw := gzip.NewWriter(&gzBomb)
	_, _ = gw.Write(bytes.Repeat([]byte("B"), 4096))
	_ = gw.Close()

	jobBomb := "job-bomb"
	_ = os.MkdirAll(filepath.Join(wsRoot, jobBomb, "input"), 0o750)
	bombPath := filepath.Join(wsRoot, jobBomb, "input", "bomb.gz")
	_ = os.WriteFile(bombPath, gzBomb.Bytes(), 0o400)

	mBomb, err := svc.ProcessArtifact(ctx, ProcessRequest{
		CaseID: "CASE-1", JobID: jobBomb, ArtifactID: "ART-BOMB",
		ArchivePath: bombPath, ExpectedSHA256: shaHex(gzBomb.Bytes()), ExpectedSize: int64(gzBomb.Len()),
	})
	if !errors.Is(err, ErrResourceLimit) || mBomb.LimitViolated == "" {
		t.Fatalf("expected ErrResourceLimit on bomb, got err=%v manifest=%+v", err, mBomb)
	}

	// 2. Integrity mismatch rejected before extraction
	jobBad := "job-bad-hash"
	_ = os.MkdirAll(filepath.Join(wsRoot, jobBad, "input"), 0o750)
	badPath := filepath.Join(wsRoot, jobBad, "input", "bomb.gz")
	_ = os.WriteFile(badPath, gzBomb.Bytes(), 0o400)
	if _, err := svc.ProcessArtifact(ctx, ProcessRequest{
		CaseID: "CASE-1", JobID: jobBad, ArtifactID: "ART-BAD",
		ArchivePath: badPath, ExpectedSHA256: strings.Repeat("0", 64), ExpectedSize: int64(gzBomb.Len()),
	}); !errors.Is(err, ErrIntegrityMismatch) {
		t.Fatalf("expected ErrIntegrityMismatch, got %v", err)
	}

	// 3. RPCServer & RPCClient authentication and RetrieveManifest
	sockDir, _ := os.MkdirTemp("/tmp", "mantis-s18-rpc-")
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "guest-extract.sock")
	srv, err := StartRPCServer(sockPath, "tok-s18", svc)
	if err != nil {
		t.Fatalf("StartRPCServer: %v", err)
	}
	defer srv.Close()

	badClient := &RPCClient{SocketPath: sockPath, AuthToken: "wrong"}
	if _, err := badClient.Call(ctx, rpcRequest{Method: "GetProcessingStatus", JobID: jobBomb}); err == nil {
		t.Fatalf("expected RPC auth failure")
	}

	goodClient := &RPCClient{SocketPath: sockPath, AuthToken: "tok-s18"}
	resp, err := goodClient.Call(ctx, rpcRequest{Method: "RetrieveManifest", JobID: jobBomb})
	if err != nil || resp.Manifest == nil || resp.Manifest.ManifestID != mBomb.ManifestID {
		t.Fatalf("RetrieveManifest RPC failed: %+v, err=%v", resp, err)
	}
}

func FuzzSafeRelPath(f *testing.F) {
	f.Add("safe/file.txt")
	f.Add("../escape")
	f.Add("/etc/passwd")
	f.Add("a\\..\\b")
	f.Add("C:\\windows\\win.ini")
	f.Fuzz(func(t *testing.T, raw string) {
		got, err := SafeRelPath(raw, 8)
		if err == nil {
			if strings.HasPrefix(got, "/") {
				t.Fatalf("SafeRelPath(%q) returned absolute path %q", raw, got)
			}
			for _, seg := range strings.Split(got, "/") {
				if seg == ".." || seg == "." || seg == "" {
					t.Fatalf("SafeRelPath(%q) returned unsafe segment in %q", raw, got)
				}
			}
		}
	})
}
