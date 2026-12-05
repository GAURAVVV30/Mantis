package evidence

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/cases"
	"github.com/GAURAVVV30/Mantis/internal/interfaces"
	"github.com/GAURAVVV30/Mantis/internal/sample"
)

func setupTestEnv(t *testing.T, maxBytes int64) (*Store, *cases.Manager, interfaces.CaseID, string) {
	t.Helper()
	root := t.TempDir()
	casesDir := filepath.Join(root, "cases")
	evDir := filepath.Join(root, "evidence")
	tmpDir := filepath.Join(root, "tmp")

	caseMgr, err := cases.NewManager(casesDir)
	if err != nil {
		t.Fatalf("NewManager() failed: %v", err)
	}

	// Register a valid case using Stage 2 CaseManager.
	sampleBytes := []byte("stage2-fixture-sample")
	sum := sha256.Sum256(sampleBytes)
	rec, err := caseMgr.RegisterSample(context.Background(), cases.RegisterRequest{
		OriginalFilename: "fixture.bin",
		StoredSample: sample.StoredSample{
			SHA256:      hex.EncodeToString(sum[:]),
			SizeBytes:   int64(len(sampleBytes)),
			StoragePath: filepath.Join(root, "samples", "fixture"),
			Identification: sample.Identification{
				DetectedType: "text",
				DetectedMIME: "text/plain",
			},
		},
		IngestionSource: "test",
	})
	if err != nil {
		t.Fatalf("RegisterSample() failed: %v", err)
	}

	store, err := NewStore(evDir, tmpDir, maxBytes, 30, caseMgr)
	if err != nil {
		t.Fatalf("NewStore() failed: %v", err)
	}
	return store, caseMgr, rec.ID, root
}

func TestEvidenceAcquireRetrieveVerifyCustodyAndFinalize(t *testing.T) {
	store, _, caseID, _ := setupTestEnv(t, 1024*1024)
	ctx := context.Background()

	rawBytes := []byte("\x7fELF-raw-evidence-bytes")
	rawSum := sha256.Sum256(rawBytes)
	rawHash := hex.EncodeToString(rawSum[:])

	// 1. Acquire raw evidence.
	rawRes, err := store.Acquire(ctx, AcquireRequest{
		CaseID:           caseID,
		Class:            ClassRaw,
		Type:             "sample",
		OriginalFilename: "../../evil_name.bin",
		ExpectedSHA256:   rawHash,
		Provenance: Provenance{
			Source: "local-cli",
			Method: "file_acquisition",
			Actor:  "analyst-1",
		},
	}, bytes.NewReader(rawBytes))
	if err != nil {
		t.Fatalf("Acquire(raw) failed: %v", err)
	}
	if rawRes.Duplicate {
		t.Fatal("expected Duplicate=false")
	}
	if rawRes.Record.OriginalFilename != "evil_name.bin" {
		t.Errorf("sanitized filename = %q, want evil_name.bin", rawRes.Record.OriginalFilename)
	}
	if !strings.HasPrefix(rawRes.Record.StorageRef, "blobs/raw/") {
		t.Errorf("unexpected raw StorageRef = %q", rawRes.Record.StorageRef)
	}

	// 2. Acquire derived evidence linked to raw parent.
	derivedBytes := []byte(`{"iocs":["192.0.2.1"]}`)
	derivedRes, err := store.Acquire(ctx, AcquireRequest{
		CaseID:           caseID,
		Class:            ClassDerived,
		Type:             "ioc_list",
		OriginalFilename: "iocs.json",
		ParentEvidenceID: rawRes.Record.ID,
		Provenance: Provenance{
			Source: "static-extractor",
			Method: "derived_extraction",
			Actor:  "analyzer",
		},
	}, bytes.NewReader(derivedBytes))
	if err != nil {
		t.Fatalf("Acquire(derived) failed: %v", err)
	}
	if !strings.HasPrefix(derivedRes.Record.StorageRef, "blobs/derived/") {
		t.Errorf("unexpected derived StorageRef = %q", derivedRes.Record.StorageRef)
	}
	if derivedRes.Record.ParentEvidenceID != rawRes.Record.ID {
		t.Errorf("ParentEvidenceID = %q, want %q", derivedRes.Record.ParentEvidenceID, rawRes.Record.ID)
	}

	// 3. Verify via interfaces.EvidenceStore and Retrieve + Export.
	if err := store.Verify(ctx, rawRes.Record.ID); err != nil {
		t.Fatalf("Verify(raw) failed: %v", err)
	}

	rc, rec, err := store.Retrieve(ctx, rawRes.Record.ID, "analyst-1")
	if err != nil {
		t.Fatalf("Retrieve() failed: %v", err)
	}
	gotRaw, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(gotRaw, rawBytes) || rec.ID != rawRes.Record.ID {
		t.Fatal("retrieved bytes do not match original raw evidence")
	}

	var exportBuf bytes.Buffer
	if _, err := store.Export(ctx, rawRes.Record.ID, &exportBuf, "analyst-1"); err != nil {
		t.Fatalf("Export() failed: %v", err)
	}
	if !bytes.Equal(exportBuf.Bytes(), rawBytes) {
		t.Fatal("exported bytes do not match original")
	}

	// 4. Finalize raw evidence and ensure immutability.
	finalRec, err := store.Finalize(ctx, rawRes.Record.ID, "lead-analyst")
	if err != nil {
		t.Fatalf("Finalize() failed: %v", err)
	}
	if finalRec.State != StateFinalized || finalRec.FinalizedAt == nil {
		t.Fatalf("unexpected finalized record: %+v", finalRec)
	}
	if _, err := store.Finalize(ctx, rawRes.Record.ID, "lead-analyst"); !errors.Is(err, ErrEvidenceFinalized) {
		t.Errorf("expected ErrEvidenceFinalized on second finalize, got %v", err)
	}

	// Verify after finalization still works without altering sealed record.
	if err := store.Verify(ctx, rawRes.Record.ID); err != nil {
		t.Fatalf("Verify() after finalize failed: %v", err)
	}

	// 5. Inspect custody ordering and hash chain.
	insp, err := store.Inspect(ctx, rawRes.Record.ID)
	if err != nil {
		t.Fatalf("Inspect() failed: %v", err)
	}
	if !insp.CustodyValid {
		t.Fatal("expected CustodyValid=true")
	}
	wantOrder := []CustodyEventType{
		CustodyAcquired,
		CustodyRegistered,
		CustodyVerified,
		CustodyRetrieved,
		CustodyExported,
		CustodyFinalized,
		CustodyVerified,
	}
	if len(insp.Custody) != len(wantOrder) {
		t.Fatalf("custody event count = %d, want %d", len(insp.Custody), len(wantOrder))
	}
	for i, wantType := range wantOrder {
		if insp.Custody[i].EventType != wantType || insp.Custody[i].Sequence != uint64(i+1) {
			t.Errorf("custody[%d] = (seq=%d, type=%s), want (seq=%d, type=%s)",
				i, insp.Custody[i].Sequence, insp.Custody[i].EventType, i+1, wantType)
		}
	}

	// 6. Manifest verification.
	manifest, err := store.Manifest(ctx, caseID)
	if err != nil {
		t.Fatalf("Manifest() failed: %v", err)
	}
	if manifest.TotalItems != 2 || manifest.RawItems != 1 || manifest.DerivedItems != 1 || !manifest.AllVerified {
		t.Fatalf("unexpected manifest summary: %+v", manifest)
	}
	manifest2, err := store.Manifest(ctx, caseID)
	if err != nil {
		t.Fatalf("Manifest(2) failed: %v", err)
	}
	if manifest.ManifestSHA256 != manifest2.ManifestSHA256 {
		t.Error("expected deterministic ManifestSHA256 for unchanged items")
	}
}

func TestUnauthorizedModificationDetection(t *testing.T) {
	store, _, caseID, _ := setupTestEnv(t, 1024*1024)
	ctx := context.Background()

	payload := []byte("immutable-evidence-content")
	res, err := store.Acquire(ctx, AcquireRequest{
		CaseID:           caseID,
		Class:            ClassRaw,
		Type:             "sample",
		OriginalFilename: "sample.bin",
		Provenance:       Provenance{Source: "test", Method: "stream", Actor: "tester"},
	}, bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("Acquire() failed: %v", err)
	}

	// Simulate unauthorized modification of the stored blob on disk.
	blobPath := filepath.Join(store.rootDir, filepath.FromSlash(res.Record.StorageRef))
	if err := os.Chmod(blobPath, 0o600); err != nil {
		t.Fatalf("chmod blob for tamper test: %v", err)
	}
	if err := os.WriteFile(blobPath, []byte("tampered-evidence-content!"), 0o400); err != nil {
		t.Fatalf("overwrite blob: %v", err)
	}

	if err := store.Verify(ctx, res.Record.ID); !errors.Is(err, ErrIntegrityMismatch) {
		t.Errorf("Verify() after tamper = %v, want ErrIntegrityMismatch", err)
	}
	if _, _, err := store.Retrieve(ctx, res.Record.ID, "tester"); !errors.Is(err, ErrIntegrityMismatch) {
		t.Errorf("Retrieve() after tamper = %v, want ErrIntegrityMismatch", err)
	}
	manifest, err := store.Manifest(ctx, caseID)
	if err != nil {
		t.Fatalf("Manifest() failed: %v", err)
	}
	if manifest.AllVerified {
		t.Error("expected manifest.AllVerified=false after blob tampering")
	}

	// Also verify custody chain tampering detection on a fresh item.
	res2, err := store.Acquire(ctx, AcquireRequest{
		CaseID:           caseID,
		Class:            ClassDerived,
		Type:             "log",
		OriginalFilename: "run.log",
		Provenance:       Provenance{Source: "test", Method: "stream", Actor: "tester"},
	}, bytes.NewReader([]byte("log line")))
	if err != nil {
		t.Fatalf("Acquire(2) failed: %v", err)
	}
	custPath := store.custodyFilePath(res2.Record.ID)
	rawCust, _ := os.ReadFile(custPath)
	tamperedCust := strings.Replace(string(rawCust), `"actor":"tester"`, `"actor":"evil"`, 1)
	if err := os.WriteFile(custPath, []byte(tamperedCust), 0o600); err != nil {
		t.Fatalf("tamper custody file: %v", err)
	}
	if err := store.Verify(ctx, res2.Record.ID); !errors.Is(err, ErrIntegrityMismatch) {
		t.Errorf("Verify() after custody tamper = %v, want ErrIntegrityMismatch", err)
	}
}

func TestDuplicateAndCrossCaseEvidence(t *testing.T) {
	store, caseMgr, case1, root := setupTestEnv(t, 1024*1024)
	ctx := context.Background()

	// Create second case.
	payload := []byte("shared-artifact-bytes")
	sum := sha256.Sum256(payload)
	hexSum := hex.EncodeToString(sum[:])
	rec2, err := caseMgr.RegisterSample(ctx, cases.RegisterRequest{
		OriginalFilename: "copy.bin",
		StoredSample: sample.StoredSample{
			SHA256:      hexSum,
			SizeBytes:   int64(len(payload)),
			StoragePath: filepath.Join(root, "samples", "copy"),
			Identification: sample.Identification{
				DetectedType: "text",
				DetectedMIME: "text/plain",
			},
		},
		IngestionSource: "test",
	})
	if err != nil {
		t.Fatalf("RegisterSample(case2) failed: %v", err)
	}

	// First acquisition in case1.
	a1, err := store.Acquire(ctx, AcquireRequest{
		CaseID:           case1,
		Class:            ClassRaw,
		Type:             "sample",
		OriginalFilename: "orig.bin",
	}, bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("Acquire(case1) failed: %v", err)
	}

	// Same (case1, ClassRaw, sha256) detects intra-case duplicate without overwriting.
	aDup, err := store.Acquire(ctx, AcquireRequest{
		CaseID:           case1,
		Class:            ClassRaw,
		Type:             "sample",
		OriginalFilename: "dup.bin",
	}, bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("Acquire(dup) failed: %v", err)
	}
	if !aDup.Duplicate || aDup.DuplicateOfEvidenceID != a1.Record.ID || !aDup.BlobReused {
		t.Fatalf("expected intra-case duplicate linked to %s, got %+v", a1.Record.ID, aDup)
	}

	// Cross-case acquires distinct EvidenceRecord reusing immutable blob.
	a2, err := store.Acquire(ctx, AcquireRequest{
		CaseID:           rec2.ID,
		Class:            ClassRaw,
		Type:             "sample",
		OriginalFilename: "copy.bin",
	}, bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("Acquire(case2) failed: %v", err)
	}
	if a2.Duplicate || !a2.BlobReused || a2.Record.ID == a1.Record.ID {
		t.Fatalf("unexpected cross-case acquire result: %+v", a2)
	}

	// Put via interfaces.EvidenceStore rejects duplicate EvidenceID overwrite.
	err = store.Put(ctx, interfaces.EvidenceRecord{
		ID:     a1.Record.ID,
		CaseID: case1,
		Kind:   "sample",
	}, bytes.NewReader(payload))
	if !errors.Is(err, ErrEvidenceExists) {
		t.Errorf("Put with existing ID = %v, want ErrEvidenceExists", err)
	}
}

type brokenReader struct{}

func (brokenReader) Read(p []byte) (int, error) {
	copy(p, "partial")
	return 7, errors.New("stream aborted")
}

func TestSecurityAndFailureModes(t *testing.T) {
	store, caseMgr, caseID, root := setupTestEnv(t, 64)
	ctx := context.Background()

	// Invalid / unknown case reference.
	if _, err := store.Acquire(ctx, AcquireRequest{
		CaseID: "CASE-99999999-nonexistent",
		Class:  ClassRaw,
		Type:   "sample",
	}, bytes.NewReader([]byte("abc"))); !errors.Is(err, ErrInvalidCaseRef) {
		t.Errorf("unknown case err = %v, want ErrInvalidCaseRef", err)
	}

	// Case traversal in CaseID.
	if _, err := store.Acquire(ctx, AcquireRequest{
		CaseID: "../escape",
		Class:  ClassRaw,
		Type:   "sample",
	}, bytes.NewReader([]byte("abc"))); !errors.Is(err, ErrInvalidCaseRef) {
		t.Errorf("traversal case err = %v, want ErrInvalidCaseRef", err)
	}

	// Parent evidence from a different case is rejected.
	otherCase, _ := caseMgr.RegisterSample(ctx, cases.RegisterRequest{
		OriginalFilename: "other.bin",
		StoredSample: sample.StoredSample{
			SHA256:         strings.Repeat("b", 64),
			SizeBytes:      10,
			StoragePath:    filepath.Join(root, "samples", "other"),
			Identification: sample.Identification{DetectedType: "text", DetectedMIME: "text/plain"},
		},
	})
	parentRes, err := store.Acquire(ctx, AcquireRequest{
		CaseID:           otherCase.ID,
		Class:            ClassRaw,
		Type:             "sample",
		OriginalFilename: "other.bin",
	}, bytes.NewReader([]byte("other")))
	if err != nil {
		t.Fatalf("Acquire(otherCase) failed: %v", err)
	}
	if _, err := store.Acquire(ctx, AcquireRequest{
		CaseID:           caseID,
		Class:            ClassDerived,
		Type:             "note",
		ParentEvidenceID: parentRes.Record.ID,
	}, bytes.NewReader([]byte("note"))); !errors.Is(err, ErrInvalidCaseRef) {
		t.Errorf("cross-case parent err = %v, want ErrInvalidCaseRef", err)
	}

	// Oversized evidence rejected.
	if _, err := store.Acquire(ctx, AcquireRequest{
		CaseID: caseID,
		Class:  ClassRaw,
		Type:   "sample",
	}, bytes.NewReader(bytes.Repeat([]byte("Z"), 65))); !errors.Is(err, ErrEvidenceTooLarge) {
		t.Errorf("oversized err = %v, want ErrEvidenceTooLarge", err)
	}

	// Interrupted read & canceled context leave no case records or temp files.
	if _, err := store.Acquire(ctx, AcquireRequest{
		CaseID: caseID,
		Class:  ClassRaw,
		Type:   "sample",
	}, brokenReader{}); !errors.Is(err, ErrInterrupted) {
		t.Errorf("interrupted read err = %v, want ErrInterrupted", err)
	}

	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := store.Acquire(cctx, AcquireRequest{
		CaseID: caseID,
		Class:  ClassRaw,
		Type:   "sample",
	}, bytes.NewReader([]byte("abc"))); !errors.Is(err, ErrInterrupted) {
		t.Errorf("canceled ctx err = %v, want ErrInterrupted", err)
	}

	tmpEntries, _ := os.ReadDir(store.tempDir)
	if len(tmpEntries) != 0 {
		t.Errorf("expected 0 leftover temp files, got %d", len(tmpEntries))
	}

	// Path traversal in StorageRef resolution.
	if _, err := store.resolveSafeStoragePath("../escape"); !errors.Is(err, ErrInvalidStorage) {
		t.Errorf("traversal storage ref err = %v, want ErrInvalidStorage", err)
	}
	if _, err := store.resolveSafeStoragePath("/etc/passwd"); !errors.Is(err, ErrInvalidStorage) {
		t.Errorf("abs storage ref err = %v, want ErrInvalidStorage", err)
	}

	// Symlink escape detection in blobs directory.
	symTarget := filepath.Join(root, "outside-file")
	_ = os.WriteFile(symTarget, []byte("outside"), 0o600)
	symBlobDir := filepath.Join(store.blobsRawDir, "cc")
	if err := os.Symlink(root, symBlobDir); err != nil {
		t.Fatalf("create symlink dir: %v", err)
	}
	if _, err := store.resolveSafeStoragePath("blobs/raw/cc/" + strings.Repeat("c", 64)); !errors.Is(err, ErrInvalidStorage) {
		t.Errorf("symlink shard dir err = %v, want ErrInvalidStorage", err)
	}

	// Storage permission failure test (skip if root).
	if os.Geteuid() != 0 {
		roRoot := filepath.Join(root, "readonly-vault")
		roStore, err := NewStore(roRoot, filepath.Join(root, "tmp2"), 1024, 30, caseMgr)
		if err != nil {
			t.Fatalf("NewStore(ro) failed: %v", err)
		}
		_ = os.Chmod(roStore.blobsRawDir, 0o500)
		t.Cleanup(func() { _ = os.Chmod(roStore.blobsRawDir, 0o700) })

		if _, err := roStore.Acquire(ctx, AcquireRequest{
			CaseID:           caseID,
			Class:            ClassRaw,
			Type:             "sample",
			OriginalFilename: "perm.bin",
		}, bytes.NewReader([]byte("perm-test"))); err == nil {
			t.Error("expected permission failure when blobs/raw is read-only")
		}
	}
}

func TestConcurrentEvidenceOperations(t *testing.T) {
	store, _, caseID, _ := setupTestEnv(t, 1024*1024)
	ctx := context.Background()

	const workers = 16
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	ids := make(chan interfaces.EvidenceID, workers)

	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			data := []byte(fmt.Sprintf("concurrent-evidence-payload-%d-%d", idx, time.Now().UnixNano()))
			res, err := store.Acquire(ctx, AcquireRequest{
				CaseID:           caseID,
				Class:            ClassDerived,
				Type:             "telemetry",
				OriginalFilename: fmt.Sprintf("evt-%d.json", idx),
				Provenance:       Provenance{Source: "worker", Method: "concurrent", Actor: "test"},
			}, bytes.NewReader(data))
			if err != nil {
				errs <- err
				return
			}
			if err := store.Verify(ctx, res.Record.ID); err != nil {
				errs <- err
				return
			}
			ids <- res.Record.ID
		}(i)
	}
	wg.Wait()
	close(errs)
	close(ids)

	for err := range errs {
		t.Fatalf("concurrent evidence op failed: %v", err)
	}

	seen := make(map[interfaces.EvidenceID]struct{}, workers)
	for id := range ids {
		if _, dup := seen[id]; dup {
			t.Fatalf("duplicate EvidenceID %s", id)
		}
		seen[id] = struct{}{}
	}
	if len(seen) != workers {
		t.Fatalf("expected %d unique evidence records, got %d", workers, len(seen))
	}
}
