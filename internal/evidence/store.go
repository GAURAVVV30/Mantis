package evidence

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/interfaces"
	"github.com/GAURAVVV30/Mantis/internal/sample"
)

const (
	vaultDirMode       = 0o700
	blobFileMode       = 0o400
	recordWritableMode = 0o600
	recordSealedMode   = 0o400
	streamBufferBytes  = 32 * 1024
)

var (
	// ErrEvidenceNotFound indicates a requested EvidenceID does not exist.
	ErrEvidenceNotFound = errors.New("evidence record not found")
	// ErrEvidenceExists indicates an EvidenceID already exists and cannot be overwritten.
	ErrEvidenceExists = errors.New("evidence record already exists")
	// ErrEvidenceFinalized indicates an immutable finalized record cannot be modified.
	ErrEvidenceFinalized = errors.New("evidence is finalized and immutable")
	// ErrInvalidEvidenceID indicates an invalid or unsafe EvidenceID.
	ErrInvalidEvidenceID = errors.New("invalid evidence id")
	// ErrInvalidCaseRef indicates a missing or non-existent CaseID reference.
	ErrInvalidCaseRef = errors.New("invalid or unknown case reference")
	// ErrEvidenceTooLarge indicates an artifact exceeded max_evidence_bytes.
	ErrEvidenceTooLarge = errors.New("evidence exceeds maximum allowed size")
	// ErrIntegrityMismatch indicates SHA-256 or size mismatch against stored metadata.
	ErrIntegrityMismatch = errors.New("evidence integrity mismatch")
	// ErrInterrupted indicates an interrupted or canceled evidence storage operation.
	ErrInterrupted = errors.New("evidence storage interrupted")
	// ErrInvalidStorage indicates unsafe storage paths or symlink violations.
	ErrInvalidStorage = errors.New("invalid evidence storage path")
)

// CaseLookup validates case references without tightly coupling to case persistence internals.
type CaseLookup interface {
	GetCase(ctx context.Context, id interfaces.CaseID) (interfaces.SampleMetadata, error)
}

// Repository defines Stage 3 verifiable evidence storage operations.
type Repository interface {
	interfaces.EvidenceStore
	Acquire(ctx context.Context, req AcquireRequest, r io.Reader) (AcquireResult, error)
	Retrieve(ctx context.Context, id interfaces.EvidenceID, actor string) (io.ReadCloser, Record, error)
	Export(ctx context.Context, id interfaces.EvidenceID, w io.Writer, actor string) (Record, error)
	VerifyReport(ctx context.Context, id interfaces.EvidenceID, actor string) (VerificationReport, error)
	Finalize(ctx context.Context, id interfaces.EvidenceID, actor string) (Record, error)
	Inspect(ctx context.Context, id interfaces.EvidenceID) (InspectResult, error)
	ListByCase(ctx context.Context, caseID interfaces.CaseID) ([]Record, error)
	ListAll(ctx context.Context) ([]Record, error)
	Manifest(ctx context.Context, caseID interfaces.CaseID) (Manifest, error)
}

// Store is a local filesystem-backed Stage 3 evidence repository.
type Store struct {
	rootDir       string
	blobsRawDir   string
	blobsDerivDir string
	recordsDir    string
	custodyDir    string
	tempDir       string
	maxBytes      int64
	retentionDays int
	caseLookup    CaseLookup
	mu            sync.RWMutex
}

var (
	_ interfaces.EvidenceStore = (*Store)(nil)
	_ Repository               = (*Store)(nil)
)

// NewStore initializes a local filesystem evidence Store.
func NewStore(
	evidenceDir string,
	tempDir string,
	maxBytes int64,
	retentionDays int,
	caseLookup CaseLookup,
) (*Store, error) {
	if err := validateDirInput(evidenceDir); err != nil {
		return nil, fmt.Errorf("evidence_dir: %w", err)
	}
	if err := validateDirInput(tempDir); err != nil {
		return nil, fmt.Errorf("temp_dir: %w", err)
	}
	if maxBytes <= 0 {
		return nil, errors.New("maxBytes must be greater than 0")
	}
	if retentionDays < 0 {
		return nil, errors.New("retentionDays must be >= 0")
	}

	absRoot, err := filepath.Abs(evidenceDir)
	if err != nil {
		return nil, fmt.Errorf("resolve evidence_dir: %w", err)
	}
	absTemp, err := filepath.Abs(tempDir)
	if err != nil {
		return nil, fmt.Errorf("resolve temp_dir: %w", err)
	}
	if absRoot == absTemp {
		return nil, errors.New("evidence_dir and temp_dir must be distinct")
	}

	blobsDir := filepath.Join(absRoot, "blobs")
	blobsRaw := filepath.Join(blobsDir, string(ClassRaw))
	blobsDeriv := filepath.Join(blobsDir, string(ClassDerived))
	recordsDir := filepath.Join(absRoot, "records")
	custodyDir := filepath.Join(absRoot, "custody")

	for _, dir := range []string{absRoot, blobsDir, blobsRaw, blobsDeriv, recordsDir, custodyDir, absTemp} {
		if err := ensureSafeDir(dir); err != nil {
			return nil, fmt.Errorf("prepare %s: %w", dir, err)
		}
	}

	return &Store{
		rootDir:       absRoot,
		blobsRawDir:   blobsRaw,
		blobsDerivDir: blobsDeriv,
		recordsDir:    recordsDir,
		custodyDir:    custodyDir,
		tempDir:       absTemp,
		maxBytes:      maxBytes,
		retentionDays: retentionDays,
		caseLookup:    caseLookup,
	}, nil
}

// Put implements interfaces.EvidenceStore for storing a raw or derived artifact.
func (s *Store) Put(ctx context.Context, record interfaces.EvidenceRecord, r io.Reader) error {
	class := ClassRaw
	evType := strings.TrimSpace(record.Kind)
	if evType == "" {
		evType = "artifact"
	}
	if strings.HasPrefix(strings.ToLower(evType), "derived:") {
		class = ClassDerived
		evType = strings.TrimPrefix(evType, "derived:")
	}

	_, err := s.Acquire(ctx, AcquireRequest{
		ID:               record.ID,
		CaseID:           record.CaseID,
		Class:            class,
		Type:             evType,
		OriginalFilename: evType,
		ExpectedSHA256:   record.SHA256,
		AcquiredAt:       record.AcquiredAt,
		Provenance: Provenance{
			Source: "evidence-store-put",
			Method: "stream",
			Actor:  "system",
		},
	}, r)
	return err
}

// Verify implements interfaces.EvidenceStore and verifies SHA-256 + custody chain.
func (s *Store) Verify(ctx context.Context, id interfaces.EvidenceID) error {
	report, err := s.VerifyReport(ctx, id, "system")
	if err != nil {
		return err
	}
	if !report.BlobValid || !report.CustodyValid {
		if report.Error != "" {
			return fmt.Errorf("%w: %s", ErrIntegrityMismatch, report.Error)
		}
		return ErrIntegrityMismatch
	}
	return nil
}

// Acquire streams r safely to staging storage, computes SHA-256, verifies post-commit integrity,
// records metadata and append-only custody events, and detects intra-case duplicates.
func (s *Store) Acquire(ctx context.Context, req AcquireRequest, r io.Reader) (AcquireResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return AcquireResult{}, fmt.Errorf("%w: %v", ErrInterrupted, err)
	}
	if r == nil {
		return AcquireResult{}, errors.New("evidence reader must not be nil")
	}

	if err := validateIdentifier(string(req.CaseID)); err != nil {
		return AcquireResult{}, fmt.Errorf("%w: %v", ErrInvalidCaseRef, err)
	}
	if s.caseLookup != nil {
		if _, err := s.caseLookup.GetCase(ctx, req.CaseID); err != nil {
			return AcquireResult{}, fmt.Errorf("%w: %v", ErrInvalidCaseRef, err)
		}
	}

	class, err := ParseClass(string(req.Class))
	if err != nil {
		return AcquireResult{}, err
	}
	if err := validateEvidenceType(req.Type); err != nil {
		return AcquireResult{}, err
	}
	if req.ID != "" {
		if err := validateIdentifier(string(req.ID)); err != nil {
			return AcquireResult{}, fmt.Errorf("%w: %v", ErrInvalidEvidenceID, err)
		}
	}
	if req.ExpectedSHA256 != "" && !isValidSHA256Hex(strings.ToLower(strings.TrimSpace(req.ExpectedSHA256))) {
		return AcquireResult{}, fmt.Errorf("invalid expected_sha256 %q", req.ExpectedSHA256)
	}
	if req.ParentEvidenceID != "" {
		if err := validateIdentifier(string(req.ParentEvidenceID)); err != nil {
			return AcquireResult{}, fmt.Errorf("%w: parent %v", ErrInvalidEvidenceID, err)
		}
	}

	staged, err := s.stageStream(ctx, r)
	if err != nil {
		return AcquireResult{}, err
	}
	stagedCleanup := true
	defer func() {
		if stagedCleanup {
			_ = os.Remove(staged.tmpPath)
		}
	}()

	if req.ExpectedSHA256 != "" && !strings.EqualFold(staged.sha256, strings.TrimSpace(req.ExpectedSHA256)) {
		return AcquireResult{}, fmt.Errorf("%w: stream sha256 %s != expected %s", ErrIntegrityMismatch, staged.sha256, req.ExpectedSHA256)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if err := ctx.Err(); err != nil {
		return AcquireResult{}, fmt.Errorf("%w: %v", ErrInterrupted, err)
	}

	if req.ID != "" {
		if _, err := os.Lstat(s.recordPath(req.ID)); err == nil {
			return AcquireResult{}, fmt.Errorf("%w: %s", ErrEvidenceExists, req.ID)
		} else if !errors.Is(err, os.ErrNotExist) {
			return AcquireResult{}, err
		}
	}

	if req.ParentEvidenceID != "" {
		parentRec, err := s.readRecordLocked(req.ParentEvidenceID)
		if err != nil {
			return AcquireResult{}, fmt.Errorf("parent evidence %s: %w", req.ParentEvidenceID, err)
		}
		if parentRec.CaseID != req.CaseID {
			return AcquireResult{}, fmt.Errorf("%w: parent evidence %s belongs to case %s, not %s", ErrInvalidCaseRef, req.ParentEvidenceID, parentRec.CaseID, req.CaseID)
		}
	}

	// Detect intra-case duplicate for identical (CaseID, Class, SHA256).
	caseRecords, err := s.listByCaseLocked(req.CaseID)
	if err != nil {
		return AcquireResult{}, err
	}
	for _, existing := range caseRecords {
		if existing.Class == class && existing.SHA256 == staged.sha256 {
			return AcquireResult{
				Record:                existing,
				Duplicate:             true,
				DuplicateOfEvidenceID: existing.ID,
				BlobReused:            true,
			}, nil
		}
	}

	storageRef, blobPath, err := s.blobLocation(class, staged.sha256)
	if err != nil {
		return AcquireResult{}, err
	}

	blobReused, err := s.commitBlobLocked(staged.tmpPath, blobPath, staged.sha256, staged.sizeBytes)
	if err != nil {
		return AcquireResult{}, err
	}
	stagedCleanup = false

	// Post-storage hash verification before creating metadata record.
	if err := verifyBlobOnDisk(blobPath, staged.sha256, staged.sizeBytes); err != nil {
		return AcquireResult{}, fmt.Errorf("post-storage integrity check failed: %w", err)
	}

	now := time.Now().UTC()
	acquiredAt := req.AcquiredAt.UTC()
	if acquiredAt.IsZero() {
		acquiredAt = now
	}

	evID := req.ID
	if evID == "" {
		for range 8 {
			cand, idErr := NewEvidenceID(now)
			if idErr != nil {
				return AcquireResult{}, idErr
			}
			if _, statErr := os.Lstat(s.recordPath(cand)); errors.Is(statErr, os.ErrNotExist) {
				evID = cand
				break
			}
		}
		if evID == "" {
			return AcquireResult{}, errors.New("failed to allocate unique evidence id")
		}
	}

	prov := req.Provenance
	if strings.TrimSpace(prov.Source) == "" {
		prov.Source = "local"
	}
	if strings.TrimSpace(prov.Method) == "" {
		prov.Method = "stream_acquisition"
	}
	if strings.TrimSpace(prov.Actor) == "" {
		prov.Actor = "mantis"
	}

	cleanFilename := sample.SanitizeFilename(req.OriginalFilename)
	if prov.OriginRef == "" {
		prov.OriginRef = cleanFilename
	}

	var retentionUntil *time.Time
	if s.retentionDays > 0 {
		exp := acquiredAt.Add(time.Duration(s.retentionDays) * 24 * time.Hour)
		retentionUntil = &exp
	}

	verifiedAt := now
	rec := Record{
		SchemaVersion:      MetadataSchemaVersion,
		ID:                 evID,
		CaseID:             req.CaseID,
		Class:              class,
		Type:               strings.TrimSpace(req.Type),
		OriginalFilename:   cleanFilename,
		StorageRef:         storageRef,
		SHA256:             staged.sha256,
		SizeBytes:          staged.sizeBytes,
		AcquiredAt:         acquiredAt,
		Source:             prov.Source,
		Provenance:         prov,
		State:              StateVerified,
		VerificationStatus: VerificationVerified,
		LastVerifiedAt:     &verifiedAt,
		ParentEvidenceID:   req.ParentEvidenceID,
		RetentionUntil:     retentionUntil,
		CreatedAt:          now,
		UpdatedAt:          now,
	}

	if err := writeJSONAtomic(s.recordsDir, s.recordPath(evID), rec, recordWritableMode); err != nil {
		return AcquireResult{}, fmt.Errorf("write evidence record: %w", err)
	}

	if _, err := s.appendCustodyEventLocked(evID, req.CaseID, CustodyAcquired, prov.Actor, "acquire_evidence", "success", map[string]string{
		"sha256":      rec.SHA256,
		"class":       string(rec.Class),
		"storage_ref": rec.StorageRef,
	}); err != nil {
		_ = os.Remove(s.recordPath(evID))
		return AcquireResult{}, err
	}

	if _, err := s.appendCustodyEventLocked(evID, req.CaseID, CustodyRegistered, prov.Actor, "register_evidence", "success", map[string]string{
		"schema": MetadataSchemaVersion,
		"type":   rec.Type,
	}); err != nil {
		_ = os.Remove(s.recordPath(evID))
		_ = os.Remove(s.custodyFilePath(evID))
		return AcquireResult{}, err
	}

	return AcquireResult{
		Record:     rec,
		Duplicate:  false,
		BlobReused: blobReused,
	}, nil
}

// Retrieve verifies integrity and returns a read-only stream for id while recording custody.
func (s *Store) Retrieve(ctx context.Context, id interfaces.EvidenceID, actor string) (io.ReadCloser, Record, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, Record{}, ctx.Err()
	}
	if err := validateIdentifier(string(id)); err != nil {
		return nil, Record{}, fmt.Errorf("%w: %v", ErrInvalidEvidenceID, err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	rec, err := s.readRecordLocked(id)
	if err != nil {
		return nil, Record{}, err
	}

	blobPath, err := s.resolveSafeStoragePath(rec.StorageRef)
	if err != nil {
		return nil, Record{}, err
	}
	if err := verifyBlobOnDisk(blobPath, rec.SHA256, rec.SizeBytes); err != nil {
		_, _ = s.appendCustodyEventLocked(id, rec.CaseID, CustodyRetrieved, actor, "retrieve_evidence", "mismatch", map[string]string{
			"error": err.Error(),
		})
		return nil, Record{}, fmt.Errorf("%w: %v", ErrIntegrityMismatch, err)
	}

	f, err := openNoFollow(blobPath)
	if err != nil {
		return nil, Record{}, err
	}

	if _, err := s.appendCustodyEventLocked(id, rec.CaseID, CustodyRetrieved, actor, "retrieve_evidence", "success", map[string]string{
		"sha256": rec.SHA256,
	}); err != nil {
		_ = f.Close()
		return nil, Record{}, err
	}

	return f, rec, nil
}

// Export verifies evidence integrity, streams bytes to w, and records an exported custody event.
func (s *Store) Export(ctx context.Context, id interfaces.EvidenceID, w io.Writer, actor string) (Record, error) {
	if w == nil {
		return Record{}, errors.New("export writer must not be nil")
	}
	if ctx != nil && ctx.Err() != nil {
		return Record{}, ctx.Err()
	}
	if err := validateIdentifier(string(id)); err != nil {
		return Record{}, fmt.Errorf("%w: %v", ErrInvalidEvidenceID, err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	rec, err := s.readRecordLocked(id)
	if err != nil {
		return Record{}, err
	}
	blobPath, err := s.resolveSafeStoragePath(rec.StorageRef)
	if err != nil {
		return Record{}, err
	}
	if err := verifyBlobOnDisk(blobPath, rec.SHA256, rec.SizeBytes); err != nil {
		_, _ = s.appendCustodyEventLocked(id, rec.CaseID, CustodyExported, actor, "export_evidence", "mismatch", map[string]string{
			"error": err.Error(),
		})
		return Record{}, fmt.Errorf("%w: %v", ErrIntegrityMismatch, err)
	}

	f, err := openNoFollow(blobPath)
	if err != nil {
		return Record{}, err
	}
	defer func() { _ = f.Close() }()

	if _, err := io.Copy(w, f); err != nil {
		_, _ = s.appendCustodyEventLocked(id, rec.CaseID, CustodyExported, actor, "export_evidence", "failure", map[string]string{
			"error": err.Error(),
		})
		return Record{}, fmt.Errorf("stream export: %w", err)
	}

	if _, err := s.appendCustodyEventLocked(id, rec.CaseID, CustodyExported, actor, "export_evidence", "success", map[string]string{
		"sha256": rec.SHA256,
	}); err != nil {
		return Record{}, err
	}
	return rec, nil
}

// VerifyReport validates stored blob SHA-256 and custody hash-chain, appending a verified event.
func (s *Store) VerifyReport(ctx context.Context, id interfaces.EvidenceID, actor string) (VerificationReport, error) {
	if ctx != nil && ctx.Err() != nil {
		return VerificationReport{}, ctx.Err()
	}
	if err := validateIdentifier(string(id)); err != nil {
		return VerificationReport{}, fmt.Errorf("%w: %v", ErrInvalidEvidenceID, err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	rec, err := s.readRecordLocked(id)
	if err != nil {
		return VerificationReport{}, err
	}

	now := time.Now().UTC()
	report := VerificationReport{
		EvidenceID:     rec.ID,
		CaseID:         rec.CaseID,
		ExpectedSHA256: rec.SHA256,
		ExpectedSize:   rec.SizeBytes,
		VerifiedAt:     now,
	}

	blobPath, pathErr := s.resolveSafeStoragePath(rec.StorageRef)
	if pathErr != nil {
		report.Status = VerificationMismatch
		report.Error = pathErr.Error()
		return report, pathErr
	}

	actualHash, actualSize, hashErr := computeFileDigest(blobPath)
	report.ActualSHA256 = actualHash
	report.ActualSize = actualSize

	var errParts []string
	switch {
	case errors.Is(hashErr, os.ErrNotExist):
		report.Status = VerificationMissing
		errParts = append(errParts, "stored evidence blob is missing")
	case hashErr != nil:
		report.Status = VerificationMismatch
		errParts = append(errParts, hashErr.Error())
	case !strings.EqualFold(actualHash, rec.SHA256) || actualSize != rec.SizeBytes:
		report.Status = VerificationMismatch
		errParts = append(errParts, fmt.Sprintf("digest/size mismatch: got sha256=%s size=%d, want sha256=%s size=%d", actualHash, actualSize, rec.SHA256, rec.SizeBytes))
	default:
		report.BlobValid = true
		report.Status = VerificationVerified
	}

	events, custReadErr := s.readCustodyLocked(rec.ID)
	if custReadErr != nil {
		errParts = append(errParts, custReadErr.Error())
	} else {
		report.CustodyEvents = len(events)
		if custErr := verifyCustodyEvents(rec.ID, events); custErr != nil {
			errParts = append(errParts, custErr.Error())
		} else {
			report.CustodyValid = true
		}
	}

	if len(errParts) > 0 {
		report.Error = strings.Join(errParts, "; ")
		if report.Status == VerificationVerified {
			report.Status = VerificationMismatch
		}
	}

	custResult := "success"
	if !report.BlobValid || !report.CustodyValid {
		custResult = "mismatch"
	}
	if _, appErr := s.appendCustodyEventLocked(rec.ID, rec.CaseID, CustodyVerified, actor, "verify_evidence", custResult, map[string]string{
		"expected_sha256": rec.SHA256,
		"actual_sha256":   report.ActualSHA256,
		"status":          string(report.Status),
	}); appErr == nil && report.CustodyValid {
		report.CustodyEvents++
	}

	// Update mutable non-finalized records with verification status; finalized records remain 0400 immutable.
	if rec.State != StateFinalized {
		rec.LastVerifiedAt = &now
		rec.UpdatedAt = now
		rec.VerificationStatus = report.Status
		if report.BlobValid && report.CustodyValid {
			rec.State = StateVerified
		} else {
			rec.State = StateCorrupted
		}
		_ = writeJSONAtomic(s.recordsDir, s.recordPath(rec.ID), rec, recordWritableMode)
	}

	return report, nil
}

// Finalize verifies evidence integrity, seals the evidence record read-only (0400),
// and records a finalized custody event.
func (s *Store) Finalize(ctx context.Context, id interfaces.EvidenceID, actor string) (Record, error) {
	if ctx != nil && ctx.Err() != nil {
		return Record{}, ctx.Err()
	}
	if err := validateIdentifier(string(id)); err != nil {
		return Record{}, fmt.Errorf("%w: %v", ErrInvalidEvidenceID, err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	rec, err := s.readRecordLocked(id)
	if err != nil {
		return Record{}, err
	}
	if rec.State == StateFinalized {
		return Record{}, fmt.Errorf("%w: %s", ErrEvidenceFinalized, id)
	}

	blobPath, err := s.resolveSafeStoragePath(rec.StorageRef)
	if err != nil {
		return Record{}, err
	}
	if err := verifyBlobOnDisk(blobPath, rec.SHA256, rec.SizeBytes); err != nil {
		return Record{}, fmt.Errorf("%w: cannot finalize corrupted evidence: %v", ErrIntegrityMismatch, err)
	}

	events, err := s.readCustodyLocked(rec.ID)
	if err != nil {
		return Record{}, err
	}
	if err := verifyCustodyEvents(rec.ID, events); err != nil {
		return Record{}, fmt.Errorf("cannot finalize with invalid custody chain: %w", err)
	}

	now := time.Now().UTC()
	rec.State = StateFinalized
	rec.VerificationStatus = VerificationVerified
	rec.LastVerifiedAt = &now
	rec.FinalizedAt = &now
	rec.UpdatedAt = now

	if _, err := s.appendCustodyEventLocked(rec.ID, rec.CaseID, CustodyFinalized, actor, "finalize_evidence", "success", map[string]string{
		"sha256": rec.SHA256,
	}); err != nil {
		return Record{}, err
	}

	if err := writeJSONAtomic(s.recordsDir, s.recordPath(rec.ID), rec, recordSealedMode); err != nil {
		return Record{}, fmt.Errorf("seal finalized record: %w", err)
	}

	return rec, nil
}

// Inspect returns the evidence record and its verified chain of custody.
func (s *Store) Inspect(ctx context.Context, id interfaces.EvidenceID) (InspectResult, error) {
	if ctx != nil && ctx.Err() != nil {
		return InspectResult{}, ctx.Err()
	}
	if err := validateIdentifier(string(id)); err != nil {
		return InspectResult{}, fmt.Errorf("%w: %v", ErrInvalidEvidenceID, err)
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	rec, err := s.readRecordLocked(id)
	if err != nil {
		return InspectResult{}, err
	}
	events, err := s.readCustodyLocked(id)
	if err != nil {
		return InspectResult{}, err
	}
	custValid := verifyCustodyEvents(id, events) == nil

	return InspectResult{
		Record:       rec,
		Custody:      events,
		CustodyValid: custValid,
	}, nil
}

// ListByCase returns all evidence records belonging to caseID ordered oldest first.
func (s *Store) ListByCase(ctx context.Context, caseID interfaces.CaseID) ([]Record, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err := validateIdentifier(string(caseID)); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidCaseRef, err)
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	return s.listByCaseLocked(caseID)
}

// ListAll returns all evidence records stored in the repository.
func (s *Store) ListAll(ctx context.Context) ([]Record, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	return s.listAllLocked()
}

// Manifest builds a live-verified evidence manifest for caseID.
func (s *Store) Manifest(ctx context.Context, caseID interfaces.CaseID) (Manifest, error) {
	if ctx != nil && ctx.Err() != nil {
		return Manifest{}, ctx.Err()
	}
	if err := validateIdentifier(string(caseID)); err != nil {
		return Manifest{}, fmt.Errorf("%w: %v", ErrInvalidCaseRef, err)
	}
	if s.caseLookup != nil {
		if _, err := s.caseLookup.GetCase(ctx, caseID); err != nil {
			return Manifest{}, fmt.Errorf("%w: %v", ErrInvalidCaseRef, err)
		}
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	recs, err := s.listByCaseLocked(caseID)
	if err != nil {
		return Manifest{}, err
	}

	entries := make([]ManifestEntry, 0, len(recs))
	var rawCount, derivedCount int
	allVerified := true

	for _, rec := range recs {
		if rec.Class == ClassRaw {
			rawCount++
		} else {
			derivedCount++
		}

		liveOK := false
		if blobPath, pathErr := s.resolveSafeStoragePath(rec.StorageRef); pathErr == nil {
			if verifyBlobOnDisk(blobPath, rec.SHA256, rec.SizeBytes) == nil {
				if events, custErr := s.readCustodyLocked(rec.ID); custErr == nil && verifyCustodyEvents(rec.ID, events) == nil {
					liveOK = true
				}
			}
		}
		if !liveOK {
			allVerified = false
		}

		entries = append(entries, ManifestEntry{
			EvidenceID:         rec.ID,
			Class:              rec.Class,
			Type:               rec.Type,
			OriginalFilename:   rec.OriginalFilename,
			StorageRef:         rec.StorageRef,
			SHA256:             rec.SHA256,
			SizeBytes:          rec.SizeBytes,
			AcquiredAt:         rec.AcquiredAt,
			Source:             rec.Source,
			State:              rec.State,
			VerificationStatus: rec.VerificationStatus,
			LiveVerified:       liveOK,
			ParentEvidenceID:   rec.ParentEvidenceID,
		})
	}

	itemsJSON, err := json.Marshal(entries)
	if err != nil {
		return Manifest{}, err
	}
	manifestSum := sha256.Sum256(itemsJSON)

	return Manifest{
		SchemaVersion:  ManifestSchemaVersion,
		GeneratedAt:    time.Now().UTC(),
		CaseID:         caseID,
		TotalItems:     len(entries),
		RawItems:       rawCount,
		DerivedItems:   derivedCount,
		AllVerified:    allVerified,
		Items:          entries,
		ManifestSHA256: hex.EncodeToString(manifestSum[:]),
	}, nil
}

type stagedFile struct {
	tmpPath   string
	sha256    string
	sizeBytes int64
}

func (s *Store) stageStream(ctx context.Context, r io.Reader) (stagedFile, error) {
	tmpFile, err := os.CreateTemp(s.tempDir, "evd-*.tmp")
	if err != nil {
		return stagedFile{}, fmt.Errorf("create staging file: %w", err)
	}
	tmpPath := tmpFile.Name()
	keep := false
	defer func() {
		if tmpFile != nil {
			_ = tmpFile.Close()
		}
		if !keep {
			_ = os.Remove(tmpPath)
		}
	}()

	hasher := sha256.New()
	buf := make([]byte, streamBufferBytes)
	var total int64

	for {
		if err := ctx.Err(); err != nil {
			return stagedFile{}, fmt.Errorf("%w: %v", ErrInterrupted, err)
		}
		n, readErr := r.Read(buf)
		if n > 0 {
			total += int64(n)
			if total > s.maxBytes {
				return stagedFile{}, fmt.Errorf("%w (limit=%d bytes)", ErrEvidenceTooLarge, s.maxBytes)
			}
			chunk := buf[:n]
			if _, err := hasher.Write(chunk); err != nil {
				return stagedFile{}, err
			}
			if _, err := tmpFile.Write(chunk); err != nil {
				return stagedFile{}, fmt.Errorf("write staging file: %w", err)
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return stagedFile{}, fmt.Errorf("%w: %v", ErrInterrupted, readErr)
		}
	}

	if err := tmpFile.Sync(); err != nil {
		return stagedFile{}, fmt.Errorf("sync staging file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		tmpFile = nil
		return stagedFile{}, fmt.Errorf("close staging file: %w", err)
	}
	tmpFile = nil
	keep = true

	return stagedFile{
		tmpPath:   tmpPath,
		sha256:    hex.EncodeToString(hasher.Sum(nil)),
		sizeBytes: total,
	}, nil
}

func (s *Store) commitBlobLocked(tmpPath, blobPath, expectedSHA string, expectedSize int64) (bool, error) {
	shardDir := filepath.Dir(blobPath)
	if err := ensureSafeDir(shardDir); err != nil {
		return false, err
	}

	info, err := os.Lstat(blobPath)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return false, fmt.Errorf("%w: blob target %q is not a regular file", ErrInvalidStorage, blobPath)
		}
		if err := verifyBlobOnDisk(blobPath, expectedSHA, expectedSize); err != nil {
			return false, fmt.Errorf("%w: existing blob %s failed verification: %v", ErrIntegrityMismatch, expectedSHA, err)
		}
		_ = os.Remove(tmpPath)
		return true, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}

	if err := os.Chmod(tmpPath, blobFileMode); err != nil {
		return false, fmt.Errorf("chmod staging blob: %w", err)
	}
	if err := os.Rename(tmpPath, blobPath); err != nil {
		if !isCrossDeviceErr(err) {
			return false, fmt.Errorf("commit blob: %w", err)
		}
		if copyErr := copyExclusiveReadOnly(tmpPath, blobPath); copyErr != nil {
			return false, fmt.Errorf("commit cross-device blob: %w", copyErr)
		}
		_ = os.Remove(tmpPath)
	}
	return false, nil
}

func (s *Store) blobLocation(class Class, sha256Hex string) (string, string, error) {
	if !isValidSHA256Hex(sha256Hex) {
		return "", "", fmt.Errorf("invalid sha256 %q", sha256Hex)
	}
	storageRef := filepath.ToSlash(filepath.Join("blobs", string(class), sha256Hex[:2], sha256Hex))
	absPath, err := s.resolveSafeStoragePath(storageRef)
	if err != nil {
		return "", "", err
	}
	return storageRef, absPath, nil
}

func (s *Store) resolveSafeStoragePath(storageRef string) (string, error) {
	if strings.TrimSpace(storageRef) == "" || strings.ContainsRune(storageRef, '\x00') {
		return "", fmt.Errorf("%w: empty or NUL storage ref", ErrInvalidStorage)
	}
	if filepath.IsAbs(storageRef) || strings.HasPrefix(storageRef, "/") || strings.HasPrefix(storageRef, "\\") {
		return "", fmt.Errorf("%w: absolute storage ref %q forbidden", ErrInvalidStorage, storageRef)
	}
	normalized := strings.ReplaceAll(storageRef, "\\", "/")
	for _, seg := range strings.Split(normalized, "/") {
		if seg == ".." || seg == "." || seg == "" {
			return "", fmt.Errorf("%w: unsafe segment in storage ref %q", ErrInvalidStorage, storageRef)
		}
	}

	candidate := filepath.Clean(filepath.Join(s.rootDir, filepath.FromSlash(normalized)))
	blobsBase := filepath.Join(s.rootDir, "blobs")
	rel, err := filepath.Rel(blobsBase, candidate)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || rel == "." {
		return "", fmt.Errorf("%w: storage ref %q escapes blobs vault", ErrInvalidStorage, storageRef)
	}

	// Ensure no symlink component exists from rootDir down to existing parents/target.
	if err := checkNoSymlinkIfExists(s.rootDir, candidate); err != nil {
		return "", err
	}
	return candidate, nil
}

func (s *Store) recordPath(id interfaces.EvidenceID) string {
	return filepath.Join(s.recordsDir, string(id)+".json")
}

func (s *Store) readRecordLocked(id interfaces.EvidenceID) (Record, error) {
	recPath := s.recordPath(id)
	info, err := os.Lstat(recPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Record{}, fmt.Errorf("%w: %s", ErrEvidenceNotFound, id)
		}
		return Record{}, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return Record{}, fmt.Errorf("%w: record %q is not a regular file", ErrInvalidStorage, recPath)
	}
	f, err := openNoFollow(recPath)
	if err != nil {
		return Record{}, err
	}
	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(f)
	if err != nil {
		return Record{}, err
	}
	var rec Record
	if err := json.Unmarshal(data, &rec); err != nil {
		return Record{}, fmt.Errorf("decode evidence record %s: %w", id, err)
	}
	return rec, nil
}

func (s *Store) listAllLocked() ([]Record, error) {
	entries, err := os.ReadDir(s.recordsDir)
	if err != nil {
		return nil, fmt.Errorf("read evidence records dir: %w", err)
	}

	records := make([]Record, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".json" {
			continue
		}
		id := interfaces.EvidenceID(strings.TrimSuffix(entry.Name(), ".json"))
		if err := validateIdentifier(string(id)); err != nil {
			continue
		}
		rec, err := s.readRecordLocked(id)
		if err != nil {
			return nil, err
		}
		records = append(records, rec)
	}

	sort.Slice(records, func(i, j int) bool {
		if !records[i].AcquiredAt.Equal(records[j].AcquiredAt) {
			return records[i].AcquiredAt.Before(records[j].AcquiredAt)
		}
		return records[i].ID < records[j].ID
	})
	return records, nil
}

func (s *Store) listByCaseLocked(caseID interfaces.CaseID) ([]Record, error) {
	all, err := s.listAllLocked()
	if err != nil {
		return nil, err
	}
	out := make([]Record, 0)
	for _, rec := range all {
		if rec.CaseID == caseID {
			out = append(out, rec)
		}
	}
	return out, nil
}

func verifyBlobOnDisk(path, expectedSHA256 string, expectedSize int64) error {
	actualHash, actualSize, err := computeFileDigest(path)
	if err != nil {
		return err
	}
	if actualSize != expectedSize {
		return fmt.Errorf("%w: size got %d want %d", ErrIntegrityMismatch, actualSize, expectedSize)
	}
	if !strings.EqualFold(actualHash, expectedSHA256) {
		return fmt.Errorf("%w: sha256 got %s want %s", ErrIntegrityMismatch, actualHash, expectedSHA256)
	}
	return nil
}

func computeFileDigest(path string) (string, int64, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", 0, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return "", 0, fmt.Errorf("%w: %q is not a regular file", ErrInvalidStorage, path)
	}

	f, err := openNoFollow(path)
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = f.Close() }()

	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", n, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func copyExclusiveReadOnly(srcPath, dstPath string) error {
	src, err := openNoFollow(srcPath)
	if err != nil {
		return err
	}
	defer func() { _ = src.Close() }()

	dst, err := os.OpenFile(dstPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, blobFileMode)
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		if !ok {
			_ = dst.Close()
			_ = os.Remove(dstPath)
		}
	}()

	if _, err := io.Copy(dst, src); err != nil {
		return err
	}
	if err := dst.Sync(); err != nil {
		return err
	}
	if err := dst.Close(); err != nil {
		return err
	}
	ok = true
	return nil
}

func writeJSONAtomic(tempDir, targetPath string, value any, mode os.FileMode) error {
	payload, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	payload = append(payload, '\n')

	tmp, err := os.CreateTemp(tempDir, ".tmp-*.json")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	committed := false
	defer func() {
		if tmp != nil {
			_ = tmp.Close()
		}
		if !committed {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(payload); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		tmp = nil
		return err
	}
	tmp = nil

	if err := os.Chmod(tmpPath, mode); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return err
	}
	committed = true
	return nil
}

func openNoFollow(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
}

func isCrossDeviceErr(err error) bool {
	var linkErr *os.LinkError
	if errors.As(err, &linkErr) {
		return errors.Is(linkErr.Err, syscall.EXDEV)
	}
	return errors.Is(err, syscall.EXDEV)
}

func validateDirInput(p string) error {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" {
		return errors.New("path must not be empty")
	}
	if strings.ContainsRune(trimmed, '\x00') {
		return errors.New("path contains NUL byte")
	}
	normalized := strings.ReplaceAll(trimmed, "\\", "/")
	for _, seg := range strings.Split(normalized, "/") {
		if seg == ".." {
			return fmt.Errorf("path %q must not contain '..'", p)
		}
	}
	return nil
}

func ensureSafeDir(dir string) error {
	info, err := os.Lstat(dir)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: directory %q must not be a symlink", ErrInvalidStorage, dir)
		}
		if !info.IsDir() {
			return fmt.Errorf("%w: %q exists and is not a directory", ErrInvalidStorage, dir)
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.MkdirAll(dir, vaultDirMode)
}

func checkNoSymlinkIfExists(baseDir, targetPath string) error {
	rel, err := filepath.Rel(baseDir, targetPath)
	if err != nil {
		return err
	}
	cur := baseDir
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: symlink forbidden at %q", ErrInvalidStorage, cur)
		}
	}
	return nil
}

func isValidSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}
