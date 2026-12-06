package intake

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/cases"
	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/evidence"
	"github.com/GAURAVVV30/Mantis/internal/interfaces"
	"github.com/GAURAVVV30/Mantis/internal/logger"
	"github.com/GAURAVVV30/Mantis/internal/sample"
)

// UploadRequest describes a streaming compressed archive upload for an existing case.
type UploadRequest struct {
	CaseID   string
	Filename string
	Analyst  string
	Reader   io.Reader
}

// Service coordinates Stage 17 secure archive intake, metadata validation, evidence preservation,
// and controlled guest transfer.
type Service struct {
	mu          sync.Mutex
	cfg         config.Config
	intakeDir   string
	tempDir     string
	sampleStore *sample.Store
	caseMgr     *cases.Manager
	evStore     evidence.Repository
	log         *slog.Logger
	now         func() time.Time
}

// NewService initializes the Stage 17 intake and controlled transfer service.
func NewService(
	cfg config.Config,
	log *slog.Logger,
	sampleStore *sample.Store,
	caseMgr *cases.Manager,
	evStore evidence.Repository,
) (*Service, error) {
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid configuration: %w", err)
	}
	intakeDir := filepath.Clean(strings.TrimSpace(cfg.Storage.IntakeDir))
	for _, d := range []string{
		intakeDir,
		filepath.Join(intakeDir, "artifacts"),
		filepath.Join(intakeDir, "transfers"),
		filepath.Join(intakeDir, "audit"),
	} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			return nil, fmt.Errorf("create intake dir %q: %w", d, err)
		}
	}
	if log == nil {
		var err error
		log, err = logger.New(cfg.Logging, os.Stdout)
		if err != nil {
			return nil, err
		}
	}
	return &Service{
		cfg:         cfg,
		intakeDir:   intakeDir,
		tempDir:     filepath.Clean(cfg.Storage.TempDir),
		sampleStore: sampleStore,
		caseMgr:     caseMgr,
		evStore:     evStore,
		log:         logger.WithComponent(log, "intake"),
		now:         func() time.Time { return time.Now().UTC() },
	}, nil
}

// UploadArchive streams an untrusted compressed archive into temporary storage, hashes it,
// validates metadata WITHOUT host-side extraction, commits immutable 0400 storage, and registers evidence.
func (s *Service) UploadArchive(ctx context.Context, req UploadRequest) (*ArtifactRecord, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	caseID := strings.TrimSpace(req.CaseID)
	if caseID == "" || hasUnsafeID(caseID) {
		return nil, errors.New("invalid case_id")
	}
	if req.Reader == nil {
		return nil, errors.New("upload reader must not be nil")
	}
	if s.caseMgr == nil || s.sampleStore == nil || s.evStore == nil {
		return nil, errors.New("intake dependencies unavailable")
	}
	if _, err := s.caseMgr.GetCaseRecord(ctx, interfaces.CaseID(caseID)); err != nil {
		return nil, fmt.Errorf("case %q not found: %w", caseID, err)
	}

	analyst := strings.TrimSpace(req.Analyst)
	if analyst == "" {
		analyst = "analyst"
	}
	sanitizedName := sanitizeDisplayFilename(req.Filename)
	now := s.now()
	artifactID := newStage17ID("ART", now)

	rec := &ArtifactRecord{
		SchemaVersion:     SchemaVersion,
		ArtifactID:        artifactID,
		CaseID:            caseID,
		SanitizedFilename: sanitizedName,
		Analyst:           analyst,
		State:             StateReceiving,
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	s.recordAudit(AuditEvent{
		EventID:    newStage17ID("IAUD", now),
		EventType:  "upload_initiated",
		CaseID:     caseID,
		ArtifactID: artifactID,
		Actor:      analyst,
		Status:     string(rec.State),
		Timestamp:  now,
	})

	// Stream upload to a private temp file (never loading whole file into RAM)
	if err := os.MkdirAll(s.tempDir, 0o700); err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(s.tempDir, "intake-*")
	if err != nil {
		return nil, err
	}
	tmpPath := tmp.Name()
	defer func() {
		if tmp != nil {
			_ = tmp.Close()
		}
		_ = os.Remove(tmpPath)
	}()
	_ = tmp.Chmod(0o600)

	hasher := sha256.New()
	limited := io.LimitReader(req.Reader, s.cfg.Intake.MaxUploadBytes+1)
	buf := make([]byte, 32*1024)
	var written int64
	for {
		if err := ctx.Err(); err != nil {
			rec.State = StateCancelled
			rec.Error = err.Error()
			rec.UpdatedAt = s.now()
			_ = s.persistArtifact(rec)
			return rec, err
		}
		nr, rErr := limited.Read(buf)
		if nr > 0 {
			written += int64(nr)
			if written > s.cfg.Intake.MaxUploadBytes {
				return s.rejectArtifact(rec, analyst, fmt.Sprintf("upload exceeds intake.max_upload_bytes (%d)", s.cfg.Intake.MaxUploadBytes), sample.ErrSampleTooLarge)
			}
			if _, wErr := tmp.Write(buf[:nr]); wErr != nil {
				return s.rejectArtifact(rec, analyst, "failed writing temporary upload", wErr)
			}
			_, _ = hasher.Write(buf[:nr])
		}
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			return s.rejectArtifact(rec, analyst, "upload stream read failed", rErr)
		}
	}
	if written == 0 {
		return s.rejectArtifact(rec, analyst, "empty upload is not permitted", sample.ErrEmptySample)
	}
	if err := tmp.Close(); err != nil {
		tmp = nil
		return nil, err
	}
	tmp = nil

	rec.SizeBytes = written
	rec.SHA256 = hex.EncodeToString(hasher.Sum(nil))
	if err := s.transitionArtifact(rec, StateReceived); err != nil {
		return rec, err
	}
	s.recordAudit(AuditEvent{
		EventID:    newStage17ID("IAUD", s.now()),
		EventType:  "hash_calculated",
		CaseID:     caseID,
		ArtifactID: artifactID,
		Actor:      analyst,
		Status:     string(rec.State),
		Detail:     "sha256=" + rec.SHA256,
		Timestamp:  s.now(),
	})

	// Metadata-only archive validation (no host extraction)
	if err := s.transitionArtifact(rec, StateValidating); err != nil {
		return rec, err
	}
	archMeta, valErr := ValidateArchiveFile(tmpPath, written, s.cfg.Intake)
	if valErr != nil {
		return s.rejectArtifact(rec, analyst, valErr.Error(), valErr)
	}
	rec.Archive = archMeta

	// Commit immutable 0400 sample storage + Stage 3 raw evidence provenance
	fSample, err := os.Open(tmpPath)
	if err != nil {
		return s.rejectArtifact(rec, analyst, "reopen staged upload", err)
	}
	stored, storeErr := s.sampleStore.PutStream(ctx, fSample)
	_ = fSample.Close()
	if storeErr != nil {
		return s.rejectArtifact(rec, analyst, "commit sample storage failed", storeErr)
	}
	rec.Duplicate = stored.AlreadyExisted
	rec.storagePath = stored.StoragePath

	fEv, err := os.Open(stored.StoragePath)
	if err != nil {
		return s.rejectArtifact(rec, analyst, "open committed sample for evidence registration", err)
	}
	acq, evErr := s.evStore.Acquire(ctx, evidence.AcquireRequest{
		CaseID:           interfaces.CaseID(caseID),
		Class:            evidence.ClassRaw,
		Type:             "archive_" + archMeta.Format,
		OriginalFilename: sanitizedName,
		ExpectedSHA256:   rec.SHA256,
		AcquiredAt:       s.now(),
		Provenance: evidence.Provenance{
			Source:    "stage17_archive_intake",
			Method:    "streaming_upload_no_extract",
			Actor:     analyst,
			OriginRef: artifactID,
		},
	}, fEv)
	_ = fEv.Close()
	if evErr != nil {
		return s.rejectArtifact(rec, analyst, "evidence registration failed", evErr)
	}
	rec.EvidenceID = string(acq.Record.ID)

	if err := s.transitionArtifact(rec, StateValidated); err != nil {
		return rec, err
	}
	if err := s.persistArtifact(rec); err != nil {
		return rec, err
	}
	s.recordAudit(AuditEvent{
		EventID:    newStage17ID("IAUD", s.now()),
		EventType:  "evidence_registered",
		CaseID:     caseID,
		ArtifactID: artifactID,
		Actor:      analyst,
		Status:     string(rec.State),
		Detail:     "evidence_id=" + rec.EvidenceID + " format=" + archMeta.Format,
		Timestamp:  s.now(),
	})
	return rec, nil
}

// GetArtifact loads persisted artifact metadata by ID.
func (s *Service) GetArtifact(ctx context.Context, artifactID string) (*ArtifactRecord, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if hasUnsafeID(artifactID) {
		return nil, errors.New("invalid artifact_id")
	}
	raw, err := os.ReadFile(filepath.Join(s.intakeDir, "artifacts", artifactID+".json"))
	if err != nil {
		return nil, fmt.Errorf("artifact %q not found: %w", artifactID, err)
	}
	var rec ArtifactRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

// ListArtifactsByCase returns all persisted artifacts for a case (newest first).
func (s *Service) ListArtifactsByCase(ctx context.Context, caseID string) ([]ArtifactRecord, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if hasUnsafeID(caseID) {
		return nil, errors.New("invalid case_id")
	}
	files, _ := filepath.Glob(filepath.Join(s.intakeDir, "artifacts", "*.json"))
	var out []ArtifactRecord
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var rec ArtifactRecord
		if json.Unmarshal(raw, &rec) == nil && rec.CaseID == caseID {
			out = append(out, rec)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out, nil
}

func (s *Service) rejectArtifact(rec *ArtifactRecord, actor, reason string, cause error) (*ArtifactRecord, error) {
	rec.State = StateRejected
	rec.Error = reason
	rec.UpdatedAt = s.now()
	_ = s.persistArtifact(rec)
	s.recordAudit(AuditEvent{
		EventID:    newStage17ID("IAUD", s.now()),
		EventType:  "upload_rejected",
		CaseID:     rec.CaseID,
		ArtifactID: rec.ArtifactID,
		Actor:      actor,
		Status:     string(StateRejected),
		Detail:     reason,
		Timestamp:  s.now(),
	})
	return rec, cause
}

func (s *Service) transitionArtifact(rec *ArtifactRecord, next State) error {
	if !ValidTransition(rec.State, next) {
		return fmt.Errorf("%w: %s -> %s", ErrInvalidTransition, rec.State, next)
	}
	rec.State = next
	rec.UpdatedAt = s.now()
	return s.persistArtifact(rec)
}

func (s *Service) persistArtifact(rec *ArtifactRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return writeJSONAtomic(filepath.Join(s.intakeDir, "artifacts", rec.ArtifactID+".json"), rec)
}

func (s *Service) recordAudit(ev AuditEvent) {
	s.log.Info("intake audit",
		slog.String("event_type", ev.EventType),
		slog.String("case_id", ev.CaseID),
		slog.String("artifact_id", ev.ArtifactID),
		slog.String("transfer_id", ev.TransferID),
		slog.String("status", ev.Status),
	)
	line, err := json.Marshal(ev)
	if err != nil {
		return
	}
	line = append(line, '\n')
	s.mu.Lock()
	defer s.mu.Unlock()
	p := filepath.Join(s.intakeDir, "audit", "intake-audit.jsonl")
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return
	}
	_, _ = f.Write(line)
	_ = f.Close()
}

func sanitizeDisplayFilename(raw string) string {
	base := filepath.Base(strings.TrimSpace(raw))
	base = strings.ReplaceAll(base, "\x00", "")
	if base == "" || base == "." || base == ".." {
		return "uploaded-archive.bin"
	}
	if len(base) > 128 {
		return base[:128]
	}
	return base
}

func hasUnsafeID(id string) bool {
	if id == "" || len(id) > 128 || strings.Contains(id, "..") {
		return true
	}
	for _, r := range id {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == ':' || r == '-'
		if !ok {
			return true
		}
	}
	return false
}

func newStage17ID(prefix string, now time.Time) string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%s-%s-%s", prefix, now.UTC().Format("20060102T150405Z"), hex.EncodeToString(b[:]))
}

func writeJSONAtomic(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Chmod(0o640); err != nil {
		tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}
