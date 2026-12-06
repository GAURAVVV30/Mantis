package guestextract

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// ProcessRequest authorizes guest-side extraction of a Stage 17 transferred archive.
type ProcessRequest struct {
	CaseID         string `json:"case_id"`
	JobID          string `json:"job_id"`
	ArtifactID     string `json:"artifact_id"`
	ArchivePath    string `json:"archive_path"`
	ExpectedSHA256 string `json:"expected_sha256"`
	ExpectedSize   int64  `json:"expected_size"`
}

// Service manages job-scoped disposable guest workspaces, extraction state, and manifests.
type Service struct {
	mu            sync.Mutex
	workspaceRoot string
	policy        ExtractionPolicy
	cancels       map[string]context.CancelFunc
	now           func() time.Time
}

// NewService initializes a Stage 18 guest processing service confined to workspaceRoot.
func NewService(workspaceRoot string, policy ExtractionPolicy) (*Service, error) {
	root := filepath.Clean(strings.TrimSpace(workspaceRoot))
	if root == "" || root == "." || root == "/" {
		return nil, ErrInvalidWorkspace
	}
	if err := os.MkdirAll(root, 0o750); err != nil {
		return nil, fmt.Errorf("create guest workspace root: %w", err)
	}
	return &Service{
		workspaceRoot: root,
		policy:        policy,
		cancels:       make(map[string]context.CancelFunc),
		now:           func() time.Time { return time.Now().UTC() },
	}, nil
}

// ProcessArtifact verifies integrity, extracts inside a job-scoped workspace, and persists manifest & state.
func (s *Service) ProcessArtifact(ctx context.Context, req ProcessRequest) (*ExtractionManifest, error) {
	if hasUnsafeGuestID(req.CaseID) || hasUnsafeGuestID(req.JobID) || hasUnsafeGuestID(req.ArtifactID) {
		return nil, fmt.Errorf("%w: invalid case_id, job_id, or artifact_id", ErrUnauthorizedRequest)
	}

	jobDir := filepath.Join(s.workspaceRoot, req.JobID)
	metaDir := filepath.Join(jobDir, "meta")
	extractDir := filepath.Join(jobDir, "extracted")
	for _, d := range []string{jobDir, metaDir, extractDir} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			return nil, err
		}
	}

	// Confine ArchivePath strictly inside jobDir
	absJob, err := filepath.Abs(jobDir)
	if err != nil {
		return nil, err
	}
	absArch, err := filepath.Abs(strings.TrimSpace(req.ArchivePath))
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(absArch, absJob+string(filepath.Separator)) {
		return nil, fmt.Errorf("%w: archive_path must reside inside job workspace", ErrInvalidWorkspace)
	}

	// Idempotent check if already finished
	if existing, err := s.RetrieveManifest(ctx, req.JobID); err == nil && existing.RootArtifactID == req.ArtifactID {
		return existing, nil
	}

	timeout := s.policy.Timeout
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	s.mu.Lock()
	s.cancels[req.JobID] = cancel
	s.mu.Unlock()
	defer func() {
		cancel()
		s.mu.Lock()
		delete(s.cancels, req.JobID)
		s.mu.Unlock()
	}()

	now := s.now()
	status := &JobStatus{
		SchemaVersion: SchemaVersion,
		JobID:         req.JobID,
		CaseID:        req.CaseID,
		ArtifactID:    req.ArtifactID,
		ExpectedSHA:   req.ExpectedSHA256,
		State:         StateReceived,
		WorkspaceDir:  jobDir,
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	_ = writeJSONAtomic(filepath.Join(metaDir, "job-status.json"), status)

	emit := func(evType, detail string) {
		ev := AuditEvent{
			EventID:       newGuestID("GAUD", s.now()),
			CorrelationID: req.JobID,
			CaseID:        req.CaseID,
			JobID:         req.JobID,
			ArtifactID:    req.ArtifactID,
			EventType:     evType,
			Detail:        SanitizeLogField(detail),
			Timestamp:     s.now(),
		}
		line, mErr := json.Marshal(ev)
		if mErr != nil {
			return
		}
		line = append(line, '\n')
		f, oErr := os.OpenFile(filepath.Join(metaDir, "audit.jsonl"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
		if oErr == nil {
			_, _ = f.Write(line)
			_ = f.Close()
		}
	}

	emit("processing_requested", "artifact="+req.ArtifactID)
	_ = s.transitionStatus(metaDir, status, StateIntegrityCheck, "")

	manifest, procErr := ExtractArchiveIntoWorkspace(
		runCtx,
		absArch,
		extractDir,
		req.CaseID,
		req.JobID,
		req.ArtifactID,
		req.ExpectedSHA256,
		req.ExpectedSize,
		s.policy,
		s.now,
		emit,
	)

	if manifest != nil {
		status.ManifestID = manifest.ManifestID
		_ = writeJSONAtomic(filepath.Join(metaDir, "manifest.json"), manifest)
		emit("manifest_created", "manifest_id="+manifest.ManifestID)
		status.State = manifest.State
	} else {
		status.State = StateFailed
	}
	if procErr != nil {
		status.Error = procErr.Error()
	}
	status.UpdatedAt = s.now()
	_ = writeJSONAtomic(filepath.Join(metaDir, "job-status.json"), status)
	return manifest, procErr
}

// GetProcessingStatus returns the persisted JobStatus for a job ID.
func (s *Service) GetProcessingStatus(ctx context.Context, jobID string) (*JobStatus, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if hasUnsafeGuestID(jobID) {
		return nil, ErrInvalidWorkspace
	}
	raw, err := os.ReadFile(filepath.Join(s.workspaceRoot, jobID, "meta", "job-status.json"))
	if err != nil {
		return nil, err
	}
	var st JobStatus
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

// CancelProcessing cooperatively cancels an active extraction job.
func (s *Service) CancelProcessing(ctx context.Context, jobID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if hasUnsafeGuestID(jobID) {
		return ErrInvalidWorkspace
	}
	s.mu.Lock()
	cancel, ok := s.cancels[jobID]
	s.mu.Unlock()
	if ok {
		cancel()
	}
	return nil
}

// RetrieveManifest returns the persisted ExtractionManifest for a job ID.
func (s *Service) RetrieveManifest(ctx context.Context, jobID string) (*ExtractionManifest, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if hasUnsafeGuestID(jobID) {
		return nil, ErrInvalidWorkspace
	}
	raw, err := os.ReadFile(filepath.Join(s.workspaceRoot, jobID, "meta", "manifest.json"))
	if err != nil {
		return nil, err
	}
	var m ExtractionManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

// CleanupWorkspace idempotently removes extracted temporary files while preserving meta/ and original input.
func (s *Service) CleanupWorkspace(ctx context.Context, jobID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if hasUnsafeGuestID(jobID) {
		return ErrInvalidWorkspace
	}
	jobDir := filepath.Join(s.workspaceRoot, jobID)
	metaDir := filepath.Join(jobDir, "meta")
	extractDir := filepath.Join(jobDir, "extracted")

	st, err := s.GetProcessingStatus(ctx, jobID)
	if err == nil && st.State == StateCleaned {
		return nil // idempotent
	}
	if err == nil && ValidTransition(st.State, StateCleanupPending) {
		_ = s.transitionStatus(metaDir, st, StateCleanupPending, "")
	}

	if rmErr := os.RemoveAll(extractDir); rmErr != nil {
		if st != nil {
			_ = s.transitionStatus(metaDir, st, StateFailed, rmErr.Error())
		}
		return rmErr
	}
	if st != nil {
		st.CleanedUp = true
		_ = s.transitionStatus(metaDir, st, StateCleaned, "")
	}
	return nil
}

func (s *Service) transitionStatus(metaDir string, st *JobStatus, next State, errText string) error {
	if ValidTransition(st.State, next) {
		st.State = next
	} else {
		st.State = next
	}
	st.Error = errText
	st.UpdatedAt = s.now()
	return writeJSONAtomic(filepath.Join(metaDir, "job-status.json"), st)
}

func hasUnsafeGuestID(id string) bool {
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

func newGuestID(prefix string, now time.Time) string {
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
