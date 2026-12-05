package execution

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/interfaces"
)

const (
	execDirMode   = 0o700
	execFileMode  = 0o600
	ownerFileName = ".mantis-exec-owner.json"
	jobFileName   = "job.json"
	auditFileName = "audit.jsonl"
)

var (
	// ErrJobNotFound indicates the requested ExecutionID does not exist.
	ErrJobNotFound = errors.New("execution job not found")
	// ErrJobExists indicates an ExecutionID already exists.
	ErrJobExists = errors.New("execution job already exists")
	// ErrInvalidExecutionID indicates an unsafe or malformed ExecutionID.
	ErrInvalidExecutionID = errors.New("invalid execution id")
	// ErrOwnershipMismatch indicates a job workspace is not owned by the expected ExecutionID.
	ErrOwnershipMismatch = errors.New("execution workspace ownership mismatch")
)

type jobOwnership struct {
	ExecutionID interfaces.ExecutionID `json:"execution_id"`
	CaseID      interfaces.CaseID      `json:"case_id"`
	OwnerPID    int                    `json:"owner_pid"`
	CreatedAt   time.Time              `json:"created_at"`
}

type jobStore struct {
	rootDir string
	jobsDir string
	mu      sync.RWMutex
}

func newJobStore(execDir string) (*jobStore, error) {
	if strings.TrimSpace(execDir) == "" || strings.ContainsRune(execDir, '\x00') {
		return nil, errors.New("execution_dir must not be empty or contain NUL")
	}
	if strings.Contains(strings.ReplaceAll(execDir, "\\", "/"), "..") {
		return nil, fmt.Errorf("execution_dir %q must not contain '..'", execDir)
	}

	absRoot, err := filepath.Abs(execDir)
	if err != nil {
		return nil, err
	}
	jobsDir := filepath.Join(absRoot, "jobs")
	for _, d := range []string{absRoot, jobsDir} {
		if err := ensureSafeDir(d); err != nil {
			return nil, err
		}
	}

	return &jobStore{
		rootDir: absRoot,
		jobsDir: jobsDir,
	}, nil
}

func (s *jobStore) jobDir(id interfaces.ExecutionID) string {
	return filepath.Join(s.jobsDir, string(id))
}

func (s *jobStore) CreateJob(job Job) (string, error) {
	if err := validateExecutionID(job.ExecutionID); err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidExecutionID, err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	jDir := s.jobDir(job.ExecutionID)
	if _, err := os.Lstat(jDir); err == nil {
		return "", fmt.Errorf("%w: %s", ErrJobExists, job.ExecutionID)
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}

	if err := os.Mkdir(jDir, execDirMode); err != nil {
		return "", fmt.Errorf("create execution job dir: %w", err)
	}

	marker := jobOwnership{
		ExecutionID: job.ExecutionID,
		CaseID:      job.CaseID,
		OwnerPID:    os.Getpid(),
		CreatedAt:   job.CreatedAt,
	}
	if err := writeJSONAtomic(jDir, filepath.Join(jDir, ownerFileName), marker); err != nil {
		_ = os.RemoveAll(jDir)
		return "", err
	}
	if err := writeJSONAtomic(jDir, filepath.Join(jDir, jobFileName), job); err != nil {
		_ = os.RemoveAll(jDir)
		return "", err
	}
	return jDir, nil
}

func (s *jobStore) SaveJob(job Job) error {
	if err := validateExecutionID(job.ExecutionID); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidExecutionID, err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	jDir := s.jobDir(job.ExecutionID)
	if _, err := verifyJobOwnership(jDir, job.ExecutionID); err != nil {
		return err
	}
	return writeJSONAtomic(jDir, filepath.Join(jDir, jobFileName), job)
}

func (s *jobStore) GetJob(ctx context.Context, id interfaces.ExecutionID) (Job, error) {
	if ctx != nil && ctx.Err() != nil {
		return Job{}, ctx.Err()
	}
	if err := validateExecutionID(id); err != nil {
		return Job{}, fmt.Errorf("%w: %v", ErrInvalidExecutionID, err)
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	return s.readJobLocked(id)
}

func (s *jobStore) ListJobs(ctx context.Context) ([]Job, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	entries, err := os.ReadDir(s.jobsDir)
	if err != nil {
		return nil, err
	}
	out := make([]Job, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		id := interfaces.ExecutionID(entry.Name())
		if err := validateExecutionID(id); err != nil {
			continue
		}
		job, err := s.readJobLocked(id)
		if err != nil {
			if errors.Is(err, ErrJobNotFound) {
				continue
			}
			return nil, err
		}
		out = append(out, job)
	}

	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].ExecutionID > out[j].ExecutionID
	})
	return out, nil
}

func (s *jobStore) AppendAudit(evt AuditEvent) error {
	if err := validateExecutionID(evt.ExecutionID); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidExecutionID, err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	jDir := s.jobDir(evt.ExecutionID)
	if _, err := verifyJobOwnership(jDir, evt.ExecutionID); err != nil {
		return err
	}

	existing, err := s.readAuditLocked(evt.ExecutionID)
	if err != nil {
		return err
	}
	evt.Sequence = uint64(len(existing) + 1)
	if evt.Timestamp.IsZero() {
		evt.Timestamp = time.Now().UTC()
	}
	if evt.EventID == "" {
		id, err := newAuditEventID(evt.Timestamp)
		if err != nil {
			return err
		}
		evt.EventID = id
	}

	line, err := json.Marshal(evt)
	if err != nil {
		return err
	}
	line = append(line, '\n')

	auditPath := filepath.Join(jDir, auditFileName)
	f, err := os.OpenFile(auditPath, os.O_WRONLY|os.O_CREATE|os.O_APPEND|syscall.O_NOFOLLOW, execFileMode)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()

	if _, err := f.Write(line); err != nil {
		return err
	}
	return f.Sync()
}

func (s *jobStore) ReadAudit(ctx context.Context, id interfaces.ExecutionID) ([]AuditEvent, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err := validateExecutionID(id); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidExecutionID, err)
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	return s.readAuditLocked(id)
}

func (s *jobStore) readJobLocked(id interfaces.ExecutionID) (Job, error) {
	jobPath := filepath.Join(s.jobDir(id), jobFileName)
	info, err := os.Lstat(jobPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Job{}, fmt.Errorf("%w: %s", ErrJobNotFound, id)
		}
		return Job{}, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return Job{}, fmt.Errorf("invalid job file %q", jobPath)
	}
	data, err := os.ReadFile(jobPath)
	if err != nil {
		return Job{}, err
	}
	var job Job
	if err := json.Unmarshal(data, &job); err != nil {
		return Job{}, fmt.Errorf("decode job %s: %w", id, err)
	}
	return job, nil
}

func (s *jobStore) readAuditLocked(id interfaces.ExecutionID) ([]AuditEvent, error) {
	auditPath := filepath.Join(s.jobDir(id), auditFileName)
	info, err := os.Lstat(auditPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("invalid audit file %q", auditPath)
	}

	f, err := openNoFollowReadOnly(auditPath)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	var events []AuditEvent
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 16*1024), 1024*1024)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var evt AuditEvent
		if err := json.Unmarshal(line, &evt); err != nil {
			return nil, fmt.Errorf("decode audit event: %w", err)
		}
		events = append(events, evt)
	}
	return events, scanner.Err()
}

func verifyJobOwnership(jobDir string, expectedID interfaces.ExecutionID) (jobOwnership, error) {
	if err := validateExecutionID(expectedID); err != nil {
		return jobOwnership{}, fmt.Errorf("%w: %v", ErrInvalidExecutionID, err)
	}
	info, err := os.Lstat(jobDir)
	if err != nil {
		return jobOwnership{}, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return jobOwnership{}, fmt.Errorf("%w: %q is not a regular directory", ErrOwnershipMismatch, jobDir)
	}
	markerPath := filepath.Join(jobDir, ownerFileName)
	data, err := os.ReadFile(markerPath)
	if err != nil {
		return jobOwnership{}, fmt.Errorf("%w: %v", ErrOwnershipMismatch, err)
	}
	var marker jobOwnership
	if err := json.Unmarshal(data, &marker); err != nil {
		return jobOwnership{}, fmt.Errorf("%w: %v", ErrOwnershipMismatch, err)
	}
	if marker.ExecutionID != expectedID {
		return jobOwnership{}, fmt.Errorf("%w: owned by %q, not %q", ErrOwnershipMismatch, marker.ExecutionID, expectedID)
	}
	return marker, nil
}

func writeJSONAtomic(tempDir, targetPath string, value any) error {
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

	if err := os.Chmod(tmpPath, execFileMode); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return err
	}
	committed = true
	return nil
}

func ensureSafeDir(dir string) error {
	info, err := os.Lstat(dir)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("path %q must be a non-symlink directory", dir)
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.MkdirAll(dir, execDirMode)
}
