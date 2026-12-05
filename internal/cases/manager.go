package cases

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/interfaces"
	"github.com/GAURAVVV30/Mantis/internal/sample"
)

const (
	caseDirMode  = 0o700
	caseFileMode = 0o600
)

var (
	// ErrCaseNotFound is returned when a requested CaseID does not exist.
	ErrCaseNotFound = errors.New("case not found")
	// ErrInvalidTransition is returned when a case state transition violates lifecycle rules.
	ErrInvalidTransition = errors.New("invalid case state transition")
	// ErrInvalidCaseID is returned when a CaseID fails format validation.
	ErrInvalidCaseID = errors.New("invalid case id")
)

type hashIndexEntry struct {
	SHA256          string            `json:"sha256"`
	CanonicalCaseID interfaces.CaseID `json:"canonical_case_id"`
	RegisteredAt    time.Time         `json:"registered_at"`
}

// Manager provides file-backed forensic case registration, lookup, and duplicate indexing.
type Manager struct {
	casesDir   string
	recordsDir string
	byHashDir  string
	mu         sync.RWMutex
}

var _ interfaces.CaseManager = (*Manager)(nil)

// NewManager initializes a file-backed case Manager under casesDir.
func NewManager(casesDir string) (*Manager, error) {
	trimmed := strings.TrimSpace(casesDir)
	if trimmed == "" {
		return nil, errors.New("cases_dir must not be empty")
	}
	if strings.ContainsRune(trimmed, '\x00') {
		return nil, errors.New("cases_dir contains NUL byte")
	}
	normalized := strings.ReplaceAll(trimmed, "\\", "/")
	for _, seg := range strings.Split(normalized, "/") {
		if seg == ".." {
			return nil, fmt.Errorf("cases_dir %q must not contain '..'", casesDir)
		}
	}

	absDir, err := filepath.Abs(trimmed)
	if err != nil {
		return nil, fmt.Errorf("resolve cases_dir: %w", err)
	}

	recordsDir := filepath.Join(absDir, "records")
	byHashDir := filepath.Join(absDir, "by-hash")
	for _, dir := range []string{absDir, recordsDir, byHashDir} {
		if err := ensureDirNoSymlink(dir); err != nil {
			return nil, err
		}
	}

	return &Manager{
		casesDir:   absDir,
		recordsDir: recordsDir,
		byHashDir:  byHashDir,
	}, nil
}

// RegisterSample creates a new forensic case for an ingested sample and records duplicate links by SHA-256.
func (m *Manager) RegisterSample(ctx context.Context, req RegisterRequest) (Record, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return Record{}, err
	}
	if !isValidSHA256Hex(req.StoredSample.SHA256) {
		return Record{}, fmt.Errorf("invalid sample sha256 %q", req.StoredSample.SHA256)
	}

	sha := strings.ToLower(req.StoredSample.SHA256)
	cleanName := sample.SanitizeFilename(req.OriginalFilename)
	source := strings.TrimSpace(req.IngestionSource)
	if source == "" {
		source = "local"
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if err := ctx.Err(); err != nil {
		return Record{}, err
	}

	now := time.Now().UTC()
	var id interfaces.CaseID
	for range 8 {
		candidate, err := NewCaseID(now)
		if err != nil {
			return Record{}, err
		}
		recPath := filepath.Join(m.recordsDir, string(candidate)+".json")
		if _, err := os.Lstat(recPath); errors.Is(err, os.ErrNotExist) {
			id = candidate
			break
		}
	}
	if id == "" {
		return Record{}, errors.New("failed to allocate unique case id")
	}

	idxPath := filepath.Join(m.byHashDir, sha+".json")
	var duplicate bool
	var canonicalID interfaces.CaseID
	state := StateRegistered

	if idxData, err := os.ReadFile(idxPath); err == nil {
		var entry hashIndexEntry
		if jsonErr := json.Unmarshal(idxData, &entry); jsonErr != nil {
			return Record{}, fmt.Errorf("corrupt hash index entry for %s: %w", sha, jsonErr)
		}
		if entry.CanonicalCaseID != "" {
			duplicate = true
			canonicalID = entry.CanonicalCaseID
			state = StateDuplicate
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return Record{}, fmt.Errorf("read hash index: %w", err)
	}

	rec := Record{
		ID:                 id,
		State:              state,
		SampleSHA256:       sha,
		OriginalFilename:   cleanName,
		SizeBytes:          req.StoredSample.SizeBytes,
		DetectedType:       req.StoredSample.Identification.DetectedType,
		DetectedMIME:       req.StoredSample.Identification.DetectedMIME,
		HeaderHex:          req.StoredSample.Identification.HeaderHex,
		IsExecutableFormat: req.StoredSample.Identification.IsExecutableFormat,
		StoragePath:        req.StoredSample.StoragePath,
		Duplicate:          duplicate,
		DuplicateOfCaseID:  canonicalID,
		Manifest: Manifest{
			SchemaVersion:      ManifestSchemaVersion,
			CaseID:             id,
			SampleSHA256:       sha,
			OriginalFilename:   cleanName,
			SizeBytes:          req.StoredSample.SizeBytes,
			DetectedType:       req.StoredSample.Identification.DetectedType,
			DetectedMIME:       req.StoredSample.Identification.DetectedMIME,
			IsExecutableFormat: req.StoredSample.Identification.IsExecutableFormat,
			StoragePath:        req.StoredSample.StoragePath,
			AcquiredAt:         now,
			IngestionSource:    source,
		},
		CreatedAt: now,
		UpdatedAt: now,
	}

	recPath := filepath.Join(m.recordsDir, string(id)+".json")
	if err := writeJSONAtomic(m.recordsDir, recPath, rec); err != nil {
		return Record{}, fmt.Errorf("write case record: %w", err)
	}

	if !duplicate {
		entry := hashIndexEntry{
			SHA256:          sha,
			CanonicalCaseID: id,
			RegisteredAt:    now,
		}
		if err := writeJSONAtomic(m.byHashDir, idxPath, entry); err != nil {
			_ = os.Remove(recPath)
			return Record{}, fmt.Errorf("write hash index: %w", err)
		}
	}

	return rec, nil
}

// GetCaseRecord retrieves the full forensic case Record for id.
func (m *Manager) GetCaseRecord(ctx context.Context, id interfaces.CaseID) (Record, error) {
	if ctx != nil && ctx.Err() != nil {
		return Record{}, ctx.Err()
	}
	if err := validateCaseID(id); err != nil {
		return Record{}, err
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	return m.readRecordLocked(id)
}

// GetCase implements interfaces.CaseManager.
func (m *Manager) GetCase(ctx context.Context, id interfaces.CaseID) (interfaces.SampleMetadata, error) {
	rec, err := m.GetCaseRecord(ctx, id)
	if err != nil {
		return interfaces.SampleMetadata{}, err
	}
	return rec.ToSampleMetadata(), nil
}

// UpdateState implements interfaces.CaseManager and enforces valid case state transitions.
func (m *Manager) UpdateState(ctx context.Context, id interfaces.CaseID, rawState string) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if err := validateCaseID(id); err != nil {
		return err
	}
	nextState, err := ParseState(rawState)
	if err != nil {
		return err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	rec, err := m.readRecordLocked(id)
	if err != nil {
		return err
	}
	if !ValidTransition(rec.State, nextState) {
		return fmt.Errorf("%w: %s -> %s", ErrInvalidTransition, rec.State, nextState)
	}

	rec.State = nextState
	rec.UpdatedAt = time.Now().UTC()
	recPath := filepath.Join(m.recordsDir, string(id)+".json")
	return writeJSONAtomic(m.recordsDir, recPath, rec)
}

// FindBySHA256 looks up the canonical case Record registered for sha256Hex.
func (m *Manager) FindBySHA256(ctx context.Context, sha256Hex string) (Record, bool, error) {
	if ctx != nil && ctx.Err() != nil {
		return Record{}, false, ctx.Err()
	}
	sha := strings.ToLower(strings.TrimSpace(sha256Hex))
	if !isValidSHA256Hex(sha) {
		return Record{}, false, fmt.Errorf("invalid sha256 %q", sha256Hex)
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	idxPath := filepath.Join(m.byHashDir, sha+".json")
	data, err := os.ReadFile(idxPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Record{}, false, nil
		}
		return Record{}, false, err
	}
	var entry hashIndexEntry
	if err := json.Unmarshal(data, &entry); err != nil {
		return Record{}, false, err
	}
	rec, err := m.readRecordLocked(entry.CanonicalCaseID)
	if err != nil {
		return Record{}, false, err
	}
	return rec, true, nil
}

// ListCases returns all registered case records ordered newest first.
func (m *Manager) ListCases(ctx context.Context) ([]Record, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	entries, err := os.ReadDir(m.recordsDir)
	if err != nil {
		return nil, fmt.Errorf("read cases directory: %w", err)
	}

	records := make([]Record, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".json" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(m.recordsDir, entry.Name()))
		if err != nil {
			return nil, err
		}
		var rec Record
		if err := json.Unmarshal(data, &rec); err != nil {
			return nil, fmt.Errorf("decode case %s: %w", entry.Name(), err)
		}
		records = append(records, rec)
	}

	sort.Slice(records, func(i, j int) bool {
		if !records[i].CreatedAt.Equal(records[j].CreatedAt) {
			return records[i].CreatedAt.After(records[j].CreatedAt)
		}
		return records[i].ID > records[j].ID
	})
	return records, nil
}

func (m *Manager) readRecordLocked(id interfaces.CaseID) (Record, error) {
	recPath := filepath.Join(m.recordsDir, string(id)+".json")
	info, err := os.Lstat(recPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Record{}, fmt.Errorf("%w: %s", ErrCaseNotFound, id)
		}
		return Record{}, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return Record{}, fmt.Errorf("invalid case record file %q", recPath)
	}

	data, err := os.ReadFile(recPath)
	if err != nil {
		return Record{}, err
	}
	var rec Record
	if err := json.Unmarshal(data, &rec); err != nil {
		return Record{}, fmt.Errorf("decode case record %s: %w", id, err)
	}
	return rec, nil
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

	if err := os.Chmod(tmpPath, caseFileMode); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return err
	}
	committed = true
	return nil
}

func ensureDirNoSymlink(dir string) error {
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
	return os.MkdirAll(dir, caseDirMode)
}

func validateCaseID(id interfaces.CaseID) error {
	s := string(id)
	if s == "" || len(s) > 64 {
		return ErrInvalidCaseID
	}
	for _, r := range s {
		isAlphaNum := (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')
		if !isAlphaNum && r != '-' && r != '_' {
			return ErrInvalidCaseID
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
