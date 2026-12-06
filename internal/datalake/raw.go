package datalake

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// RawEventRecord preserves Layer A raw telemetry independently of normalization success.
// Large payloads already stored in Stage 3 Evidence Vault are referenced via EvidenceReference
// instead of duplicating binary blobs.
type RawEventRecord struct {
	RawRecordID         string     `json:"raw_record_id"`
	CaseID              string     `json:"case_id"`
	AnalysisJobID       string     `json:"analysis_job_id"`
	Source              string     `json:"source"`
	SourceEventID       string     `json:"source_event_id,omitempty"`
	SourceSchemaVersion string     `json:"source_schema_version,omitempty"`
	EventTimestamp      *time.Time `json:"event_timestamp,omitempty"`
	CollectionTimestamp *time.Time `json:"collection_timestamp,omitempty"`
	IngestionTimestamp  time.Time  `json:"ingestion_timestamp"`
	CorrelationID       string     `json:"correlation_id,omitempty"`
	EvidenceReference   string     `json:"evidence_reference,omitempty"`
	PayloadSHA256       string     `json:"payload_sha256"`
	InlinePayload       string     `json:"inline_payload,omitempty"`
	ParsingOutcome      string     `json:"parsing_outcome"` // preserved, normalized, normalization_failed
	Provenance          string     `json:"provenance"`
}

// RawStore persists immutable 0400 raw event records before normalization.
type RawStore struct {
	baseDir string
}

// NewRawStore initializes the Layer A raw event store under baseDir/raw.
func NewRawStore(baseDir string) (*RawStore, error) {
	rawDir := filepath.Join(filepath.Clean(baseDir), "raw")
	if err := os.MkdirAll(rawDir, 0o750); err != nil {
		return nil, fmt.Errorf("create raw store dir: %w", err)
	}
	return &RawStore{baseDir: rawDir}, nil
}

// Preserve writes an immutable RawEventRecord (mode 0400) before normalization.
func (s *RawStore) Preserve(rec RawEventRecord) (RawEventRecord, error) {
	if rec.IngestionTimestamp.IsZero() {
		rec.IngestionTimestamp = time.Now().UTC()
	}
	if rec.RawRecordID == "" {
		rec.RawRecordID = newLakeID("raw", rec.IngestionTimestamp)
	}
	if rec.PayloadSHA256 == "" {
		sum := sha256.Sum256([]byte(rec.InlinePayload))
		rec.PayloadSHA256 = hex.EncodeToString(sum[:])
	}
	// Do not store large inline payloads when an upstream EvidenceReference exists or size exceeds bound.
	if rec.EvidenceReference != "" && len(rec.InlinePayload) > maxInlineBytes {
		rec.InlinePayload = ""
	}
	if len(rec.InlinePayload) > maxInlineBytes {
		rec.InlinePayload = rec.InlinePayload[:maxInlineBytes]
	}
	if rec.ParsingOutcome == "" {
		rec.ParsingOutcome = "preserved"
	}

	datePart := rec.IngestionTimestamp.UTC().Format("2006-01-02")
	casePart := sanitizePathToken(rec.CaseID)
	dir := filepath.Join(s.baseDir, datePart, casePart)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return rec, err
	}
	path := filepath.Join(dir, sanitizePathToken(rec.RawRecordID)+".json")
	if err := writeImmutableJSON(path, rec, 0o400); err != nil {
		return rec, err
	}
	return rec, nil
}

// Load reads back a preserved RawEventRecord for recovery or audit.
func (s *RawStore) Load(rawRecordID string, ingestionTime time.Time, caseID string) (RawEventRecord, error) {
	datePart := ingestionTime.UTC().Format("2006-01-02")
	casePart := sanitizePathToken(caseID)
	path := filepath.Join(s.baseDir, datePart, casePart, sanitizePathToken(rawRecordID)+".json")
	b, err := os.ReadFile(path)
	if err != nil {
		return RawEventRecord{}, err
	}
	var rec RawEventRecord
	if err := json.Unmarshal(b, &rec); err != nil {
		return RawEventRecord{}, err
	}
	return rec, nil
}

func newLakeID(prefix string, now time.Time) string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%s-%s-%s", prefix, now.UTC().Format("20060102T150405Z"), hex.EncodeToString(b[:]))
}

func writeImmutableJSON(path string, v any, mode os.FileMode) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return writeFileAtomic(path, data, mode)
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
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
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	// If destination exists with 0400/0440, rename still works atomically on POSIX.
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

// CleanupOrphanedTempFiles removes interrupted .tmp-* files under rootDir on startup recovery.
func CleanupOrphanedTempFiles(rootDir string) int {
	removed := 0
	_ = filepath.WalkDir(rootDir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if strings.HasPrefix(d.Name(), ".tmp-") {
			if os.Remove(path) == nil {
				removed++
			}
		}
		return nil
	})
	return removed
}
