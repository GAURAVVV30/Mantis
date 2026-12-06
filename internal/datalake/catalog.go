package datalake

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// PartitionKey defines the low-cardinality Stage 22 dataset partitioning dimensions.
// High-cardinality fields (artifact_id, event_id) are intentionally excluded to avoid small-file explosion.
type PartitionKey struct {
	Date        string `json:"date"`         // YYYY-MM-DD (ingestion date)
	CaseID      string `json:"case_id"`      // sanitized case identifier
	Category    string `json:"category"`     // event_category
	SourceClass string `json:"source_class"` // static, dynamic, kernel, network, host
	ProfileID   string `json:"profile_id"`   // kernel_profile_id or "default"
}

// RelativeDir returns the sanitized, traversal-safe relative directory for this partition.
func (p PartitionKey) RelativeDir() string {
	return filepath.Join(
		"date="+sanitizePathToken(p.Date),
		"case="+sanitizePathToken(p.CaseID),
		"category="+sanitizePathToken(p.Category),
		"source_class="+sanitizePathToken(p.SourceClass),
		"profile="+sanitizePathToken(p.ProfileID),
	)
}

// RetentionClass distinguishes raw vs normalized vs derived dataset lifecycles.
// Upstream Stage 3 forensic evidence is never deleted by Stage 22 retention.
type RetentionClass string

const (
	RetentionRaw        RetentionClass = "raw_telemetry"
	RetentionNormalized RetentionClass = "normalized_parquet"
	RetentionDerived    RetentionClass = "derived_analytics"
)

// DatasetManifest records full provenance, integrity, and schema metadata for a published Parquet file.
type DatasetManifest struct {
	DatasetID            string         `json:"dataset_id"`
	SchemaVersion        string         `json:"schema_version"`
	SchemaFingerprint    string         `json:"schema_fingerprint"`
	NormalizationVersion string         `json:"normalization_version"`
	Partition            PartitionKey   `json:"partition"`
	RelativeFilePath     string         `json:"relative_file_path"`
	ParquetSHA256        string         `json:"parquet_sha256"`
	SizeBytes            int64          `json:"size_bytes"`
	RowCount             int64          `json:"row_count"`
	RowGroupCount        int            `json:"row_group_count"`
	Compression          string         `json:"compression"`
	MinEventTime         *time.Time     `json:"min_event_time,omitempty"`
	MaxEventTime         *time.Time     `json:"max_event_time,omitempty"`
	Sources              []string       `json:"sources"`
	TrustLevels          []TrustLevel   `json:"trust_levels"`
	RawRecordRefs        []string       `json:"raw_record_refs,omitempty"`
	ProcessingStatus     string         `json:"processing_status"`
	IntegrityVerified    bool           `json:"integrity_verified"`
	RetentionClass       RetentionClass `json:"retention_class"`
	PreservationHold     bool           `json:"preservation_hold,omitempty"`
	CreatedAt            time.Time      `json:"created_at"`
}

// DatasetFilter filters datasets for Stage 23 DuckDB/Polars read-only consumption.
type DatasetFilter struct {
	CaseID      string `json:"case_id,omitempty"`
	Category    string `json:"category,omitempty"`
	SourceClass string `json:"source_class,omitempty"`
	ProfileID   string `json:"profile_id,omitempty"`
}

// RetentionAuditEvent records controlled dataset expiration without touching Stage 3 evidence.
type RetentionAuditEvent struct {
	DatasetID string    `json:"dataset_id"`
	FilePath  string    `json:"file_path"`
	CaseID    string    `json:"case_id"`
	DeletedAt time.Time `json:"deleted_at"`
	Reason    string    `json:"reason"`
}

// Catalog manages Layer D dataset manifests, integrity verification, retention, and read-only queries.
type Catalog struct {
	mu          sync.RWMutex
	baseDir     string
	parquetDir  string
	catalogPath string
	auditPath   string
	entries     map[string]DatasetManifest
}

// NewCatalog initializes the Stage 22 dataset catalog under baseDir.
func NewCatalog(baseDir string) (*Catalog, error) {
	cleanBase := filepath.Clean(baseDir)
	pqDir := filepath.Join(cleanBase, "parquet")
	catDir := filepath.Join(cleanBase, "catalog")
	for _, d := range []string{pqDir, catDir} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			return nil, fmt.Errorf("create catalog dir: %w", err)
		}
	}
	c := &Catalog{
		baseDir:     cleanBase,
		parquetDir:  pqDir,
		catalogPath: filepath.Join(catDir, "datasets.json"),
		auditPath:   filepath.Join(catDir, "retention_audit.jsonl"),
		entries:     make(map[string]DatasetManifest),
	}
	_ = c.load()
	return c, nil
}

// RegisterDataset persists a newly published Parquet DatasetManifest atomically.
func (c *Catalog) RegisterDataset(m DatasetManifest) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.entries[m.DatasetID]; exists {
		return fmt.Errorf("dataset %q already published (immutable)", m.DatasetID)
	}
	c.entries[m.DatasetID] = m
	return c.saveLocked()
}

// GetDataset returns a copy of a DatasetManifest by ID.
func (c *Catalog) GetDataset(datasetID string) (DatasetManifest, error) {
	if hasUnsafeID(datasetID) {
		return DatasetManifest{}, fmt.Errorf("%w: invalid dataset_id", ErrDatasetNotFound)
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	m, ok := c.entries[datasetID]
	if !ok {
		return DatasetManifest{}, fmt.Errorf("%w: %s", ErrDatasetNotFound, datasetID)
	}
	return m, nil
}

// ListDatasets returns matching datasets sorted by CreatedAt.
func (c *Catalog) ListDatasets(ctx context.Context, f DatasetFilter) ([]DatasetManifest, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	var out []DatasetManifest
	for _, m := range c.entries {
		if f.CaseID != "" && m.Partition.CaseID != f.CaseID {
			continue
		}
		if f.Category != "" && m.Partition.Category != f.Category {
			continue
		}
		if f.SourceClass != "" && m.Partition.SourceClass != f.SourceClass {
			continue
		}
		if f.ProfileID != "" && m.Partition.ProfileID != f.ProfileID {
			continue
		}
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

// ReadDatasetRows provides a query-engine-agnostic read-only interface for Stage 23 DuckDB/Polars.
func (c *Catalog) ReadDatasetRows(ctx context.Context, datasetID string) ([]CanonicalEvent, DatasetManifest, error) {
	if err := ctx.Err(); err != nil {
		return nil, DatasetManifest{}, err
	}
	m, err := c.GetDataset(datasetID)
	if err != nil {
		return nil, DatasetManifest{}, err
	}
	fullPath, err := c.safeDatasetPath(m.RelativeFilePath)
	if err != nil {
		return nil, m, err
	}
	data, err := os.ReadFile(fullPath)
	if err != nil {
		return nil, m, err
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != m.ParquetSHA256 {
		return nil, m, fmt.Errorf("%w: sha256 mismatch for dataset %s", ErrIntegrityMismatch, datasetID)
	}
	rows, meta, err := ReadParquetBytes(data)
	if err != nil {
		return nil, m, fmt.Errorf("%w: %v", ErrIntegrityMismatch, err)
	}
	if meta.NumRows != m.RowCount {
		return nil, m, fmt.Errorf("%w: row count mismatch (%d != %d)", ErrIntegrityMismatch, meta.NumRows, m.RowCount)
	}
	return rows, m, nil
}

// VerifyDatasetIntegrity verifies SHA-256, PAR1 structure, and row count for a published dataset.
func (c *Catalog) VerifyDatasetIntegrity(ctx context.Context, datasetID string) error {
	_, _, err := c.ReadDatasetRows(ctx, datasetID)
	return err
}

// SetPreservationHold marks a dataset as protected from automated retention deletion.
func (c *Catalog) SetPreservationHold(datasetID string, hold bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	m, ok := c.entries[datasetID]
	if !ok {
		return fmt.Errorf("%w: %s", ErrDatasetNotFound, datasetID)
	}
	m.PreservationHold = hold
	c.entries[datasetID] = m
	return c.saveLocked()
}

// ApplyRetention deletes expired normalized/derived Parquet datasets while respecting PreservationHold.
// Original Stage 3 forensic evidence is never touched.
func (c *Catalog) ApplyRetention(ctx context.Context, now time.Time, normalizedRetentionDays int) ([]RetentionAuditEvent, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if normalizedRetentionDays <= 0 {
		return nil, nil
	}
	cutoff := now.UTC().AddDate(0, 0, -normalizedRetentionDays)
	c.mu.Lock()
	defer c.mu.Unlock()

	var audited []RetentionAuditEvent
	for id, m := range c.entries {
		if m.PreservationHold || m.RetentionClass == RetentionRaw {
			continue
		}
		if m.CreatedAt.Before(cutoff) {
			fullPath, err := c.safeDatasetPath(m.RelativeFilePath)
			if err == nil {
				_ = os.Remove(fullPath)
			}
			delete(c.entries, id)
			ev := RetentionAuditEvent{
				DatasetID: id,
				FilePath:  m.RelativeFilePath,
				CaseID:    m.Partition.CaseID,
				DeletedAt: now.UTC(),
				Reason:    fmt.Sprintf("exceeded %d-day normalized retention policy", normalizedRetentionDays),
			}
			audited = append(audited, ev)
			c.appendAuditLocked(ev)
		}
	}
	if len(audited) > 0 {
		if err := c.saveLocked(); err != nil {
			return audited, err
		}
	}
	return audited, nil
}

func (c *Catalog) safeDatasetPath(rel string) (string, error) {
	clean := filepath.Clean(rel)
	if filepath.IsAbs(clean) || strings.HasPrefix(clean, "..") || strings.Contains(clean, "\x00") {
		return "", fmt.Errorf("%w: unsafe dataset relative path %q", ErrIntegrityMismatch, rel)
	}
	full := filepath.Join(c.parquetDir, clean)
	relCheck, err := filepath.Rel(c.parquetDir, full)
	if err != nil || strings.HasPrefix(relCheck, "..") {
		return "", fmt.Errorf("%w: dataset path escapes parquet root", ErrIntegrityMismatch)
	}
	return full, nil
}

func (c *Catalog) load() error {
	raw, err := os.ReadFile(c.catalogPath)
	if err != nil {
		return err
	}
	var list []DatasetManifest
	if err := json.Unmarshal(raw, &list); err != nil {
		return err
	}
	for _, m := range list {
		c.entries[m.DatasetID] = m
	}
	return nil
}

func (c *Catalog) saveLocked() error {
	list := make([]DatasetManifest, 0, len(c.entries))
	for _, m := range c.entries {
		list = append(list, m)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].CreatedAt.Before(list[j].CreatedAt) })
	return writeImmutableJSON(c.catalogPath, list, 0o640)
}

func (c *Catalog) appendAuditLocked(ev RetentionAuditEvent) {
	b, err := json.Marshal(ev)
	if err != nil {
		return
	}
	f, err := os.OpenFile(c.auditPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(b, '\n'))
}
