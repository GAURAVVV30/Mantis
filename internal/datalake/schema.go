package datalake

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

const (
	// CanonicalSchemaVersion is the current Stage 22 canonical telemetry schema.
	CanonicalSchemaVersion = "mantis.stage22.telemetry/v1"
	// CanonicalSchemaVersionV2 represents a backward-compatible evolved schema with optional fields.
	CanonicalSchemaVersionV2 = "mantis.stage22.telemetry/v2"
	// NormalizationVersion identifies the Stage 22 transformation logic.
	NormalizationVersion = "mantis.stage22.norm/v1"

	maxAttributes   = 32
	maxAttrKeyLen   = 64
	maxAttrValLen   = 1024
	maxEventTypeLen = 96
	maxCategoryLen  = 64
	maxInlineBytes  = 32 * 1024 // 32 KiB max inline raw payload; larger payloads must use evidence_reference
)

// TrustLevel preserves Stage 20/21 telemetry trust classifications without flattening.
type TrustLevel string

const (
	TrustHostObserved        TrustLevel = "host_observed"
	TrustGuestKernelObserved TrustLevel = "guest_kernel_observed"
	TrustGuestAgentReported  TrustLevel = "guest_agent_reported"
	TrustSimulated           TrustLevel = "simulated"
	TrustDerived             TrustLevel = "derived"
	TrustUnverified          TrustLevel = "unverified"
	TrustSuspectedTampered   TrustLevel = "suspected_tampered"
)

// ProcessingStatus records normalization, timing, and deduplication state.
type ProcessingStatus string

const (
	StatusNormalized         ProcessingStatus = "normalized"
	StatusPartial            ProcessingStatus = "partial"
	StatusLateArriving       ProcessingStatus = "late_arriving"
	StatusClockDriftDetected ProcessingStatus = "clock_drift_detected"
	StatusOrderingAmbiguous  ProcessingStatus = "ordering_ambiguous"
	StatusDeduplicated       ProcessingStatus = "deduplicated"
)

// CanonicalEvent is the versioned unified telemetry record stored in Stage 22 Parquet datasets.
type CanonicalEvent struct {
	EventID               string            `json:"event_id"`
	CaseID                string            `json:"case_id"`
	AnalysisJobID         string            `json:"analysis_job_id"`
	ArtifactID            string            `json:"artifact_id,omitempty"`
	VMID                  string            `json:"vm_id,omitempty"`
	KernelProfileID       string            `json:"kernel_profile_id,omitempty"`
	EventType             string            `json:"event_type"`
	EventCategory         string            `json:"event_category"`
	EventTimestamp        *time.Time        `json:"event_timestamp,omitempty"`
	CollectionTimestamp   *time.Time        `json:"collection_timestamp,omitempty"`
	IngestionTimestamp    time.Time         `json:"ingestion_timestamp"`
	Source                string            `json:"source"`
	SourceEventID         string            `json:"source_event_id,omitempty"`
	SensorID              string            `json:"sensor_id,omitempty"`
	SensorVersion         string            `json:"sensor_version,omitempty"`
	TrustLevel            TrustLevel        `json:"trust_level"`
	SchemaVersion         string            `json:"schema_version"`
	NormalizationVersion  string            `json:"normalization_version"`
	CorrelationID         string            `json:"correlation_id,omitempty"`
	EvidenceReference     string            `json:"evidence_reference,omitempty"`
	RawRecordID           string            `json:"raw_record_id,omitempty"`
	Attributes            map[string]string `json:"attributes,omitempty"`
	ProcessingStatus      ProcessingStatus  `json:"processing_status"`
	DeduplicationDecision string            `json:"deduplication_decision,omitempty"`
}

// SchemaField describes a column in a versioned canonical telemetry schema.
type SchemaField struct {
	Name        string `json:"name"`
	ParquetType string `json:"parquet_type"` // BYTE_ARRAY or INT64
	LogicalType string `json:"logical_type"` // UTF8 or TIMESTAMP_MICROS
	Nullable    bool   `json:"nullable"`
}

// SchemaSpec defines a versioned Parquet schema for controlled evolution.
type SchemaSpec struct {
	Version     string        `json:"version"`
	Fingerprint string        `json:"fingerprint"`
	Fields      []SchemaField `json:"fields"`
}

// CanonicalSchemaSpec returns the SchemaSpec for a supported schema version.
func CanonicalSchemaSpec(version string) (SchemaSpec, error) {
	fields := []SchemaField{
		{Name: "event_id", ParquetType: "BYTE_ARRAY", LogicalType: "UTF8", Nullable: false},
		{Name: "case_id", ParquetType: "BYTE_ARRAY", LogicalType: "UTF8", Nullable: false},
		{Name: "analysis_job_id", ParquetType: "BYTE_ARRAY", LogicalType: "UTF8", Nullable: false},
		{Name: "artifact_id", ParquetType: "BYTE_ARRAY", LogicalType: "UTF8", Nullable: true},
		{Name: "vm_id", ParquetType: "BYTE_ARRAY", LogicalType: "UTF8", Nullable: true},
		{Name: "kernel_profile_id", ParquetType: "BYTE_ARRAY", LogicalType: "UTF8", Nullable: true},
		{Name: "event_type", ParquetType: "BYTE_ARRAY", LogicalType: "UTF8", Nullable: false},
		{Name: "event_category", ParquetType: "BYTE_ARRAY", LogicalType: "UTF8", Nullable: false},
		{Name: "event_timestamp_us", ParquetType: "INT64", LogicalType: "TIMESTAMP_MICROS", Nullable: true},
		{Name: "collection_timestamp_us", ParquetType: "INT64", LogicalType: "TIMESTAMP_MICROS", Nullable: true},
		{Name: "ingestion_timestamp_us", ParquetType: "INT64", LogicalType: "TIMESTAMP_MICROS", Nullable: false},
		{Name: "source", ParquetType: "BYTE_ARRAY", LogicalType: "UTF8", Nullable: false},
		{Name: "source_event_id", ParquetType: "BYTE_ARRAY", LogicalType: "UTF8", Nullable: true},
		{Name: "sensor_id", ParquetType: "BYTE_ARRAY", LogicalType: "UTF8", Nullable: true},
		{Name: "sensor_version", ParquetType: "BYTE_ARRAY", LogicalType: "UTF8", Nullable: true},
		{Name: "trust_level", ParquetType: "BYTE_ARRAY", LogicalType: "UTF8", Nullable: false},
		{Name: "schema_version", ParquetType: "BYTE_ARRAY", LogicalType: "UTF8", Nullable: false},
		{Name: "normalization_version", ParquetType: "BYTE_ARRAY", LogicalType: "UTF8", Nullable: false},
		{Name: "correlation_id", ParquetType: "BYTE_ARRAY", LogicalType: "UTF8", Nullable: true},
		{Name: "evidence_reference", ParquetType: "BYTE_ARRAY", LogicalType: "UTF8", Nullable: true},
		{Name: "raw_record_id", ParquetType: "BYTE_ARRAY", LogicalType: "UTF8", Nullable: true},
		{Name: "attributes_json", ParquetType: "BYTE_ARRAY", LogicalType: "UTF8", Nullable: true},
		{Name: "processing_status", ParquetType: "BYTE_ARRAY", LogicalType: "UTF8", Nullable: false},
		{Name: "deduplication_decision", ParquetType: "BYTE_ARRAY", LogicalType: "UTF8", Nullable: true},
	}

	switch version {
	case CanonicalSchemaVersion:
	case CanonicalSchemaVersionV2:
		fields = append(fields, SchemaField{
			Name: "lineage_tag", ParquetType: "BYTE_ARRAY", LogicalType: "UTF8", Nullable: true,
		})
	default:
		return SchemaSpec{}, fmt.Errorf("%w: unsupported schema version %q", ErrSchemaIncompatible, version)
	}

	raw, _ := json.Marshal(fields)
	sum := sha256.Sum256(raw)
	return SchemaSpec{
		Version:     version,
		Fingerprint: hex.EncodeToString(sum[:]),
		Fields:      fields,
	}, nil
}

// CheckSchemaEvolution verifies whether targetSpec is a backward-compatible evolution of baseSpec.
// Existing fields must not be removed or change types; only nullable additions are backward-compatible.
func CheckSchemaEvolution(baseSpec, targetSpec SchemaSpec) error {
	targetByName := make(map[string]SchemaField, len(targetSpec.Fields))
	for _, f := range targetSpec.Fields {
		targetByName[f.Name] = f
	}
	for _, bf := range baseSpec.Fields {
		tf, ok := targetByName[bf.Name]
		if !ok {
			return fmt.Errorf("%w: breaking removal of field %q", ErrSchemaIncompatible, bf.Name)
		}
		if tf.ParquetType != bf.ParquetType || tf.LogicalType != bf.LogicalType {
			return fmt.Errorf("%w: breaking type change for field %q (%s/%s -> %s/%s)",
				ErrSchemaIncompatible, bf.Name, bf.ParquetType, bf.LogicalType, tf.ParquetType, tf.LogicalType)
		}
		if bf.Nullable && !tf.Nullable {
			return fmt.Errorf("%w: breaking nullability tightening for field %q", ErrSchemaIncompatible, bf.Name)
		}
	}
	baseByName := make(map[string]bool, len(baseSpec.Fields))
	for _, bf := range baseSpec.Fields {
		baseByName[bf.Name] = true
	}
	for _, tf := range targetSpec.Fields {
		if !baseByName[tf.Name] && !tf.Nullable {
			return fmt.Errorf("%w: newly added field %q must be nullable for backward compatibility", ErrSchemaIncompatible, tf.Name)
		}
	}
	return nil
}

// ValidateCanonicalEvent validates required fields, identifier safety, trust levels, and attribute bounds.
func ValidateCanonicalEvent(ev CanonicalEvent) error {
	if hasUnsafeID(ev.EventID) || hasUnsafeID(ev.CaseID) || hasUnsafeID(ev.AnalysisJobID) {
		return fmt.Errorf("%w: event_id, case_id, and analysis_job_id must be valid identifiers", ErrInvalidEvent)
	}
	if strings.TrimSpace(ev.EventType) == "" || len(ev.EventType) > maxEventTypeLen {
		return fmt.Errorf("%w: invalid event_type", ErrInvalidEvent)
	}
	if strings.TrimSpace(ev.EventCategory) == "" || len(ev.EventCategory) > maxCategoryLen {
		return fmt.Errorf("%w: invalid event_category", ErrInvalidEvent)
	}
	if strings.TrimSpace(ev.Source) == "" {
		return fmt.Errorf("%w: source must not be empty", ErrInvalidEvent)
	}
	if ev.IngestionTimestamp.IsZero() {
		return fmt.Errorf("%w: ingestion_timestamp must not be zero", ErrInvalidEvent)
	}
	if !isValidTrustLevel(ev.TrustLevel) {
		return fmt.Errorf("%w: unsupported trust_level %q", ErrInvalidEvent, ev.TrustLevel)
	}
	if _, err := CanonicalSchemaSpec(ev.SchemaVersion); err != nil {
		return err
	}
	if len(ev.Attributes) > maxAttributes {
		return fmt.Errorf("%w: attributes exceed max count %d", ErrInvalidEvent, maxAttributes)
	}
	for k, v := range ev.Attributes {
		if len(k) == 0 || len(k) > maxAttrKeyLen || len(v) > maxAttrValLen {
			return fmt.Errorf("%w: attribute %q exceeds key/value length bounds", ErrInvalidEvent, k)
		}
	}
	return nil
}

func isValidTrustLevel(tl TrustLevel) bool {
	switch tl {
	case TrustHostObserved, TrustGuestKernelObserved, TrustGuestAgentReported,
		TrustSimulated, TrustDerived, TrustUnverified, TrustSuspectedTampered:
		return true
	default:
		return false
	}
}

func encodeAttributesJSON(attrs map[string]string) string {
	if len(attrs) == 0 {
		return "{}"
	}
	keys := make([]string, 0, len(attrs))
	for k := range attrs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	ordered := make(map[string]string, len(attrs))
	for _, k := range keys {
		ordered[k] = attrs[k]
	}
	b, _ := json.Marshal(ordered)
	return string(b)
}

var (
	ErrInvalidEvent       = errors.New("invalid telemetry event")
	ErrSchemaIncompatible = errors.New("telemetry schema incompatible")
	ErrQueueSaturated     = errors.New("datalake ingestion queue saturated")
	ErrIntegrityMismatch  = errors.New("datalake dataset integrity verification failed")
	ErrDatasetNotFound    = errors.New("datalake dataset not found")
)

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

func sanitizePathToken(raw string) string {
	var b strings.Builder
	for _, r := range raw {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "_")
	if out == "" {
		return "unknown"
	}
	if len(out) > 64 {
		return out[:64]
	}
	return out
}
