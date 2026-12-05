package correlation

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/interfaces"
	"github.com/GAURAVVV30/Mantis/internal/telemetry"
)

const (
	NormalizationVersion   = "mantis.stage8.normalized/v1"
	CorrelationRuleVersion = "mantis.stage8.rules/v1"
	BehaviorSchemaVersion  = "mantis.stage8.behavior/v1"
	ProcessingVersion      = "mantis.stage8.pipeline/v1"
)

var (
	// ErrInvalidExecutionID indicates a malformed or unsafe ExecutionID.
	ErrInvalidExecutionID = errors.New("invalid execution id")
	// ErrNoTelemetryEvidence indicates no raw telemetry evidence was found for the execution.
	ErrNoTelemetryEvidence = errors.New("no raw telemetry evidence found for execution")
	// ErrProcessingNotFound indicates no Stage 8 processing output exists for the execution.
	ErrProcessingNotFound = errors.New("telemetry processing results not found")
	// ErrTooManyConcurrentJobs indicates max_concurrent_jobs was reached.
	ErrTooManyConcurrentJobs = errors.New("maximum concurrent processing jobs reached")
)

// TimestampConfidence reflects reliability of event chronology.
type TimestampConfidence string

const (
	TimestampConfidenceHigh   TimestampConfidence = "high"
	TimestampConfidenceMedium TimestampConfidence = "medium"
	TimestampConfidenceLow    TimestampConfidence = "low"
)

// RelationshipKind distinguishes direct evidence links from heuristic correlations.
type RelationshipKind string

const (
	RelationshipDirect    RelationshipKind = "direct"
	RelationshipHeuristic RelationshipKind = "heuristic"
)

// NormalizedEvent represents one validated, normalized Stage 8 observation.
type NormalizedEvent struct {
	NormalizedID         string                 `json:"normalized_id"`
	OriginalEventID      string                 `json:"original_event_id"`
	CaseID               interfaces.CaseID      `json:"case_id"`
	ExecutionID          interfaces.ExecutionID `json:"execution_id"`
	SourceEvidenceID     interfaces.EvidenceID  `json:"source_evidence_id"`
	Source               string                 `json:"source"`
	TrustLevel           telemetry.TrustLevel   `json:"trust_level"`
	Category             telemetry.Category     `json:"category"`
	Subtype              string                 `json:"subtype"`
	HostReceiptTimestamp time.Time              `json:"host_receipt_timestamp"`
	SourceTimestamp      *time.Time             `json:"source_timestamp,omitempty"`
	NormalizedTimestamp  time.Time              `json:"normalized_timestamp"`
	TimestampConfidence  TimestampConfidence    `json:"timestamp_confidence"`
	ClockSkewDetected    bool                   `json:"clock_skew_detected,omitempty"`
	ClockSkewSeconds     float64                `json:"clock_skew_seconds,omitempty"`
	HostSequence         uint64                 `json:"host_sequence"`
	GuestSequence        uint64                 `json:"guest_sequence,omitempty"`
	OrderingUncertain    bool                   `json:"ordering_uncertain,omitempty"`
	PID                  int                    `json:"pid,omitempty"`
	PPID                 int                    `json:"ppid,omitempty"`
	FileRef              string                 `json:"file_ref,omitempty"`
	NetworkEndpoint      string                 `json:"network_endpoint,omitempty"`
	DNSQuery             string                 `json:"dns_query,omitempty"`
	Attributes           map[string]string      `json:"attributes,omitempty"`
	DuplicateCount       int                    `json:"duplicate_count"`
	DuplicateEventIDs    []string               `json:"duplicate_event_ids,omitempty"`
	NormalizationVersion string                 `json:"normalization_version"`
	ProvenanceRef        string                 `json:"provenance_ref"`
}

// Correlation represents an explainable, evidence-backed relationship between observations.
type Correlation struct {
	CorrelationID     string                  `json:"correlation_id"`
	CaseID            interfaces.CaseID       `json:"case_id"`
	ExecutionID       interfaces.ExecutionID  `json:"execution_id"`
	RuleID            string                  `json:"rule_id"`
	RuleVersion       string                  `json:"rule_version"`
	RelationshipKind  RelationshipKind        `json:"relationship_kind"`
	Confidence        string                  `json:"confidence"`
	SourceEventIDs    []string                `json:"source_event_ids"`
	SourceEvidenceIDs []interfaces.EvidenceID `json:"source_evidence_ids"`
	Explanation       string                  `json:"explanation"`
	Limitations       string                  `json:"limitations"`
	WindowStart       time.Time               `json:"window_start"`
	WindowEnd         time.Time               `json:"window_end"`
}

// BehavioralRecord is a factual, evidence-linked behavioral summary derived from correlations.
type BehavioralRecord struct {
	RecordID           string                  `json:"record_id"`
	SchemaVersion      string                  `json:"schema_version"`
	CaseID             interfaces.CaseID       `json:"case_id"`
	ExecutionID        interfaces.ExecutionID  `json:"execution_id"`
	NormalizedEventIDs []string                `json:"normalized_event_ids"`
	SourceEvidenceIDs  []interfaces.EvidenceID `json:"source_evidence_ids"`
	RuleIDs            []string                `json:"rule_ids"`
	CorrelationIDs     []string                `json:"correlation_ids"`
	Summary            string                  `json:"summary"`
	ProcessingVersion  string                  `json:"processing_version"`
	Provenance         string                  `json:"provenance"`
	Limitations        string                  `json:"limitations"`
}

// ProcessingError records a malformed, unsupported, or truncated input condition.
type ProcessingError struct {
	LineNumber int    `json:"line_number"`
	EventID    string `json:"event_id,omitempty"`
	Reason     string `json:"reason"`
	Detail     string `json:"detail"`
}

// ProcessingStatus summarizes completeness, provenance, and derived artifacts for one execution.
type ProcessingStatus struct {
	ExecutionID            interfaces.ExecutionID  `json:"execution_id"`
	CaseID                 interfaces.CaseID       `json:"case_id"`
	State                  string                  `json:"state"` // complete, partial, truncated, failed
	SourceEvidenceID       interfaces.EvidenceID   `json:"source_evidence_id"`
	SourceSHA256           string                  `json:"source_sha256"`
	ConfigDigest           string                  `json:"config_digest"`
	ProcessingVersion      string                  `json:"processing_version"`
	ProcessedAt            time.Time               `json:"processed_at"`
	InputBytes             int64                   `json:"input_bytes"`
	TotalLinesRead         int                     `json:"total_lines_read"`
	NormalizedCount        int                     `json:"normalized_count"`
	DuplicateCount         int                     `json:"duplicate_count"`
	MalformedCount         int                     `json:"malformed_count"`
	UnsupportedSchemaCount int                     `json:"unsupported_schema_count"`
	SequenceGaps           int                     `json:"sequence_gaps"`
	ClockSkewCount         int                     `json:"clock_skew_count"`
	OrderingUncertain      bool                    `json:"ordering_uncertain"`
	CorrelationCount       int                     `json:"correlation_count"`
	BehavioralRecordCount  int                     `json:"behavioral_record_count"`
	DerivedEvidenceIDs     []interfaces.EvidenceID `json:"derived_evidence_ids,omitempty"`
	SourceLoss             *telemetry.LossSummary  `json:"source_loss,omitempty"`
	Errors                 []ProcessingError       `json:"errors,omitempty"`
	Truncated              bool                    `json:"truncated,omitempty"`
}

// Result bundles all Stage 8 outputs for an execution.
type Result struct {
	Status           ProcessingStatus   `json:"status"`
	NormalizedEvents []NormalizedEvent  `json:"normalized_events"`
	Correlations     []Correlation      `json:"correlations"`
	Behaviors        []BehavioralRecord `json:"behaviors"`
}

func deterministicID(prefix string, parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		_, _ = h.Write([]byte(p))
		_, _ = h.Write([]byte{0})
	}
	sum := hex.EncodeToString(h.Sum(nil))
	return fmt.Sprintf("%s-%s", prefix, sum[:12])
}

func validateExecutionID(id interfaces.ExecutionID) error {
	s := string(id)
	if s == "" || len(s) > 48 {
		return errors.New("execution_id must be between 1 and 48 characters")
	}
	for _, r := range s {
		ok := (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_'
		if !ok {
			return fmt.Errorf("execution_id %q contains disallowed character %q", s, r)
		}
	}
	return nil
}
