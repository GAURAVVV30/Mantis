package analytics

import (
	"errors"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/datalake"
)

const (
	// SchemaVersion identifies Stage 23 analytics query and manifest schemas.
	SchemaVersion = "mantis.stage23.analytics/v1"
	// FeatureSchemaVersion identifies Stage 23 derived feature datasets.
	FeatureSchemaVersion = "mantis.stage23.features/v1"
	// CorrelationRuleVersion identifies Stage 23 cross-source correlation rules.
	CorrelationRuleVersion = "mantis.stage23.corr/v1"
	// TransformationVersion identifies the deterministic Stage 23 feature transformation logic.
	TransformationVersion = "mantis.stage23.transform/v1"
)

// QueryTemplate enumerates allowlisted analytical query templates (arbitrary SQL is prohibited).
type QueryTemplate string

const (
	TemplateProcessActivity         QueryTemplate = "process_activity"
	TemplateFileActivity            QueryTemplate = "file_activity"
	TemplateNetworkSummary          QueryTemplate = "network_summary"
	TemplateBehavioralTimeline      QueryTemplate = "behavioral_timeline"
	TemplateCrossSourceCorrelations QueryTemplate = "cross_source_correlations"
	TemplateFeatureSummary          QueryTemplate = "feature_summary"
	TemplateDataQuality             QueryTemplate = "data_quality"
)

// QueryRequest specifies a parameterized, allowlisted analytical query over Stage 22 Parquet datasets.
type QueryRequest struct {
	Template      QueryTemplate `json:"template"`
	CaseID        string        `json:"case_id,omitempty"`
	AnalysisJobID string        `json:"analysis_job_id,omitempty"`
	ProfileID     string        `json:"profile_id,omitempty"`
	StartTime     *time.Time    `json:"start_time,omitempty"`
	EndTime       *time.Time    `json:"end_time,omitempty"`
	LimitRows     int           `json:"limit_rows,omitempty"`
	DatasetIDs    []string      `json:"dataset_ids,omitempty"`
}

// QueryResult captures bounded analytical query output and execution metadata.
type QueryResult struct {
	SchemaVersion string             `json:"schema_version"`
	JobID         string             `json:"job_id"`
	Engine        string             `json:"engine"` // python_duckdb_polars or native_go
	Template      QueryTemplate      `json:"template"`
	RowCount      int                `json:"row_count"`
	Truncated     bool               `json:"truncated,omitempty"`
	DurationMS    int64              `json:"duration_ms"`
	InputDatasets []string           `json:"input_datasets"`
	Rows          []map[string]any   `json:"rows"`
	DataQuality   *DataQualityReport `json:"data_quality,omitempty"`
	ExecutedAt    time.Time          `json:"executed_at"`
}

// DataQualityReport surfaces telemetry quality issues without quietly repairing them.
type DataQualityReport struct {
	TotalRows               int      `json:"total_rows"`
	MissingTimestamps       int      `json:"missing_timestamps"`
	OutOfOrderEvents        int      `json:"out_of_order_events"`
	ClockDriftEvents        int      `json:"clock_drift_events"`
	DuplicateEvents         int      `json:"duplicate_events"`
	MissingProvenanceRefs   int      `json:"missing_provenance_refs"`
	AmbiguousOrderingEvents int      `json:"ambiguous_ordering_events"`
	DistinctSandboxJobs     int      `json:"distinct_sandbox_jobs"`
	Warnings                []string `json:"warnings,omitempty"`
}

// CorrelationRecord captures an evidence-aware cross-source correlation without asserting causation.
type CorrelationRecord struct {
	CorrelationID   string                `json:"correlation_id"`
	RuleID          string                `json:"rule_id"`
	RuleVersion     string                `json:"rule_version"`
	MatchKind       string                `json:"match_kind"` // exact or heuristic
	Confidence      string                `json:"confidence"` // high, medium, low
	Rationale       string                `json:"rationale"`
	CaseID          string                `json:"case_id"`
	AnalysisJobID   string                `json:"analysis_job_id"`
	SourceEventIDs  []string              `json:"source_event_ids"`
	TrustLevels     []datalake.TrustLevel `json:"trust_levels"`
	ObservedVsInfer string                `json:"observed_vs_inferred"` // observed, simulated, inferred
	Timestamp       time.Time             `json:"timestamp"`
}

// FeatureDefinition documents a Stage 23 feature in the catalog.
type FeatureDefinition struct {
	Name                string   `json:"name"`
	Description         string   `json:"description"`
	InputSchema         string   `json:"input_schema"`
	InputFields         []string `json:"input_fields"`
	TransformationLogic string   `json:"transformation_logic"`
	FeatureVersion      string   `json:"feature_version"`
	OutputDataType      string   `json:"output_data_type"`
	NullBehavior        string   `json:"null_behavior"`
	ProvenanceRule      string   `json:"provenance_rule"`
	Limitations         string   `json:"limitations"`
	ObservationClass    string   `json:"observation_class"` // directly_observed or derived
}

// FeatureCatalog returns the complete documented Stage 23 feature catalog.
func FeatureCatalog() []FeatureDefinition {
	return []FeatureDefinition{
		{
			Name:                "process_event_count",
			Description:         "Count of process/execution lifecycle events per (case_id, analysis_job_id).",
			InputSchema:         datalake.CanonicalSchemaVersion,
			InputFields:         []string{"case_id", "analysis_job_id", "event_category", "event_id"},
			TransformationLogic: "Filter event_category IN ('process','execution','process_lifecycle'), group by (case_id, analysis_job_id), count distinct event_id.",
			FeatureVersion:      FeatureSchemaVersion,
			OutputDataType:      "int64",
			NullBehavior:        "Returns 0 when no process events are present.",
			ProvenanceRule:      "Retains contributing event_ids and input dataset_ids.",
			Limitations:         "Descriptor only; high count does not prove maliciousness.",
			ObservationClass:    "derived",
		},
		{
			Name:                "file_activity_count",
			Description:         "Count of file-system and static-file events per (case_id, analysis_job_id).",
			InputSchema:         datalake.CanonicalSchemaVersion,
			InputFields:         []string{"case_id", "analysis_job_id", "event_category", "event_id"},
			TransformationLogic: "Filter event_category IN ('file','filesystem_activity','static_analysis','static_finding'), group and count.",
			FeatureVersion:      FeatureSchemaVersion,
			OutputDataType:      "int64",
			NullBehavior:        "Returns 0 when no file events exist.",
			ProvenanceRule:      "Retains contributing event_ids.",
			Limitations:         "Guest file visibility depends on guest sensor integrity.",
			ObservationClass:    "derived",
		},
		{
			Name:                "network_event_count",
			Description:         "Count of network and DNS activity events (including INetSim simulated traffic).",
			InputSchema:         datalake.CanonicalSchemaVersion,
			InputFields:         []string{"case_id", "analysis_job_id", "event_category", "trust_level"},
			TransformationLogic: "Filter event_category IN ('network','dns','network_activity'), count events.",
			FeatureVersion:      FeatureSchemaVersion,
			OutputDataType:      "int64",
			NullBehavior:        "Returns 0 when no network events exist.",
			ProvenanceRule:      "Preserves trust_level ('simulated' vs 'guest_agent_reported').",
			Limitations:         "Simulated INetSim responses reflect attempted egress, not external C2 reachability.",
			ObservationClass:    "derived",
		},
		{
			Name:                "network_destination_diversity",
			Description:         "Distinct destination/object_ref values observed in network events within an execution.",
			InputSchema:         datalake.CanonicalSchemaVersion,
			InputFields:         []string{"case_id", "analysis_job_id", "event_category", "attributes_json"},
			TransformationLogic: "Extract object_ref/endpoint from attributes_json, count unique non-empty values.",
			FeatureVersion:      FeatureSchemaVersion,
			OutputDataType:      "int64",
			NullBehavior:        "Missing/empty endpoints are excluded and not fabricated.",
			ProvenanceRule:      "Links to network event_ids.",
			Limitations:         "Encrypted payloads without SNI/DNS may undercount distinct destinations.",
			ObservationClass:    "derived",
		},
		{
			Name:                "telemetry_gap_and_tamper_count",
			Description:         "Count of events marked suspected_tampered, ordering_ambiguous, or agent_interruption.",
			InputSchema:         datalake.CanonicalSchemaVersion,
			InputFields:         []string{"trust_level", "processing_status", "event_category"},
			TransformationLogic: "Count rows where trust_level='suspected_tampered' OR event_category='agent_interruption' OR processing_status='ordering_ambiguous'.",
			FeatureVersion:      FeatureSchemaVersion,
			OutputDataType:      "int64",
			NullBehavior:        "Returns 0 when no gaps or tamper signals are recorded.",
			ProvenanceRule:      "Links to gap/tamper event_ids.",
			Limitations:         "Zero count does not prove absence of stealthy guest compromise.",
			ObservationClass:    "derived",
		},
	}
}

// FeatureValue is one computed feature instance with full provenance.
type FeatureValue struct {
	FeatureName      string                `json:"feature_name"`
	FeatureVersion   string                `json:"feature_version"`
	CaseID           string                `json:"case_id"`
	AnalysisJobID    string                `json:"analysis_job_id"`
	Value            any                   `json:"value"`
	OutputDataType   string                `json:"output_data_type"`
	ObservationClass string                `json:"observation_class"`
	SourceEventIDs   []string              `json:"source_event_ids"`
	TrustLevels      []datalake.TrustLevel `json:"trust_levels"`
	Limitations      string                `json:"limitations"`
}

// DerivedDatasetManifest records versioned Stage 23 analytical outputs and full lineage.
type DerivedDatasetManifest struct {
	SchemaVersion         string              `json:"schema_version"`
	DerivedDatasetID      string              `json:"derived_dataset_id"`
	IdempotencyKey        string              `json:"idempotency_key"`
	CaseID                string              `json:"case_id"`
	AnalysisJobID         string              `json:"analysis_job_id,omitempty"`
	Engine                string              `json:"engine"`
	FeatureSchemaVersion  string              `json:"feature_schema_version"`
	CorrelationRuleVer    string              `json:"correlation_rule_version"`
	TransformationVersion string              `json:"transformation_version"`
	InputDatasetIDs       []string            `json:"input_dataset_ids"`
	InputParquetSHA256s   []string            `json:"input_parquet_sha256s"`
	OutputRelativePath    string              `json:"output_relative_path"`
	OutputSHA256          string              `json:"output_sha256"`
	FeatureCount          int                 `json:"feature_count"`
	CorrelationCount      int                 `json:"correlation_count"`
	DataQuality           DataQualityReport   `json:"data_quality"`
	Features              []FeatureValue      `json:"features"`
	Correlations          []CorrelationRecord `json:"correlations"`
	EvidenceID            string              `json:"evidence_id,omitempty"`
	PartialFailure        string              `json:"partial_failure,omitempty"`
	CreatedAt             time.Time           `json:"created_at"`
}

// MetricsSnapshot exposes Stage 23 analytics observability.
type MetricsSnapshot struct {
	QueriesExecuted       int64 `json:"queries_executed"`
	QueryDurationMS       int64 `json:"query_duration_ms"`
	InputDatasetsScanned  int64 `json:"input_datasets_scanned"`
	OutputRecordsWritten  int64 `json:"output_records_written"`
	TransformationsRun    int64 `json:"transformations_run"`
	FailedOperations      int64 `json:"failed_operations"`
	CancelledOperations   int64 `json:"cancelled_operations"`
	DataQualityIssues     int64 `json:"data_quality_issues"`
	CorrelationsGenerated int64 `json:"correlations_generated"`
	FeaturesGenerated     int64 `json:"features_generated"`
	DerivedDatasets       int64 `json:"derived_datasets"`
}

// AuditEntry records sanitized analytical operations without leaking sensitive sample content.
type AuditEntry struct {
	Timestamp  time.Time `json:"timestamp"`
	Operation  string    `json:"operation"`
	Engine     string    `json:"engine"`
	Template   string    `json:"template,omitempty"`
	CaseID     string    `json:"case_id,omitempty"`
	Status     string    `json:"status"`
	DurationMS int64     `json:"duration_ms"`
	Detail     string    `json:"detail,omitempty"`
}

var (
	ErrInvalidQuery      = errors.New("invalid analytics query")
	ErrPathViolation     = errors.New("analytics path confinement violation")
	ErrResourceExhausted = errors.New("analytics resource limit exceeded")
	ErrDatasetNotFound   = errors.New("derived dataset not found")
)
