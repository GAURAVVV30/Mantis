package evidencegraph

import "time"

const GraphSchemaVersion = "mantis.evidencegraph/v1"

// NodeType enumerates supported MANTIS evidence graph node categories.
type NodeType string

const (
	NodeObservedArtifact  NodeType = "OBSERVED_ARTIFACT"
	NodeStaticResult      NodeType = "STATIC_ANALYSIS_RESULT"
	NodeTelemetryEvent    NodeType = "DYNAMIC_TELEMETRY_EVENT"
	NodeNetworkArtifact   NodeType = "NETWORK_ARTIFACT"
	NodeFile              NodeType = "FILE"
	NodeProcess           NodeType = "PROCESS"
	NodeRegistryArtifact  NodeType = "REGISTRY_ARTIFACT"
	NodeDomain            NodeType = "DOMAIN"
	NodeIPAddress         NodeType = "IP_ADDRESS"
	NodeURL               NodeType = "URL"
	NodeHash              NodeType = "HASH"
	NodeCTIRecord         NodeType = "CTI_INTELLIGENCE_RECORD"
	NodeRAGDocument       NodeType = "RAG_DOCUMENT"
	NodeAnalystHypothesis NodeType = "ANALYST_HYPOTHESIS"
	NodeCorrelationResult NodeType = "CORRELATION_RESULT"
	NodeVerifiedFinding   NodeType = "VERIFIED_FINDING"
	NodeAnalysisRun       NodeType = "ANALYSIS_RUN"
	NodeCase              NodeType = "CASE"
)

// RelationType enumerates supported typed relationships.
type RelationType string

const (
	RelObservedIn       RelationType = "OBSERVED_IN"
	RelDerivedFrom      RelationType = "DERIVED_FROM"
	RelReferences       RelationType = "REFERENCES"
	RelMatches          RelationType = "MATCHES"
	RelCommunicatesWith RelationType = "COMMUNICATES_WITH"
	RelCreated          RelationType = "CREATED"
	RelModified         RelationType = "MODIFIED"
	RelExecuted         RelationType = "EXECUTED"
	RelCorrelatedWith   RelationType = "CORRELATED_WITH"
	RelSupports         RelationType = "SUPPORTS"
	RelContradicts      RelationType = "CONTRADICTS"
	RelHypothesizes     RelationType = "HYPOTHESIZES"
	RelAttributedTo     RelationType = "ATTRIBUTED_TO"
)

// EvidenceStrength replaces uncalibrated probabilistic confidence with explicit epistemic categories.
type EvidenceStrength string

const (
	StrengthDirectObservation        EvidenceStrength = "DIRECT_OBSERVATION"
	StrengthExactIndicatorMatch      EvidenceStrength = "EXACT_INDICATOR_MATCH"
	StrengthMultiSourceCorroboration EvidenceStrength = "MULTI_SOURCE_CORROBORATION"
	StrengthHeuristicAssociation     EvidenceStrength = "HEURISTIC_ASSOCIATION"
	StrengthHypothesis               EvidenceStrength = "HYPOTHESIS"
	StrengthInsufficientEvidence     EvidenceStrength = "INSUFFICIENT_EVIDENCE"
	StrengthConflictingEvidence      EvidenceStrength = "CONFLICTING_EVIDENCE"
)

// GraphNode represents a provenance-bound entity or observation in the evidence graph.
type GraphNode struct {
	NodeID             string            `json:"node_id"`
	CaseID             string            `json:"case_id"`
	AnalysisRunID      string            `json:"analysis_run_id"`
	NodeType           NodeType          `json:"node_type"`
	SourceType         string            `json:"source_type"`
	SourceID           string            `json:"source_id"`
	ContentDigest      string            `json:"content_digest"`
	SourceTimestamp    *time.Time        `json:"source_timestamp,omitempty"` // nil when absent; never fabricated
	IngestionTimestamp time.Time         `json:"ingestion_timestamp"`
	EvidenceClass      string            `json:"evidence_class"` // raw, derived, retrieved, hypothesis
	TrustClass         string            `json:"trust_classification"`
	ValidationStatus   string            `json:"validation_status"`
	ProvenanceRefs     []string          `json:"provenance_refs,omitempty"`
	DataOrigin         string            `json:"data_origin"`
	Synthetic          bool              `json:"synthetic"`
	SchemaVersion      string            `json:"schema_version"`
	Attributes         map[string]string `json:"attributes,omitempty"`
}

// GraphEdge represents a provenance-preserving typed relationship.
type GraphEdge struct {
	EdgeID         string       `json:"edge_id"`
	CaseID         string       `json:"case_id"`
	AnalysisRunID  string       `json:"analysis_run_id"`
	FromNodeID     string       `json:"from_node_id"`
	ToNodeID       string       `json:"to_node_id"`
	Relation       RelationType `json:"relation"`
	RuleID         string       `json:"rule_id"`
	RuleVersion    string       `json:"rule_version"`
	ProvenanceRefs []string     `json:"provenance_refs"`
	ContentDigest  string       `json:"content_digest"`
	CreatedAt      time.Time    `json:"created_at"`
}

// ConflictRecord preserves contradictory evidence without silent discarding or majority voting.
type ConflictRecord struct {
	ConflictID     string   `json:"conflict_id"`
	CaseID         string   `json:"case_id"`
	SubjectNodeID  string   `json:"subject_node_id"`
	SideANodeID    string   `json:"side_a_node_id"`
	SideBNodeID    string   `json:"side_b_node_id"`
	SideASource    string   `json:"side_a_source"`
	SideBSource    string   `json:"side_b_source"`
	Reason         string   `json:"reason"`
	Status         string   `json:"status"` // UNRESOLVED
	ProvenanceRefs []string `json:"provenance_refs"`
}

// CorrelationFinding captures an auditable, deterministic cross-source correlation result.
type CorrelationFinding struct {
	FindingID          string           `json:"finding_id"`
	CaseID             string           `json:"case_id"`
	AnalysisRunID      string           `json:"analysis_run_id"`
	RuleID             string           `json:"rule_id"`
	RuleVersion        string           `json:"rule_version"`
	FindingType        string           `json:"finding_type"` // e.g., OBSERVED_INDICATOR_MATCH
	Strength           EvidenceStrength `json:"strength"`
	MatchedNodeIDs     []string         `json:"matched_node_ids"`
	SourceIDs          []string         `json:"source_ids"`
	UniqueSourceCount  int              `json:"unique_source_count"`
	IndependentSources bool             `json:"independent_sources"`
	Explanation        string           `json:"explanation"`
	CannotConclude     string           `json:"cannot_conclude"`
	NeededEvidence     string           `json:"needed_evidence"`
	ConflictIDs        []string         `json:"conflict_ids,omitempty"`
	ProvenanceRefs     []string         `json:"provenance_refs"`
}

// Graph holds a case-scoped, integrity-checked evidence graph.
type Graph struct {
	SchemaVersion   string               `json:"schema_version"`
	CaseID          string               `json:"case_id"`
	AnalysisRunID   string               `json:"analysis_run_id"`
	Nodes           map[string]GraphNode `json:"nodes"`
	Edges           []GraphEdge          `json:"edges"`
	Findings        []CorrelationFinding `json:"findings,omitempty"`
	Conflicts       []ConflictRecord     `json:"conflicts,omitempty"`
	IntegrityStatus string               `json:"integrity_status"`
	GraphDigest     string               `json:"graph_digest,omitempty"`
}
