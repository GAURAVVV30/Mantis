package intelacq

import "time"

// SourceID enumerates supported Stage 24 intelligence & dataset sources.
type SourceID string

const (
	SourceMITRECTI      SourceID = "mitre_cti"
	SourceEMBER2024     SourceID = "ember2024"
	SourceElasticEMBER  SourceID = "elastic_ember"
	SourceSignatorRules SourceID = "signator_rules"
	SourceMalwareBazaar SourceID = "malwarebazaar"
	SourceThreatFox     SourceID = "threatfox"
)

// ProvenanceMetadata preserves strict attribution and freshness for every acquired record.
type ProvenanceMetadata struct {
	SourceName      SourceID   `json:"source_name"`
	SourceURL       string     `json:"source_url"`
	SourceVersion   string     `json:"source_version,omitempty"`
	SourceObjectID  string     `json:"source_object_id"`
	OriginalSHA256  string     `json:"original_sha256,omitempty"`
	RetrievalTime   time.Time  `json:"retrieval_time"`
	PublishedAt     *time.Time `json:"published_at,omitempty"`
	License         string     `json:"license,omitempty"`
	ParserVersion   string     `json:"parser_version"`
	Confidence      int        `json:"confidence,omitempty"`
	ExpiresAt       *time.Time `json:"expires_at,omitempty"`
	Revoked         bool       `json:"revoked,omitempty"`
	Deprecated      bool       `json:"deprecated,omitempty"`
	IngestionStatus string     `json:"ingestion_status"` // ingested, skipped_duplicate, failed
}

// NormalizedKnowledgeRecord is the unified structured record produced by all acquisition adapters.
type NormalizedKnowledgeRecord struct {
	RecordID    string             `json:"record_id"`
	RecordType  string             `json:"record_type"` // attack_technique, yara_rule, ioc, sample_metadata, ember_feature
	Title       string             `json:"title"`
	Description string             `json:"description"`
	ExactKeys   []string           `json:"exact_keys,omitempty"` // hashes, IOCs, technique IDs, rule names
	Family      string             `json:"family,omitempty"`
	Tags        []string           `json:"tags,omitempty"`
	Attributes  map[string]string  `json:"attributes,omitempty"`
	Provenance  ProvenanceMetadata `json:"provenance"`
}

// AcquisitionManifest records an atomic ingestion run for audit and verification.
type AcquisitionManifest struct {
	ManifestID    string    `json:"manifest_id"`
	SourceName    SourceID  `json:"source_name"`
	SourceURL     string    `json:"source_url"`
	RecordsTotal  int       `json:"records_total"`
	RecordsStored int       `json:"records_stored"`
	Duplicates    int       `json:"duplicates"`
	Warnings      []string  `json:"warnings,omitempty"`
	ContentSHA256 string    `json:"content_sha256"`
	CreatedAt     time.Time `json:"created_at"`
}
