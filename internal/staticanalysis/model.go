package staticanalysis

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"time"
)

const (
	// SchemaVersion identifies Stage 19 static analysis output JSON schemas.
	SchemaVersion = "mantis.stage19.static/v1"
	// AnalyzerVersion identifies the Stage 19 static analyzer suite version.
	AnalyzerVersion = "1.0.0"
	// SignatureSchemaVersion identifies local static signature rule bundles.
	SignatureSchemaVersion = "mantis.stage19.signatures/v1"
)

// EvidenceClass distinguishes raw observations from parser facts and heuristic inferences.
type EvidenceClass string

const (
	ClassDirectlyObserved     EvidenceClass = "directly_observed"
	ClassParserDerived        EvidenceClass = "parser_derived"
	ClassHeuristicInference   EvidenceClass = "heuristic_inference"
	ClassUnverifiedHypothesis EvidenceClass = "unverified_hypothesis"
)

// ConfidenceLevel documents static analysis confidence semantics without misleading probabilities.
type ConfidenceLevel string

const (
	ConfidenceHigh   ConfidenceLevel = "high"
	ConfidenceMedium ConfidenceLevel = "medium"
	ConfidenceLow    ConfidenceLevel = "low"
)

// HashSet stores canonical SHA-256 plus compatibility hashes (MD5/SHA-1 are never used for integrity).
type HashSet struct {
	SHA256                 string `json:"sha256"`
	SHA1                   string `json:"sha1,omitempty"`
	MD5                    string `json:"md5,omitempty"`
	ExpectedSHA256         string `json:"expected_sha256,omitempty"`
	InconsistentWithExpect bool   `json:"inconsistent_with_expected,omitempty"`
}

// FileIdentity summarizes content-based format detection and extension conflict checks.
type FileIdentity struct {
	DetectedFormat    string          `json:"detected_format"`
	Confidence        ConfidenceLevel `json:"confidence"`
	DetectionMethod   string          `json:"detection_method"`
	Extension         string          `json:"extension,omitempty"`
	ExtensionConflict bool            `json:"extension_conflict,omitempty"`
	MIMEType          string          `json:"mime_type"`
	SizeBytes         int64           `json:"size_bytes"`
	AnalyzerVersion   string          `json:"analyzer_version"`
}

// SectionInfo describes a PE section or ELF section/segment with Shannon entropy.
type SectionInfo struct {
	Name               string  `json:"name"`
	VirtualAddress     uint64  `json:"virtual_address"`
	VirtualSize        uint64  `json:"virtual_size"`
	RawOffset          uint64  `json:"raw_offset"`
	RawSize            uint64  `json:"raw_size"`
	Entropy            float64 `json:"entropy"`
	Characteristics    string  `json:"characteristics,omitempty"`
	WritableExecutable bool    `json:"writable_executable,omitempty"`
}

// PEInfo holds safe static metadata extracted from a Windows Portable Executable.
type PEInfo struct {
	Machine            string              `json:"machine"`
	Format             string              `json:"format"` // PE32 or PE32+
	EntryPointRVA      uint32              `json:"entry_point_rva"`
	ImageBase          uint64              `json:"image_base"`
	SizeOfImage        uint32              `json:"size_of_image"`
	SectionCount       int                 `json:"section_count"`
	TimeDateStamp      uint32              `json:"time_date_stamp"`
	TimestampNote      string              `json:"timestamp_note"`
	Characteristics    uint16              `json:"characteristics"`
	Subsystem          uint16              `json:"subsystem"`
	DLLCharacteristics uint16              `json:"dll_characteristics"`
	DataDirectories    []string            `json:"data_directories,omitempty"`
	HasCertificateDir  bool                `json:"has_certificate_table"`
	HasDebugDir        bool                `json:"has_debug_directory"`
	HasResourceDir     bool                `json:"has_resource_directory"`
	OverlayOffset      int64               `json:"overlay_offset,omitempty"`
	OverlaySize        int64               `json:"overlay_size,omitempty"`
	Sections           []SectionInfo       `json:"sections,omitempty"`
	Imports            ImportExportSummary `json:"imports"`
	ParserWarnings     []string            `json:"parser_warnings,omitempty"`
}

// ELFInfo holds safe static metadata extracted from an ELF binary.
type ELFInfo struct {
	Class                 string              `json:"class"`
	Endianness            string              `json:"endianness"`
	Machine               string              `json:"machine"`
	Type                  string              `json:"type"`
	EntryPoint            uint64              `json:"entry_point"`
	Interpreter           string              `json:"interpreter,omitempty"`
	BuildID               string              `json:"build_id,omitempty"`
	ProgramHeaders        int                 `json:"program_headers"`
	SectionHeaders        int                 `json:"section_headers"`
	HasWXSegment          bool                `json:"has_wx_segment"`
	HasRelocations        bool                `json:"has_relocations"`
	KernelModuleCandidate bool                `json:"kernel_module_candidate,omitempty"`
	KernelHintNote        string              `json:"kernel_hint_note,omitempty"`
	DynamicLibraries      []string            `json:"dynamic_libraries,omitempty"`
	DynamicSymbols        []string            `json:"dynamic_symbols,omitempty"`
	Sections              []SectionInfo       `json:"sections,omitempty"`
	Imports               ImportExportSummary `json:"imports"`
	ParserWarnings        []string            `json:"parser_warnings,omitempty"`
}

// ImportExportSummary normalizes static library/symbol references and API-family hypotheses.
type ImportExportSummary struct {
	Libraries           []string            `json:"libraries,omitempty"`
	Symbols             []string            `json:"symbols,omitempty"`
	Exports             []string            `json:"exports,omitempty"`
	APIFamilyHypotheses map[string][]string `json:"api_family_hypotheses,omitempty"`
	Note                string              `json:"note"`
}

// ExtractedString captures a bounded printable string with offset and encoding.
type ExtractedString struct {
	Offset   int64  `json:"offset"`
	Encoding string `json:"encoding"` // ascii, utf8, utf16le, utf16be
	Value    string `json:"value"`
	Category string `json:"category,omitempty"`
}

// StringExtractionResult summarizes bounded string extraction and indicator categorization.
type StringExtractionResult struct {
	TotalExtracted int                 `json:"total_extracted"`
	Truncated      bool                `json:"truncated"`
	Indicators     map[string][]string `json:"indicators,omitempty"`
	SampleStrings  []ExtractedString   `json:"sample_strings,omitempty"`
	Note           string              `json:"note"`
}

// EmbeddedCandidate identifies a candidate embedded signature without recursive extraction.
type EmbeddedCandidate struct {
	Offset     int64           `json:"offset"`
	Signature  string          `json:"signature"`
	Format     string          `json:"format"`
	Confidence ConfidenceLevel `json:"confidence"`
	Note       string          `json:"note"`
}

// SignatureRule defines a versioned local static signature rule.
type SignatureRule struct {
	RuleID         string   `json:"rule_id"`
	Version        string   `json:"version"`
	Name           string   `json:"name"`
	Severity       string   `json:"severity"`
	Description    string   `json:"description"`
	FalsePositives string   `json:"false_positive_notes"`
	TargetFormat   string   `json:"target_format,omitempty"`
	MatchStrings   []string `json:"match_strings,omitempty"`
	MatchImports   []string `json:"match_imports,omitempty"`
	MinEntropy     float64  `json:"min_entropy,omitempty"`
}

// SignatureMatch records a deterministic local signature hit with provenance.
type SignatureMatch struct {
	RuleID         string          `json:"rule_id"`
	RuleVersion    string          `json:"rule_version"`
	Name           string          `json:"name"`
	Severity       string          `json:"severity"`
	Confidence     ConfidenceLevel `json:"confidence"`
	Rationale      string          `json:"rationale"`
	FalsePositives string          `json:"false_positive_notes"`
	EvidenceRefs   []string        `json:"evidence_refs"`
}

// Finding is the normalized Stage 19 static analysis finding schema.
type Finding struct {
	FindingID       string          `json:"finding_id"`
	CaseID          string          `json:"case_id,omitempty"`
	JobID           string          `json:"job_id,omitempty"`
	ArtifactID      string          `json:"artifact_id"`
	SHA256          string          `json:"sha256"`
	AnalyzerName    string          `json:"analyzer_name"`
	AnalyzerVersion string          `json:"analyzer_version"`
	RuleID          string          `json:"rule_id"`
	Category        string          `json:"category"`
	Severity        string          `json:"severity"`
	EvidenceClass   EvidenceClass   `json:"evidence_class"`
	Confidence      ConfidenceLevel `json:"confidence"`
	Description     string          `json:"description"`
	Region          string          `json:"region,omitempty"`
	ObservedValue   string          `json:"observed_value"`
	Interpretation  string          `json:"interpretation"`
	Limitations     string          `json:"limitations"`
	Timestamp       time.Time       `json:"timestamp"`
	ProvenanceRef   string          `json:"provenance_ref"`
}

// ArtifactReport is the schema-versioned Stage 19 JSON output for one analyzed artifact.
type ArtifactReport struct {
	SchemaVersion      string                  `json:"schema_version"`
	AnalyzerVersion    string                  `json:"analyzer_version"`
	CaseID             string                  `json:"case_id,omitempty"`
	JobID              string                  `json:"job_id,omitempty"`
	ArtifactID         string                  `json:"artifact_id"`
	ParentArtifactID   string                  `json:"parent_artifact_id,omitempty"`
	RelativePath       string                  `json:"relative_path,omitempty"`
	Status             string                  `json:"status"` // completed, partial, failed
	Hashes             HashSet                 `json:"hashes"`
	Identity           FileIdentity            `json:"identity"`
	PE                 *PEInfo                 `json:"pe,omitempty"`
	ELF                *ELFInfo                `json:"elf,omitempty"`
	Strings            *StringExtractionResult `json:"strings,omitempty"`
	EmbeddedCandidates []EmbeddedCandidate     `json:"embedded_candidates,omitempty"`
	SignatureMatches   []SignatureMatch        `json:"signature_matches,omitempty"`
	Findings           []Finding               `json:"findings,omitempty"`
	Errors             []string                `json:"errors,omitempty"`
	Limitations        []string                `json:"limitations,omitempty"`
	DurationMS         int64                   `json:"duration_ms"`
	AnalyzedAt         time.Time               `json:"analyzed_at"`
}

// BatchReport aggregates Stage 19 analysis results across an entire Stage 18 ExtractionManifest.
type BatchReport struct {
	SchemaVersion   string           `json:"schema_version"`
	AnalyzerVersion string           `json:"analyzer_version"`
	CaseID          string           `json:"case_id"`
	JobID           string           `json:"job_id"`
	ManifestID      string           `json:"manifest_id"`
	ArtifactsTotal  int              `json:"artifacts_total"`
	Succeeded       int              `json:"succeeded"`
	Partial         int              `json:"partial"`
	Failed          int              `json:"failed"`
	Reports         []ArtifactReport `json:"reports"`
	GeneratedAt     time.Time        `json:"generated_at"`
}

// ValidateReport performs schema validation on an ArtifactReport before persistence.
func ValidateReport(r *ArtifactReport) error {
	if r == nil {
		return errors.New("artifact report must not be nil")
	}
	if r.SchemaVersion != SchemaVersion {
		return errors.New("invalid static analysis schema_version")
	}
	if strings.TrimSpace(r.ArtifactID) == "" || len(r.Hashes.SHA256) != 64 {
		return errors.New("artifact_id and 64-char sha256 are required")
	}
	return nil
}

func deterministicFindingID(artifactID, ruleID, region string) string {
	h := sha256.Sum256([]byte(artifactID + "\x00" + ruleID + "\x00" + region))
	return "STF-" + hex.EncodeToString(h[:6])
}
