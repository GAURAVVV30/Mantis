package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	// CanonicalDigestProcedure documents how ReportSHA256 is computed deterministically.
	CanonicalDigestProcedure = "sha256-of-canonical-xml-with-zero-placeholder-ReportSHA256"
)

var zeroDigestPlaceholder = strings.Repeat("0", 64)

// ForensicReport is the Stage 12 versioned XML forensic report model.
type ForensicReport struct {
	XMLName            xml.Name                `xml:"urn:mantis:forensic-report:v1 ForensicReport"`
	SchemaVersion      string                  `xml:"schemaVersion,attr"`
	GeneratorVersion   string                  `xml:"generatorVersion,attr"`
	Metadata           MetadataSection         `xml:"Metadata"`
	Case               CaseSection             `xml:"Case"`
	Sample             SampleSection           `xml:"Sample"`
	Completeness       CompletenessSection     `xml:"Completeness"`
	Executions         *ExecutionsSection      `xml:"Executions,omitempty"`
	Findings           *FindingsSection        `xml:"Findings,omitempty"`
	TelemetrySummary   TelemetrySummarySection `xml:"TelemetrySummary"`
	ThreatIntelligence *ThreatIntelSection     `xml:"ThreatIntelligence,omitempty"`
	AttackMappings     *AttackMappingsSection  `xml:"AttackMappings,omitempty"`
	RiskAssessment     *RiskAssessmentSection  `xml:"RiskAssessment,omitempty"`
	AIAnalysis         *AIAnalysisSection      `xml:"AIAnalysis,omitempty"`
	EvidenceProvenance ProvenanceSection       `xml:"EvidenceProvenance"`
	EvidenceGraph      *EvidenceGraphSection   `xml:"EvidenceGraph,omitempty"`
}

type MetadataSection struct {
	ReportID                 string `xml:"ReportID"`
	MantisVersion            string `xml:"MantisVersion"`
	GeneratedAt              string `xml:"GeneratedAt"`
	CanonicalDigestProcedure string `xml:"CanonicalDigestProcedure"`
	ReportSHA256             string `xml:"ReportSHA256"`
	CompletenessStatus       string `xml:"CompletenessStatus"`
}

type CaseSection struct {
	CaseID    string `xml:"CaseID"`
	Status    string `xml:"Status"`
	CreatedAt string `xml:"CreatedAt"`
	Title     string `xml:"Title,omitempty"`
}

type SampleSection struct {
	EvidenceID         string `xml:"EvidenceID"`
	OriginalFilename   string `xml:"OriginalFilename"`
	SHA256             string `xml:"SHA256"`
	SizeBytes          int64  `xml:"SizeBytes"`
	FileType           string `xml:"FileType"`
	AcquiredAt         string `xml:"AcquiredAt"`
	Source             string `xml:"Source"`
	VerificationStatus string `xml:"VerificationStatus"`
}

type CompletenessSection struct {
	ExecutionCompleted        bool     `xml:"ExecutionCompleted"`
	TelemetryPartial          bool     `xml:"TelemetryPartial"`
	AIAnalysisStatus          string   `xml:"AIAnalysisStatus"`
	AttackDatasetStatus       string   `xml:"AttackDatasetStatus"`
	RiskAssessmentStatus      string   `xml:"RiskAssessmentStatus"`
	EvidenceIntegrityVerified bool     `xml:"EvidenceIntegrityVerified"`
	Notes                     []string `xml:"Note,omitempty"`
}

type ExecutionsSection struct {
	Items []ExecutionItem `xml:"Execution"`
}

type ExecutionItem struct {
	ExecutionID       string `xml:"ExecutionID"`
	RuntimeBackend    string `xml:"RuntimeBackend"`
	LifecycleState    string `xml:"LifecycleState"`
	IsolationVerified bool   `xml:"IsolationVerified"`
	TimedOut          bool   `xml:"TimedOut"`
	StartedAt         string `xml:"StartedAt,omitempty"`
	FinishedAt        string `xml:"FinishedAt,omitempty"`
	Limitations       string `xml:"Limitations,omitempty"`
}

type FindingsSection struct {
	Items []FindingItem `xml:"Finding"`
}

type FindingItem struct {
	FindingID                   string   `xml:"FindingID"`
	Category                    string   `xml:"Category"`
	Description                 string   `xml:"Description"`
	ObservationOrInterpretation string   `xml:"ObservationOrInterpretation"`
	SourceSubsystem             string   `xml:"SourceSubsystem"`
	Confidence                  string   `xml:"Confidence"`
	Rationale                   string   `xml:"Rationale"`
	EvidenceRefs                []string `xml:"EvidenceRef"`
	Limitations                 string   `xml:"Limitations,omitempty"`
}

type TelemetrySummarySection struct {
	ProcessEventsCount     int    `xml:"ProcessEventsCount"`
	FileEventsCount        int    `xml:"FileEventsCount"`
	NetworkEventsCount     int    `xml:"NetworkEventsCount"`
	DNSObservationsCount   int    `xml:"DNSObservationsCount"`
	CorrelationsCount      int    `xml:"CorrelationsCount"`
	BehavioralRecordsCount int    `xml:"BehavioralRecordsCount"`
	CoverageNotes          string `xml:"CoverageNotes"`
}

type ThreatIntelSection struct {
	Items []ThreatIntelItem `xml:"Match"`
}

type ThreatIntelItem struct {
	RecordID       string `xml:"RecordID"`
	Indicator      string `xml:"Indicator"`
	IndicatorType  string `xml:"IndicatorType"`
	SourceID       string `xml:"SourceID"`
	Freshness      string `xml:"Freshness"`
	Classification string `xml:"Classification"`
	ContextualNote string `xml:"ContextualNote"`
}

type AttackMappingsSection struct {
	Items []AttackMappingItem `xml:"Mapping"`
}

type AttackMappingItem struct {
	MappingID      string   `xml:"MappingID"`
	DatasetVersion string   `xml:"DatasetVersion"`
	TechniqueID    string   `xml:"TechniqueID"`
	TechniqueName  string   `xml:"TechniqueName"`
	Classification string   `xml:"Classification"`
	Confidence     string   `xml:"Confidence"`
	Rationale      string   `xml:"Rationale"`
	EvidenceRefs   []string `xml:"EvidenceRef"`
}

type RiskAssessmentSection struct {
	AssessmentID      string `xml:"AssessmentID"`
	ModelVersion      string `xml:"ModelVersion"`
	Status            string `xml:"Status"`
	RiskCategory      string `xml:"RiskCategory"`
	Score             string `xml:"Score,omitempty"`
	Confidence        string `xml:"Confidence"`
	Uncertainty       string `xml:"Uncertainty"`
	Explanation       string `xml:"Explanation"`
	VerdictDisclaimer string `xml:"VerdictDisclaimer"`
	AssessedAt        string `xml:"AssessedAt"`
}

type AIAnalysisSection struct {
	AnalysisID       string `xml:"AnalysisID"`
	Backend          string `xml:"Backend"`
	Model            string `xml:"Model"`
	PromptVersion    string `xml:"PromptVersion"`
	RetrievalVersion string `xml:"RetrievalVersion"`
	Status           string `xml:"Status"`
	Summary          string `xml:"Summary"`
	Uncertainty      string `xml:"Uncertainty,omitempty"`
	Limitations      string `xml:"Limitations,omitempty"`
}

type ProvenanceSection struct {
	Items []ProvenanceItem `xml:"EvidenceItem"`
}

type ProvenanceItem struct {
	EvidenceID         string `xml:"EvidenceID"`
	Class              string `xml:"Class"`
	Type               string `xml:"Type"`
	SHA256             string `xml:"SHA256"`
	VerificationStatus string `xml:"VerificationStatus"`
	ParentEvidenceID   string `xml:"ParentEvidenceID,omitempty"`
	AuthenticityNote   string `xml:"AuthenticityNote"`
}

// EvidenceGraphSection serializes Stage 34 deterministic evidence graph and correlation findings.
type EvidenceGraphSection struct {
	SchemaVersion   string              `xml:"SchemaVersion"`
	IntegrityStatus string              `xml:"IntegrityStatus"`
	GraphDigest     string              `xml:"GraphDigest"`
	NodeCount       int                 `xml:"NodeCount"`
	EdgeCount       int                 `xml:"EdgeCount"`
	Findings        []GraphFindingItem  `xml:"CorrelationFinding,omitempty"`
	Conflicts       []GraphConflictItem `xml:"Conflict,omitempty"`
}

type GraphFindingItem struct {
	FindingID   string `xml:"FindingID"`
	RuleID      string `xml:"RuleID"`
	RuleVer     string `xml:"RuleVersion"`
	Strength    string `xml:"Strength"`
	Explanation string `xml:"Explanation"`
	Limitations string `xml:"Limitations"`
}

type GraphConflictItem struct {
	ConflictID string `xml:"ConflictID"`
	Status     string `xml:"Status"`
	Reason     string `xml:"Reason"`
}

// ReportMetadata persists detached metadata for stored immutable XML reports.
type ReportMetadata struct {
	ReportID           string    `json:"report_id"`
	CaseID             string    `json:"case_id"`
	ExecutionID        string    `json:"execution_id,omitempty"`
	XMLPath            string    `json:"xml_path"`
	ReportSHA256       string    `json:"report_sha256"`
	SchemaVersion      string    `json:"schema_version"`
	GeneratorVersion   string    `json:"generator_version"`
	CompletenessStatus string    `json:"completeness_status"`
	ValidationStatus   string    `json:"validation_status"`
	DerivedEvidenceID  string    `json:"derived_evidence_id,omitempty"`
	GeneratedAt        time.Time `json:"generated_at"`
}

// VerifyResult reports XSD validation and canonical digest verification outcomes.
type VerifyResult struct {
	ReportID     string    `json:"report_id,omitempty"`
	ValidXSD     bool      `json:"valid_xsd"`
	DigestValid  bool      `json:"digest_valid"`
	ReportSHA256 string    `json:"report_sha256"`
	CheckedAt    time.Time `json:"checked_at"`
	Error        string    `json:"error,omitempty"`
}

// MarshalCanonicalAndDigest serializes the report deterministically, computes the canonical SHA-256
// over the zero-placeholder form, embeds the digest, and returns final XML bytes + digest.
func MarshalCanonicalAndDigest(rep *ForensicReport) ([]byte, string, error) {
	if rep == nil {
		return nil, "", errors.New("report must not be nil")
	}
	rep.Metadata.CanonicalDigestProcedure = CanonicalDigestProcedure
	rep.Metadata.ReportSHA256 = zeroDigestPlaceholder

	placeholderBytes, err := serializeReportXML(rep)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(placeholderBytes)
	digest := hex.EncodeToString(sum[:])

	rep.Metadata.ReportSHA256 = digest
	finalBytes, err := serializeReportXML(rep)
	if err != nil {
		return nil, "", err
	}
	return finalBytes, digest, nil
}

// VerifyReportDigest recomputes the canonical SHA-256 of an XML report and compares it to ReportSHA256.
func VerifyReportDigest(raw []byte) (string, bool, error) {
	var rep ForensicReport
	if err := xml.Unmarshal(raw, &rep); err != nil {
		return "", false, fmt.Errorf("unmarshal report for digest check: %w", err)
	}
	claimed := strings.TrimSpace(rep.Metadata.ReportSHA256)
	rep.Metadata.ReportSHA256 = zeroDigestPlaceholder
	placeholderBytes, err := serializeReportXML(&rep)
	if err != nil {
		return claimed, false, err
	}
	sum := sha256.Sum256(placeholderBytes)
	actual := hex.EncodeToString(sum[:])
	return claimed, claimed == actual, nil
}

func serializeReportXML(rep *ForensicReport) ([]byte, error) {
	body, err := xml.MarshalIndent(rep, "", "  ")
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(xml.Header)+len(body)+1)
	out = append(out, []byte(xml.Header)...)
	out = append(out, body...)
	out = append(out, '\n')
	return out, nil
}
