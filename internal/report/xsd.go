package report

import (
	"bytes"
	_ "embed"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"
)

//go:embed schema/mantis-forensic-report-v1.xsd
var EmbeddedXSD []byte

const (
	// ReportNamespace is the XML target namespace for Stage 12 forensic reports.
	ReportNamespace = "urn:mantis:forensic-report:v1"
	// DefaultSchemaVersion identifies the supported Stage 12 XML report schema version.
	DefaultSchemaVersion = "mantis.stage12.report/v1"
	maxXMLDepth          = 32
	maxXMLTokens         = 250000
)

var sha256Pattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

type xmlNode struct {
	Name     xml.Name
	Attrs    map[string]string
	Text     string
	Children []*xmlNode
}

// ValidateXMLBytes enforces XXE/DTD/entity-expansion protections and validates against the embedded XSD.
func ValidateXMLBytes(raw []byte, maxBytes int64) error {
	if len(raw) == 0 {
		return errors.New("XML report is empty")
	}
	if maxBytes > 0 && int64(len(raw)) > maxBytes {
		return fmt.Errorf("XML report size %d exceeds max_report_bytes %d", len(raw), maxBytes)
	}

	// Reject DOCTYPE / ENTITY declarations before XML decoding to block XXE, external DTDs, and billion laughs.
	upperProbe := strings.ToUpper(string(raw))
	if strings.Contains(upperProbe, "<!DOCTYPE") || strings.Contains(upperProbe, "<!ENTITY") {
		return errors.New("XML contains forbidden DOCTYPE or ENTITY declaration (XXE/DTD disabled)")
	}

	dec := xml.NewDecoder(bytes.NewReader(raw))
	dec.Strict = true
	dec.Entity = map[string]string{} // disable custom entity expansion

	root, err := parseNodeTree(dec)
	if err != nil {
		return fmt.Errorf("parse XML: %w", err)
	}
	return validateAgainstEmbeddedXSD(root)
}

func parseNodeTree(dec *xml.Decoder) (*xmlNode, error) {
	var stack []*xmlNode
	var root *xmlNode
	tokens := 0

	for {
		tok, err := dec.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, err
		}
		tokens++
		if tokens > maxXMLTokens {
			return nil, fmt.Errorf("XML token count exceeds %d", maxXMLTokens)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if len(stack) >= maxXMLDepth {
				return nil, fmt.Errorf("XML nesting depth exceeds %d", maxXMLDepth)
			}
			attrs := make(map[string]string, len(t.Attr))
			for _, a := range t.Attr {
				attrs[a.Name.Local] = a.Value
			}
			node := &xmlNode{Name: t.Name, Attrs: attrs}
			if len(stack) > 0 {
				parent := stack[len(stack)-1]
				parent.Children = append(parent.Children, node)
			} else {
				if root != nil {
					return nil, errors.New("multiple root XML elements")
				}
				root = node
			}
			stack = append(stack, node)
		case xml.CharData:
			if len(stack) > 0 {
				stack[len(stack)-1].Text += string(t)
			}
		case xml.EndElement:
			if len(stack) == 0 {
				return nil, errors.New("unexpected closing XML tag")
			}
			stack = stack[:len(stack)-1]
		case xml.Directive:
			return nil, errors.New("XML directives are not permitted")
		}
	}
	if root == nil {
		return nil, errors.New("no root XML element found")
	}
	return root, nil
}

type xsdFieldRule struct {
	name     string
	min      int
	max      int // -1 for unbounded
	validate func(*xmlNode) error
}

func validateAgainstEmbeddedXSD(root *xmlNode) error {
	if root.Name.Local != "ForensicReport" || root.Name.Space != ReportNamespace {
		return fmt.Errorf("root element must be {%s}ForensicReport, got {%s}%s", ReportNamespace, root.Name.Space, root.Name.Local)
	}
	sv := root.Attrs["schemaVersion"]
	if sv != DefaultSchemaVersion {
		return fmt.Errorf("unsupported schemaVersion %q (expected %q)", sv, DefaultSchemaVersion)
	}
	if strings.TrimSpace(root.Attrs["generatorVersion"]) == "" {
		return errors.New("missing required attribute generatorVersion on ForensicReport")
	}

	rules := []xsdFieldRule{
		{name: "Metadata", min: 1, max: 1, validate: validateMetadataNode},
		{name: "Case", min: 1, max: 1, validate: validateCaseNode},
		{name: "Sample", min: 1, max: 1, validate: validateSampleNode},
		{name: "Completeness", min: 1, max: 1, validate: validateCompletenessNode},
		{name: "Executions", min: 0, max: 1, validate: validateExecutionsNode},
		{name: "Findings", min: 0, max: 1, validate: validateFindingsNode},
		{name: "TelemetrySummary", min: 1, max: 1, validate: validateTelemetrySummaryNode},
		{name: "ThreatIntelligence", min: 0, max: 1, validate: validateThreatIntelNode},
		{name: "AttackMappings", min: 0, max: 1, validate: validateAttackMappingsNode},
		{name: "RiskAssessment", min: 0, max: 1, validate: validateRiskNode},
		{name: "AIAnalysis", min: 0, max: 1, validate: validateAINode},
		{name: "EvidenceProvenance", min: 1, max: 1, validate: validateProvenanceNode},
		{name: "EvidenceGraph", min: 0, max: 1, validate: validateEvidenceGraphNode},
	}
	return validateSequence(root, rules)
}

func validateSequence(parent *xmlNode, rules []xsdFieldRule) error {
	idx := 0
	for _, r := range rules {
		count := 0
		for idx < len(parent.Children) {
			ch := parent.Children[idx]
			if ch.Name.Space != ReportNamespace || ch.Name.Local != r.name {
				break
			}
			if r.validate != nil {
				if err := r.validate(ch); err != nil {
					return fmt.Errorf("%s.%s: %w", parent.Name.Local, r.name, err)
				}
			}
			count++
			idx++
			if r.max > 0 && count > r.max {
				return fmt.Errorf("%s.%s occurs %d times (max %d)", parent.Name.Local, r.name, count, r.max)
			}
		}
		if count < r.min {
			return fmt.Errorf("%s missing required element %s (minOccurs=%d)", parent.Name.Local, r.name, r.min)
		}
	}
	if idx < len(parent.Children) {
		extra := parent.Children[idx]
		return fmt.Errorf("%s contains unexpected or out-of-order element {%s}%s", parent.Name.Local, extra.Name.Space, extra.Name.Local)
	}
	return nil
}

func reqNonEmpty(n *xmlNode) error {
	if strings.TrimSpace(n.Text) == "" {
		return errors.New("must not be empty")
	}
	return nil
}

func reqSHA256(n *xmlNode) error {
	if !sha256Pattern.MatchString(strings.TrimSpace(n.Text)) {
		return fmt.Errorf("invalid sha256Hex %q", n.Text)
	}
	return nil
}

func reqDateTime(n *xmlNode) error {
	if _, err := time.Parse(time.RFC3339, strings.TrimSpace(n.Text)); err != nil {
		return fmt.Errorf("invalid xs:dateTime %q: %w", n.Text, err)
	}
	return nil
}

func reqBool(n *xmlNode) error {
	switch strings.TrimSpace(n.Text) {
	case "true", "false", "1", "0":
		return nil
	default:
		return fmt.Errorf("invalid xs:boolean %q", n.Text)
	}
}

func reqNonNegInt(n *xmlNode) error {
	v, err := strconv.ParseInt(strings.TrimSpace(n.Text), 10, 64)
	if err != nil || v < 0 {
		return fmt.Errorf("invalid xs:nonNegativeInteger %q", n.Text)
	}
	return nil
}

func reqEnum(allowed ...string) func(*xmlNode) error {
	return func(n *xmlNode) error {
		t := strings.TrimSpace(n.Text)
		for _, a := range allowed {
			if t == a {
				return nil
			}
		}
		return fmt.Errorf("value %q not in allowed enumeration %v", t, allowed)
	}
}

func validateMetadataNode(n *xmlNode) error {
	return validateSequence(n, []xsdFieldRule{
		{name: "ReportID", min: 1, max: 1, validate: reqNonEmpty},
		{name: "MantisVersion", min: 1, max: 1, validate: reqNonEmpty},
		{name: "GeneratedAt", min: 1, max: 1, validate: reqDateTime},
		{name: "CanonicalDigestProcedure", min: 1, max: 1, validate: reqNonEmpty},
		{name: "ReportSHA256", min: 1, max: 1, validate: reqSHA256},
		{name: "CompletenessStatus", min: 1, max: 1, validate: reqEnum("complete", "partial", "incomplete")},
	})
}

func validateCaseNode(n *xmlNode) error {
	return validateSequence(n, []xsdFieldRule{
		{name: "CaseID", min: 1, max: 1, validate: reqNonEmpty},
		{name: "Status", min: 1, max: 1, validate: reqNonEmpty},
		{name: "CreatedAt", min: 1, max: 1, validate: reqDateTime},
		{name: "Title", min: 0, max: 1},
	})
}

func validateSampleNode(n *xmlNode) error {
	return validateSequence(n, []xsdFieldRule{
		{name: "EvidenceID", min: 1, max: 1, validate: reqNonEmpty},
		{name: "OriginalFilename", min: 1, max: 1, validate: reqNonEmpty},
		{name: "SHA256", min: 1, max: 1, validate: reqSHA256},
		{name: "SizeBytes", min: 1, max: 1, validate: reqNonNegInt},
		{name: "FileType", min: 1, max: 1, validate: reqNonEmpty},
		{name: "AcquiredAt", min: 1, max: 1, validate: reqDateTime},
		{name: "Source", min: 1, max: 1, validate: reqNonEmpty},
		{name: "VerificationStatus", min: 1, max: 1, validate: reqEnum("verified", "unverified", "mismatch", "missing")},
	})
}

func validateCompletenessNode(n *xmlNode) error {
	return validateSequence(n, []xsdFieldRule{
		{name: "ExecutionCompleted", min: 1, max: 1, validate: reqBool},
		{name: "TelemetryPartial", min: 1, max: 1, validate: reqBool},
		{name: "AIAnalysisStatus", min: 1, max: 1, validate: reqNonEmpty},
		{name: "AttackDatasetStatus", min: 1, max: 1, validate: reqNonEmpty},
		{name: "RiskAssessmentStatus", min: 1, max: 1, validate: reqNonEmpty},
		{name: "EvidenceIntegrityVerified", min: 1, max: 1, validate: reqBool},
		{name: "Note", min: 0, max: -1},
	})
}

func validateExecutionsNode(n *xmlNode) error {
	return validateSequence(n, []xsdFieldRule{
		{name: "Execution", min: 0, max: -1, validate: func(c *xmlNode) error {
			return validateSequence(c, []xsdFieldRule{
				{name: "ExecutionID", min: 1, max: 1, validate: reqNonEmpty},
				{name: "RuntimeBackend", min: 1, max: 1, validate: reqNonEmpty},
				{name: "LifecycleState", min: 1, max: 1, validate: reqNonEmpty},
				{name: "IsolationVerified", min: 1, max: 1, validate: reqBool},
				{name: "TimedOut", min: 1, max: 1, validate: reqBool},
				{name: "StartedAt", min: 0, max: 1, validate: reqDateTime},
				{name: "FinishedAt", min: 0, max: 1, validate: reqDateTime},
				{name: "Limitations", min: 0, max: 1},
			})
		}},
	})
}

func validateFindingsNode(n *xmlNode) error {
	return validateSequence(n, []xsdFieldRule{
		{name: "Finding", min: 0, max: -1, validate: func(c *xmlNode) error {
			return validateSequence(c, []xsdFieldRule{
				{name: "FindingID", min: 1, max: 1, validate: reqNonEmpty},
				{name: "Category", min: 1, max: 1, validate: reqNonEmpty},
				{name: "Description", min: 1, max: 1, validate: reqNonEmpty},
				{name: "ObservationOrInterpretation", min: 1, max: 1, validate: reqEnum("observation", "interpretation")},
				{name: "SourceSubsystem", min: 1, max: 1, validate: reqNonEmpty},
				{name: "Confidence", min: 1, max: 1, validate: reqNonEmpty},
				{name: "Rationale", min: 1, max: 1, validate: reqNonEmpty},
				{name: "EvidenceRef", min: 1, max: -1, validate: reqNonEmpty},
				{name: "Limitations", min: 0, max: 1},
			})
		}},
	})
}

func validateTelemetrySummaryNode(n *xmlNode) error {
	return validateSequence(n, []xsdFieldRule{
		{name: "ProcessEventsCount", min: 1, max: 1, validate: reqNonNegInt},
		{name: "FileEventsCount", min: 1, max: 1, validate: reqNonNegInt},
		{name: "NetworkEventsCount", min: 1, max: 1, validate: reqNonNegInt},
		{name: "DNSObservationsCount", min: 1, max: 1, validate: reqNonNegInt},
		{name: "CorrelationsCount", min: 1, max: 1, validate: reqNonNegInt},
		{name: "BehavioralRecordsCount", min: 1, max: 1, validate: reqNonNegInt},
		{name: "CoverageNotes", min: 1, max: 1, validate: reqNonEmpty},
	})
}

func validateThreatIntelNode(n *xmlNode) error {
	return validateSequence(n, []xsdFieldRule{
		{name: "Match", min: 0, max: -1, validate: func(c *xmlNode) error {
			return validateSequence(c, []xsdFieldRule{
				{name: "RecordID", min: 1, max: 1, validate: reqNonEmpty},
				{name: "Indicator", min: 1, max: 1, validate: reqNonEmpty},
				{name: "IndicatorType", min: 1, max: 1, validate: reqNonEmpty},
				{name: "SourceID", min: 1, max: 1, validate: reqNonEmpty},
				{name: "Freshness", min: 1, max: 1, validate: reqNonEmpty},
				{name: "Classification", min: 1, max: 1, validate: reqNonEmpty},
				{name: "ContextualNote", min: 1, max: 1, validate: reqNonEmpty},
			})
		}},
	})
}

func validateAttackMappingsNode(n *xmlNode) error {
	return validateSequence(n, []xsdFieldRule{
		{name: "Mapping", min: 0, max: -1, validate: func(c *xmlNode) error {
			return validateSequence(c, []xsdFieldRule{
				{name: "MappingID", min: 1, max: 1, validate: reqNonEmpty},
				{name: "DatasetVersion", min: 1, max: 1, validate: reqNonEmpty},
				{name: "TechniqueID", min: 1, max: 1, validate: reqNonEmpty},
				{name: "TechniqueName", min: 1, max: 1, validate: reqNonEmpty},
				{name: "Classification", min: 1, max: 1, validate: reqEnum("observed", "inferred")},
				{name: "Confidence", min: 1, max: 1, validate: reqNonEmpty},
				{name: "Rationale", min: 1, max: 1, validate: reqNonEmpty},
				{name: "EvidenceRef", min: 1, max: -1, validate: reqNonEmpty},
			})
		}},
	})
}

func validateRiskNode(n *xmlNode) error {
	return validateSequence(n, []xsdFieldRule{
		{name: "AssessmentID", min: 1, max: 1, validate: reqNonEmpty},
		{name: "ModelVersion", min: 1, max: 1, validate: reqNonEmpty},
		{name: "Status", min: 1, max: 1, validate: reqNonEmpty},
		{name: "RiskCategory", min: 1, max: 1, validate: reqNonEmpty},
		{name: "Score", min: 0, max: 1},
		{name: "Confidence", min: 1, max: 1, validate: reqNonEmpty},
		{name: "Uncertainty", min: 1, max: 1, validate: reqNonEmpty},
		{name: "Explanation", min: 1, max: 1, validate: reqNonEmpty},
		{name: "VerdictDisclaimer", min: 1, max: 1, validate: reqNonEmpty},
		{name: "AssessedAt", min: 1, max: 1, validate: reqDateTime},
	})
}

func validateAINode(n *xmlNode) error {
	return validateSequence(n, []xsdFieldRule{
		{name: "AnalysisID", min: 1, max: 1, validate: reqNonEmpty},
		{name: "Backend", min: 1, max: 1, validate: reqNonEmpty},
		{name: "Model", min: 1, max: 1, validate: reqNonEmpty},
		{name: "PromptVersion", min: 1, max: 1, validate: reqNonEmpty},
		{name: "RetrievalVersion", min: 1, max: 1, validate: reqNonEmpty},
		{name: "Status", min: 1, max: 1, validate: reqNonEmpty},
		{name: "Summary", min: 1, max: 1, validate: reqNonEmpty},
		{name: "Uncertainty", min: 0, max: 1},
		{name: "Limitations", min: 0, max: 1},
	})
}

func validateProvenanceNode(n *xmlNode) error {
	return validateSequence(n, []xsdFieldRule{
		{name: "EvidenceItem", min: 1, max: -1, validate: func(c *xmlNode) error {
			return validateSequence(c, []xsdFieldRule{
				{name: "EvidenceID", min: 1, max: 1, validate: reqNonEmpty},
				{name: "Class", min: 1, max: 1, validate: reqEnum("raw", "derived")},
				{name: "Type", min: 1, max: 1, validate: reqNonEmpty},
				{name: "SHA256", min: 1, max: 1, validate: reqSHA256},
				{name: "VerificationStatus", min: 1, max: 1, validate: reqEnum("verified", "unverified", "mismatch", "missing")},
				{name: "ParentEvidenceID", min: 0, max: 1},
				{name: "AuthenticityNote", min: 1, max: 1, validate: reqNonEmpty},
			})
		}},
	})
}

func validateEvidenceGraphNode(n *xmlNode) error {
	return validateSequence(n, []xsdFieldRule{
		{name: "SchemaVersion", min: 1, max: 1, validate: reqNonEmpty},
		{name: "IntegrityStatus", min: 1, max: 1, validate: reqEnum("VALID", "CORRUPTED", "TAMPERED")},
		{name: "GraphDigest", min: 1, max: 1, validate: reqSHA256},
		{name: "NodeCount", min: 1, max: 1, validate: reqNonEmpty},
		{name: "EdgeCount", min: 1, max: 1, validate: reqNonEmpty},
		{name: "CorrelationFinding", min: 0, max: -1, validate: func(c *xmlNode) error {
			return validateSequence(c, []xsdFieldRule{
				{name: "FindingID", min: 1, max: 1, validate: reqNonEmpty},
				{name: "RuleID", min: 1, max: 1, validate: reqNonEmpty},
				{name: "RuleVersion", min: 1, max: 1, validate: reqNonEmpty},
				{name: "Strength", min: 1, max: 1, validate: reqNonEmpty},
				{name: "Explanation", min: 1, max: 1, validate: reqNonEmpty},
				{name: "Limitations", min: 1, max: 1, validate: reqNonEmpty},
			})
		}},
		{name: "Conflict", min: 0, max: -1, validate: func(c *xmlNode) error {
			return validateSequence(c, []xsdFieldRule{
				{name: "ConflictID", min: 1, max: 1, validate: reqNonEmpty},
				{name: "Status", min: 1, max: 1, validate: reqNonEmpty},
				{name: "Reason", min: 1, max: 1, validate: reqNonEmpty},
			})
		}},
	})
}
