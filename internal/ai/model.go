package ai

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	// SchemaVersion identifies Stage 10 validated AI analysis outputs and persisted records.
	SchemaVersion = "mantis.stage10.analysis/v1"
	// MaxFindings is the upper bound on structured findings per analysis output.
	MaxFindings = 32
	// MaxFindingTextLen bounds individual text fields in validated model outputs.
	MaxFindingTextLen = 4096
)

// AnalysisStatus represents the lifecycle and validation outcome of a Stage 10 analysis job.
type AnalysisStatus string

const (
	StatusCompleted        AnalysisStatus = "completed"
	StatusInvalid          AnalysisStatus = "invalid"
	StatusIncomplete       AnalysisStatus = "incomplete"
	StatusFailed           AnalysisStatus = "failed"
	StatusModelUnavailable AnalysisStatus = "model_unavailable"
	StatusCancelled        AnalysisStatus = "cancelled"
)

// FindingKind distinguishes direct factual observations from analytical interpretations.
type FindingKind string

const (
	KindObservation    FindingKind = "observation"
	KindInterpretation FindingKind = "interpretation"
)

// Finding is a single evidence-grounded analytical item in a Stage 10 output.
type Finding struct {
	FindingID              string      `json:"finding_id"`
	Title                  string      `json:"title"`
	Classification         FindingKind `json:"classification"`
	FactualSummary         string      `json:"factual_summary"`
	SupportingEvidenceRefs []string    `json:"supporting_evidence_refs"`
	CorrelatedEventRefs    []string    `json:"correlated_event_refs,omitempty"`
	IntelRefs              []string    `json:"intel_refs,omitempty"`
	ConfidenceExplanation  string      `json:"confidence_explanation,omitempty"`
	Limitations            []string    `json:"limitations,omitempty"`
	Uncertainty            string      `json:"uncertainty,omitempty"`
}

// ModelOutput is the strict JSON schema expected from the local inference backend.
type ModelOutput struct {
	SchemaVersion  string    `json:"schema_version"`
	Summary        string    `json:"summary"`
	Findings       []Finding `json:"findings"`
	EvidenceGaps   []string  `json:"evidence_gaps,omitempty"`
	Contradictions []string  `json:"contradictions,omitempty"`
	Limitations    []string  `json:"limitations,omitempty"`
	Uncertainty    string    `json:"uncertainty,omitempty"`
}

// RetrievedItem represents a single bounded, case-scoped item assembled by the RAG retriever.
type RetrievedItem struct {
	RefID            string    `json:"ref_id"`
	SourceEvidenceID string    `json:"source_evidence_id,omitempty"`
	CaseID           string    `json:"case_id"`
	ExecutionID      string    `json:"execution_id,omitempty"`
	SourceType       string    `json:"source_type"`
	EventType        string    `json:"event_type,omitempty"`
	Timestamp        time.Time `json:"timestamp"`
	ContentHash      string    `json:"content_hash"`
	Content          string    `json:"content"`
}

// RetrievalSummary records deterministic RAG retrieval bounds, exclusions, and valid references.
type RetrievalSummary struct {
	StrategyVersion string   `json:"strategy_version"`
	CaseID          string   `json:"case_id"`
	ExecutionID     string   `json:"execution_id,omitempty"`
	TotalCandidates int      `json:"total_candidates"`
	RetrievedCount  int      `json:"retrieved_count"`
	ExcludedCount   int      `json:"excluded_count"`
	Truncated       bool     `json:"truncated"`
	EstimatedTokens int      `json:"estimated_tokens"`
	ValidRefSet     []string `json:"valid_ref_set,omitempty"`
}

// AnalysisRecord is the persisted provenance and result record for a Stage 10 AI analysis run.
type AnalysisRecord struct {
	SchemaVersion     string            `json:"schema_version"`
	AnalysisID        string            `json:"analysis_id"`
	CaseID            string            `json:"case_id"`
	ExecutionID       string            `json:"execution_id,omitempty"`
	Status            AnalysisStatus    `json:"status"`
	Backend           string            `json:"backend"`
	Model             string            `json:"model"`
	ModelVersion      string            `json:"model_version,omitempty"`
	PromptVersion     string            `json:"prompt_version"`
	RetrievalVersion  string            `json:"retrieval_version"`
	InputEvidenceRefs []string          `json:"input_evidence_refs,omitempty"`
	InputHashes       map[string]string `json:"input_hashes,omitempty"`
	Retrieval         RetrievalSummary  `json:"retrieval"`
	PromptSHA256      string            `json:"prompt_sha256,omitempty"`
	Output            *ModelOutput      `json:"output,omitempty"`
	ValidationErrors  []string          `json:"validation_errors,omitempty"`
	DerivedEvidenceID string            `json:"derived_evidence_id,omitempty"`
	Error             string            `json:"error,omitempty"`
	CreatedAt         time.Time         `json:"created_at"`
	CompletedAt       time.Time         `json:"completed_at"`
	DeterministicNote string            `json:"deterministic_note"`
}

// StatusReport summarizes local AI backend readiness and configuration without triggering inference.
type StatusReport struct {
	SchemaVersion    string    `json:"schema_version"`
	Backend          string    `json:"backend"`
	Endpoint         string    `json:"endpoint"`
	Model            string    `json:"model"`
	ModelVersion     string    `json:"model_version,omitempty"`
	Available        bool      `json:"available"`
	ModelLoaded      bool      `json:"model_loaded"`
	Message          string    `json:"message"`
	OfflineMode      bool      `json:"offline_mode"`
	AllowNonLoopback bool      `json:"allow_non_loopback"`
	AIDir            string    `json:"ai_dir"`
	AnalysesCount    int       `json:"analyses_count"`
	CheckedAt        time.Time `json:"checked_at"`
}

// ValidateModelOutput strictly parses and validates raw model output against the Stage 10 schema
// and verifies that every cited reference exists in validRefs.
func ValidateModelOutput(raw string, validRefs map[string]struct{}, maxResponseBytes int) (*ModelOutput, []string, error) {
	if maxResponseBytes > 0 && len(raw) > maxResponseBytes {
		return nil, []string{fmt.Sprintf("model output size %d exceeds max_response_bytes %d", len(raw), maxResponseBytes)},
			errors.New("model output exceeds max_response_bytes")
	}

	cleaned := stripJSONFences(strings.TrimSpace(raw))
	if cleaned == "" {
		return nil, []string{"model output is empty"}, errors.New("empty model output")
	}

	dec := json.NewDecoder(bytes.NewBufferString(cleaned))
	dec.DisallowUnknownFields()

	var out ModelOutput
	if err := dec.Decode(&out); err != nil {
		msg := fmt.Sprintf("invalid JSON schema: %v", err)
		return nil, []string{msg}, fmt.Errorf("decode model output: %w", err)
	}
	if dec.More() {
		return nil, []string{"unexpected trailing tokens after JSON object"}, errors.New("trailing JSON tokens")
	}

	var errs []string
	if out.SchemaVersion != "" && out.SchemaVersion != SchemaVersion {
		errs = append(errs, fmt.Sprintf("unexpected schema_version %q (expected %q)", out.SchemaVersion, SchemaVersion))
	}
	if out.SchemaVersion == "" {
		out.SchemaVersion = SchemaVersion
	}

	if strings.TrimSpace(out.Summary) == "" {
		errs = append(errs, "summary must not be empty")
	} else if len(out.Summary) > MaxFindingTextLen {
		errs = append(errs, fmt.Sprintf("summary exceeds %d bytes", MaxFindingTextLen))
	}

	if len(out.Findings) > MaxFindings {
		errs = append(errs, fmt.Sprintf("findings count %d exceeds max %d", len(out.Findings), MaxFindings))
	}

	for i, f := range out.Findings {
		prefix := fmt.Sprintf("findings[%d]", i)
		if strings.TrimSpace(f.FindingID) == "" {
			errs = append(errs, prefix+".finding_id must not be empty")
		}
		if strings.TrimSpace(f.Title) == "" || len(f.Title) > 256 {
			errs = append(errs, prefix+".title must be 1..256 chars")
		}
		if f.Classification != KindObservation && f.Classification != KindInterpretation {
			errs = append(errs, fmt.Sprintf("%s.classification %q must be observation or interpretation", prefix, f.Classification))
		}
		if strings.TrimSpace(f.FactualSummary) == "" || len(f.FactualSummary) > MaxFindingTextLen {
			errs = append(errs, fmt.Sprintf("%s.factual_summary must be 1..%d chars", prefix, MaxFindingTextLen))
		}
		if len(f.SupportingEvidenceRefs) == 0 {
			errs = append(errs, prefix+".supporting_evidence_refs must cite at least one retrieved reference")
		}
		for _, ref := range f.SupportingEvidenceRefs {
			if _, ok := validRefs[ref]; !ok {
				errs = append(errs, fmt.Sprintf("%s.supporting_evidence_refs cites unknown/unretrieved reference %q", prefix, ref))
			}
		}
		for _, ref := range f.CorrelatedEventRefs {
			if _, ok := validRefs[ref]; !ok {
				errs = append(errs, fmt.Sprintf("%s.correlated_event_refs cites unknown/unretrieved reference %q", prefix, ref))
			}
		}
		for _, ref := range f.IntelRefs {
			if _, ok := validRefs[ref]; !ok {
				errs = append(errs, fmt.Sprintf("%s.intel_refs cites unknown/unretrieved reference %q", prefix, ref))
			}
		}
	}

	if len(errs) > 0 {
		return &out, errs, fmt.Errorf("model output failed %d validation check(s)", len(errs))
	}
	return &out, nil, nil
}

func stripJSONFences(s string) string {
	if strings.HasPrefix(s, "```") {
		if idx := strings.IndexByte(s, '\n'); idx >= 0 {
			s = s[idx+1:]
		}
		if end := strings.LastIndex(s, "```"); end >= 0 {
			s = s[:end]
		}
	}
	return strings.TrimSpace(s)
}
