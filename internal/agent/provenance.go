package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/GAURAVVV30/Mantis/internal/rag"
)

// TrustClass explicitly separates observed evidence, untrusted retrieved intel, and advisory model output.
type TrustClass string

const (
	TrustObservedEvidence        TrustClass = "observed_evidence"
	TrustUntrustedRetrievedIntel TrustClass = "untrusted_retrieved_intel"
	TrustModelAdvisory           TrustClass = "model_advisory"
)

// SupportStatus classifies deterministic claim-to-evidence grounding.
type SupportStatus string

const (
	SupportSupported          SupportStatus = "SUPPORTED"
	SupportPartiallySupported SupportStatus = "PARTIALLY_SUPPORTED"
	SupportUnsupported        SupportStatus = "UNSUPPORTED"
	SupportContradicted       SupportStatus = "CONTRADICTED"
	SupportAbstained          SupportStatus = "ABSTAINED"
)

// ProvenanceValidationStatus classifies deterministic provenance/citation verification.
type ProvenanceValidationStatus string

const (
	ProvenanceValid              ProvenanceValidationStatus = "PROVENANCE_VALID"
	ProvenanceMissing            ProvenanceValidationStatus = "PROVENANCE_MISSING"
	ProvenanceRejectedUnknown    ProvenanceValidationStatus = "PROVENANCE_REJECTED_UNKNOWN"
	ProvenanceRejectedDigest     ProvenanceValidationStatus = "PROVENANCE_REJECTED_DIGEST_MISMATCH"
	ProvenanceRejectedCrossCase  ProvenanceValidationStatus = "PROVENANCE_REJECTED_CROSS_CASE"
	ProvenanceRejectedStale      ProvenanceValidationStatus = "PROVENANCE_REJECTED_STALE"
	ProvenanceRejectedFabricated ProvenanceValidationStatus = "PROVENANCE_REJECTED_FABRICATED"
)

// EvidenceProvenance captures traceable, non-fabricated provenance for a retrieved RAG record.
type EvidenceProvenance struct {
	EvidenceID          string                     `json:"evidence_id"`
	RetrievedRecordID   string                     `json:"retrieved_record_id"`
	SourceID            string                     `json:"source_id"`
	SourceType          string                     `json:"source_type"`
	SourceTimestamp     *time.Time                 `json:"source_timestamp,omitempty"`
	RetrievalTimestamp  time.Time                  `json:"retrieval_timestamp"`
	RetrievalScore      float64                    `json:"retrieval_score"`
	RetrievalRank       int                        `json:"retrieval_rank"`
	ChunkID             string                     `json:"chunk_id"`
	ContentDigest       string                     `json:"content_digest"`
	TrustClassification TrustClass                 `json:"trust_classification"`
	ScopeCaseID         string                     `json:"scope_case_id,omitempty"` // empty = shared global intel; non-empty = case-private
	AnalysisRunID       string                     `json:"analysis_run_id"`
	ModelIdentity       string                     `json:"model_identity,omitempty"`
	ModelDigest         string                     `json:"model_digest,omitempty"`
	ValidationStatus    ProvenanceValidationStatus `json:"validation_status"`
	DelimitedContent    string                     `json:"-"` // Never serialized into untrusted summaries unredacted
}

// ClaimInput represents a candidate claim produced during advisory reasoning.
type ClaimInput struct {
	ClaimID     string   `json:"claim_id"`
	ClaimText   string   `json:"claim_text"`
	ClaimType   string   `json:"claim_type"` // direct_evidence, inferred_analysis, model_hypothesis
	EvidenceIDs []string `json:"evidence_ids"`
	Contradict  bool     `json:"contradicted,omitempty"`
	Abstained   bool     `json:"abstained,omitempty"`
}

// ClaimEvidenceMapping binds a claim to deterministically verified supporting provenance.
type ClaimEvidenceMapping struct {
	ClaimID           string                     `json:"claim_id"`
	ClaimText         string                     `json:"claim_text"`
	ClaimType         string                     `json:"claim_type"`
	SupportStatus     SupportStatus              `json:"support_status"`
	EvidenceIDs       []string                   `json:"evidence_ids,omitempty"`
	SourceIDs         []string                   `json:"source_ids,omitempty"`
	UniqueSourceCount int                        `json:"unique_source_count"`
	ValidationStatus  ProvenanceValidationStatus `json:"validation_status"`
	Note              string                     `json:"note,omitempty"`
}

// CaseScopedRetriever abstracts RAG retrieval with explicit case-isolation context.
type CaseScopedRetriever interface {
	RetrieveForCase(ctx context.Context, caseID, analysisRunID, query string, topK int) ([]EvidenceProvenance, error)
}

// RAGEngineRetriever adapts the existing Stage 24/32 *rag.Engine without duplicating retrieval logic.
type RAGEngineRetriever struct {
	Engine *rag.Engine
	Now    func() time.Time
}

// RetrieveForCase queries the local rag.Engine and builds traceable EvidenceProvenance records.
func (r *RAGEngineRetriever) RetrieveForCase(ctx context.Context, caseID, analysisRunID, query string, topK int) ([]EvidenceProvenance, error) {
	if r == nil || r.Engine == nil {
		return nil, fmt.Errorf("rag engine not configured")
	}
	if strings.TrimSpace(query) == "" {
		return nil, nil
	}
	now := time.Now().UTC()
	if r.Now != nil {
		now = r.Now().UTC()
	}
	hits, err := r.Engine.HybridSearch(ctx, query, rag.SearchOptions{
		TopK:           topK,
		ExcludeRevoked: true,
		ExcludeExpired: true,
	})
	if err != nil {
		return nil, err
	}
	out := make([]EvidenceProvenance, 0, len(hits))
	for idx, h := range hits {
		sum := sha256.Sum256([]byte(h.DelimitedText))
		evID := fmt.Sprintf("rag-ev-%s-%d", analysisRunID, idx+1)
		out = append(out, EvidenceProvenance{
			EvidenceID:          evID,
			RetrievedRecordID:   h.RecordID,
			SourceID:            h.SourceName,
			SourceType:          h.RecordType,
			RetrievalTimestamp:  now,
			RetrievalScore:      h.Score,
			RetrievalRank:       idx + 1,
			ChunkID:             h.ChunkID,
			ContentDigest:       hex.EncodeToString(sum[:]),
			TrustClassification: TrustUntrustedRetrievedIntel,
			AnalysisRunID:       analysisRunID,
			ValidationStatus:    ProvenanceValid,
			DelimitedContent:    h.DelimitedText,
		})
	}
	return out, nil
}

// ValidateProvenanceRecord deterministically checks digest, case isolation, run scoping, and freshness.
func ValidateProvenanceRecord(p EvidenceProvenance, expectedRunID, expectedCaseID string, maxAge time.Duration, now time.Time) ProvenanceValidationStatus {
	if strings.TrimSpace(p.EvidenceID) == "" || strings.TrimSpace(p.RetrievedRecordID) == "" || strings.TrimSpace(p.SourceID) == "" {
		return ProvenanceMissing
	}
	if strings.TrimSpace(p.ContentDigest) == "" {
		return ProvenanceMissing
	}
	if expectedRunID != "" && p.AnalysisRunID != expectedRunID {
		return ProvenanceRejectedUnknown
	}
	if p.ScopeCaseID != "" && p.ScopeCaseID != expectedCaseID {
		return ProvenanceRejectedCrossCase
	}
	if p.DelimitedContent != "" {
		sum := sha256.Sum256([]byte(p.DelimitedContent))
		if !strings.EqualFold(hex.EncodeToString(sum[:]), p.ContentDigest) {
			return ProvenanceRejectedDigest
		}
	}
	if maxAge > 0 && !p.RetrievalTimestamp.IsZero() && now.Sub(p.RetrievalTimestamp) > maxAge {
		return ProvenanceRejectedStale
	}
	return ProvenanceValid
}

// ValidateClaimMappings deterministically verifies all citations against retrieved provenance.
// The LLM is never trusted to validate its own citations.
func ValidateClaimMappings(claims []ClaimInput, retrieved []EvidenceProvenance, expectedRunID, expectedCaseID string, now time.Time) ([]ClaimEvidenceMapping, error) {
	byEvID := make(map[string]EvidenceProvenance, len(retrieved))
	byRecID := make(map[string]EvidenceProvenance, len(retrieved))
	for _, p := range retrieved {
		st := ValidateProvenanceRecord(p, expectedRunID, expectedCaseID, 24*time.Hour, now)
		if st != ProvenanceValid {
			return nil, fmt.Errorf("provenance validation failed for %q: %s", p.EvidenceID, st)
		}
		byEvID[p.EvidenceID] = p
		byRecID[p.RetrievedRecordID] = p
	}

	out := make([]ClaimEvidenceMapping, 0, len(claims))
	for _, c := range claims {
		if !utf8.ValidString(c.ClaimText) {
			return nil, fmt.Errorf("invalid UTF-8 in claim %q", c.ClaimID)
		}
		if c.Abstained {
			out = append(out, ClaimEvidenceMapping{
				ClaimID:          c.ClaimID,
				ClaimText:        c.ClaimText,
				ClaimType:        "inferred_analysis",
				SupportStatus:    SupportAbstained,
				ValidationStatus: ProvenanceValid,
				Note:             "Explicitly abstained due to insufficient evidence",
			})
			continue
		}
		if len(c.EvidenceIDs) == 0 {
			out = append(out, ClaimEvidenceMapping{
				ClaimID:          c.ClaimID,
				ClaimText:        c.ClaimText,
				ClaimType:        "unsupported",
				SupportStatus:    SupportUnsupported,
				ValidationStatus: ProvenanceMissing,
				Note:             "No supporting evidence IDs provided",
			})
			continue
		}

		uniqueSources := make(map[string]bool)
		uniqueRecords := make(map[string]bool)
		var validEvIDs, sourceIDs []string
		for _, ref := range c.EvidenceIDs {
			p, ok := byEvID[ref]
			if !ok {
				p, ok = byRecID[ref]
			}
			if !ok {
				return nil, fmt.Errorf("PROVENANCE_REJECTED_FABRICATED: citation %q absent from retrieval context", ref)
			}
			validEvIDs = append(validEvIDs, p.EvidenceID)
			if !uniqueSources[p.SourceID] {
				uniqueSources[p.SourceID] = true
				sourceIDs = append(sourceIDs, p.SourceID)
			}
			uniqueRecords[p.RetrievedRecordID] = true
		}

		status := SupportSupported
		if c.Contradict {
			status = SupportContradicted
		} else if c.ClaimType == "model_hypothesis" || len(uniqueRecords) == 0 {
			status = SupportPartiallySupported
		}
		claimType := c.ClaimType
		if claimType == "" {
			claimType = "inferred_analysis"
		}
		out = append(out, ClaimEvidenceMapping{
			ClaimID:           c.ClaimID,
			ClaimText:         c.ClaimText,
			ClaimType:         claimType,
			SupportStatus:     status,
			EvidenceIDs:       validEvIDs,
			SourceIDs:         sourceIDs,
			UniqueSourceCount: len(uniqueSources),
			ValidationStatus:  ProvenanceValid,
		})
	}
	return out, nil
}
