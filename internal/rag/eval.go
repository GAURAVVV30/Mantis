package rag

import (
	"context"
	"math"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/intelacq"
)

// EvalCase defines a labeled RAG evaluation query with expected document IDs and answerability.
type EvalCase struct {
	ID                string   `json:"id"`
	Category          string   `json:"category"` // exact_hash, ioc, attack, family, unanswerable, expired_revoked
	Query             string   `json:"query"`
	ExpectedRecordIDs []string `json:"expected_record_ids"`
	ExpectedSource    string   `json:"expected_source,omitempty"`
	Answerable        bool     `json:"answerable"`
}

// EvalMetrics holds standard IR metrics for a specific cutoff K.
type EvalMetrics struct {
	K                     int     `json:"k"`
	PrecisionAtK          float64 `json:"precision_at_k"`
	RecallAtK             float64 `json:"recall_at_k"`
	MRR                   float64 `json:"mrr"`
	NDCGAtK               float64 `json:"ndcg_at_k"`
	HitRateAtK            float64 `json:"hit_rate_at_k"`
	ExactMatchAccuracy    float64 `json:"exact_match_accuracy"`
	NoAnswerRejectionRate float64 `json:"no_answer_rejection_rate"`
	CitationCorrectness   float64 `json:"citation_correctness"`
}

// EvalReport aggregates evaluation results across multiple K cutoffs.
type EvalReport struct {
	BackendName string        `json:"backend_name"`
	DatasetSize int           `json:"dataset_size"`
	QueryCount  int           `json:"query_count"`
	Metrics     []EvalMetrics `json:"metrics"`
	EvaluatedAt time.Time     `json:"evaluated_at"`
}

// Evaluate computes Precision@K, Recall@K, MRR, nDCG@K, HitRate@K, ExactMatch, and NoAnswerRejection.
func Evaluate(ctx context.Context, eng *Engine, cases []EvalCase, ks []int) (EvalReport, error) {
	rep := EvalReport{
		BackendName: eng.embedder.Name(),
		DatasetSize: len(eng.chunks),
		QueryCount:  len(cases),
		EvaluatedAt: time.Now().UTC(),
	}

	for _, k := range ks {
		var sumPrec, sumRec, sumMRR, sumNDCG, sumHit float64
		var ansCount, exactTotal, exactHit, unansTotal, unansRejected, citTotal, citOK int

		for _, tc := range cases {
			hits, err := eng.HybridSearch(ctx, tc.Query, SearchOptions{
				TopK:           k,
				ExcludeRevoked: true,
				ExcludeExpired: true,
			})
			if err != nil {
				return rep, err
			}

			if !tc.Answerable {
				unansTotal++
				if len(hits) == 0 {
					unansRejected++
				} else {
					// If top hit is not in expected (which is empty) and score is low, count only true empty or non-exact
					rel := false
					for _, h := range hits {
						if h.MatchMode == "exact" {
							rel = true
						}
					}
					if !rel && hits[0].Score < 0.02 {
						unansRejected++
					}
				}
				continue
			}

			ansCount++
			expected := make(map[string]bool, len(tc.ExpectedRecordIDs))
			for _, id := range tc.ExpectedRecordIDs {
				expected[id] = true
			}

			relInTopK := 0
			firstRank := 0
			dcg := 0.0
			for idx, h := range hits {
				citTotal++
				if h.Citation != "" && h.RecordID != "" {
					citOK++
				}
				if expected[h.RecordID] {
					relInTopK++
					if firstRank == 0 {
						firstRank = idx + 1
					}
					dcg += 1.0 / math.Log2(float64(idx+2))
				}
			}

			if len(hits) > 0 {
				sumPrec += float64(relInTopK) / float64(k)
			}
			if len(expected) > 0 {
				sumRec += float64(relInTopK) / float64(len(expected))
			}
			if firstRank > 0 {
				sumMRR += 1.0 / float64(firstRank)
				sumHit += 1.0
			}
			idcg := 0.0
			maxRel := len(expected)
			if maxRel > k {
				maxRel = k
			}
			for i := 0; i < maxRel; i++ {
				idcg += 1.0 / math.Log2(float64(i+2))
			}
			if idcg > 0 {
				sumNDCG += dcg / idcg
			}
			if tc.Category == "exact_hash" || tc.Category == "ioc" {
				exactTotal++
				if len(hits) > 0 && expected[hits[0].RecordID] {
					exactHit++
				}
			}
		}

		m := EvalMetrics{K: k}
		if ansCount > 0 {
			m.PrecisionAtK = sumPrec / float64(ansCount)
			m.RecallAtK = sumRec / float64(ansCount)
			m.MRR = sumMRR / float64(ansCount)
			m.NDCGAtK = sumNDCG / float64(ansCount)
			m.HitRateAtK = sumHit / float64(ansCount)
		}
		if exactTotal > 0 {
			m.ExactMatchAccuracy = float64(exactHit) / float64(exactTotal)
		}
		if unansTotal > 0 {
			m.NoAnswerRejectionRate = float64(unansRejected) / float64(unansTotal)
		}
		if citTotal > 0 {
			m.CitationCorrectness = float64(citOK) / float64(citTotal)
		}
		rep.Metrics = append(rep.Metrics, m)
	}
	return rep, nil
}

// DefaultEvalFixture returns a reproducible labeled evaluation dataset and queries.
func DefaultEvalFixture(now time.Time) ([]intelacq.NormalizedKnowledgeRecord, []EvalCase) {
	expired := now.Add(-48 * time.Hour)
	recs := []intelacq.NormalizedKnowledgeRecord{
		{
			RecordID: "mitre:attack-pattern--t1055", RecordType: "stix_attack-pattern",
			Title: "Process Injection", Description: "Adversaries inject code into processes to evade defenses (T1055).",
			ExactKeys:  []string{"T1055"},
			Provenance: intelacq.ProvenanceMetadata{SourceName: intelacq.SourceMITRECTI, SourceObjectID: "T1055", RetrievalTime: now},
		},
		{
			RecordID: "mb:deadbeef01", RecordType: "malwarebazaar_metadata",
			Title: "MalwareBazaar deadbeef01 (AgentTesla)", Description: "Keylogger and credential stealer family AgentTesla.",
			ExactKeys: []string{"deadbeef01"}, Family: "AgentTesla",
			Provenance: intelacq.ProvenanceMetadata{SourceName: intelacq.SourceMalwareBazaar, SourceObjectID: "deadbeef01", RetrievalTime: now},
		},
		{
			RecordID: "tf:c2.invalid", RecordType: "threatfox_ioc",
			Title: "ThreatFox c2.invalid (Emotet)", Description: "Command and control domain associated with Emotet.",
			ExactKeys: []string{"c2.invalid"}, Family: "Emotet",
			Provenance: intelacq.ProvenanceMetadata{SourceName: intelacq.SourceThreatFox, SourceObjectID: "tf-1", RetrievalTime: now},
		},
		{
			RecordID: "tf:expired.invalid", RecordType: "threatfox_ioc",
			Title: "Expired IOC", Description: "Expired indicator",
			ExactKeys:  []string{"expired.invalid"},
			Provenance: intelacq.ProvenanceMetadata{SourceName: intelacq.SourceThreatFox, SourceObjectID: "tf-exp", RetrievalTime: now, ExpiresAt: &expired},
		},
	}
	cases := []EvalCase{
		{ID: "q1", Category: "exact_hash", Query: "deadbeef01", ExpectedRecordIDs: []string{"mb:deadbeef01"}, Answerable: true},
		{ID: "q2", Category: "ioc", Query: "c2.invalid", ExpectedRecordIDs: []string{"tf:c2.invalid"}, Answerable: true},
		{ID: "q3", Category: "attack", Query: "T1055 process injection", ExpectedRecordIDs: []string{"mitre:attack-pattern--t1055"}, Answerable: true},
		{ID: "q4", Category: "family", Query: "AgentTesla credential stealer", ExpectedRecordIDs: []string{"mb:deadbeef01"}, Answerable: true},
		{ID: "q5", Category: "expired_revoked", Query: "expired.invalid", ExpectedRecordIDs: nil, Answerable: false},
		{ID: "q6", Category: "unanswerable", Query: "zzzxxyy_nonexistent_quantum_telemetry_xyz", ExpectedRecordIDs: nil, Answerable: false},
	}
	return recs, cases
}
