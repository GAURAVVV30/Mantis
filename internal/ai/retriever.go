package ai

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/correlation"
	"github.com/GAURAVVV30/Mantis/internal/evidence"
	"github.com/GAURAVVV30/Mantis/internal/execution"
	"github.com/GAURAVVV30/Mantis/internal/intel"
	"github.com/GAURAVVV30/Mantis/internal/interfaces"
)

// RetrieveFilter scopes and bounds deterministic RAG retrieval to a single case.
type RetrieveFilter struct {
	CaseID      string
	ExecutionID string
	EventTypes  []string
	Sources     []string
	Since       *time.Time
	Until       *time.Time
}

// Retriever performs case-scoped, explainable retrieval across MANTIS forensic stores.
type Retriever struct {
	cfg        config.Config
	evRepo     evidence.Repository
	intelStore *intel.Store
}

// NewRetriever constructs a bounded, case-scoped RAG retriever.
func NewRetriever(cfg config.Config, evRepo evidence.Repository, intelStore *intel.Store) *Retriever {
	return &Retriever{
		cfg:        cfg,
		evRepo:     evRepo,
		intelStore: intelStore,
	}
}

// Retrieve collects, filters, deduplicates, and bounds case-scoped forensic items deterministically.
func (r *Retriever) Retrieve(ctx context.Context, filter RetrieveFilter) ([]RetrievedItem, RetrievalSummary, map[string]struct{}, error) {
	if err := ctx.Err(); err != nil {
		return nil, RetrievalSummary{}, nil, err
	}
	caseID := strings.TrimSpace(filter.CaseID)
	if caseID == "" {
		return nil, RetrievalSummary{}, nil, errors.New("case_id must not be empty")
	}
	if strings.ContainsAny(caseID, "/\\") || strings.Contains(caseID, "..") {
		return nil, RetrievalSummary{}, nil, fmt.Errorf("invalid case_id %q", caseID)
	}
	execID := strings.TrimSpace(filter.ExecutionID)
	if execID != "" && (strings.ContainsAny(execID, "/\\") || strings.Contains(execID, "..")) {
		return nil, RetrievalSummary{}, nil, fmt.Errorf("invalid execution_id %q", execID)
	}

	candidates := make([]RetrievedItem, 0)
	seen := make(map[string]struct{})
	addCandidate := func(item RetrievedItem) {
		if item.CaseID != caseID {
			return // strict case isolation
		}
		if item.RefID == "" {
			return
		}
		if _, dup := seen[item.RefID]; dup {
			return
		}
		seen[item.RefID] = struct{}{}
		if len(item.Content) > r.cfg.AI.MaxEvidenceItemBytes {
			item.Content = item.Content[:r.cfg.AI.MaxEvidenceItemBytes]
		}
		sum := sha256.Sum256([]byte(item.Content))
		item.ContentHash = hex.EncodeToString(sum[:])
		candidates = append(candidates, item)
	}

	// 1. Stage 3 Evidence Records (metadata only, strictly case-scoped)
	if r.evRepo != nil {
		recs, err := r.evRepo.ListByCase(ctx, interfaces.CaseID(caseID))
		if err != nil {
			return nil, RetrievalSummary{}, nil, fmt.Errorf("list case evidence: %w", err)
		}
		for _, rec := range recs {
			content, _ := json.Marshal(map[string]any{
				"evidence_id":  rec.ID,
				"class":        rec.Class,
				"type":         rec.Type,
				"filename":     rec.OriginalFilename,
				"sha256":       rec.SHA256,
				"size_bytes":   rec.SizeBytes,
				"source":       rec.Source,
				"state":        rec.State,
				"verification": rec.VerificationStatus,
			})
			addCandidate(RetrievedItem{
				RefID:            string(rec.ID),
				SourceEvidenceID: string(rec.ID),
				CaseID:           string(rec.CaseID),
				SourceType:       "evidence_record",
				EventType:        rec.Type,
				Timestamp:        rec.AcquiredAt.UTC(),
				Content:          string(content),
			})
		}
	}

	// 2. Stage 6 Execution Jobs (case-scoped)
	execIDs := r.discoverCaseExecutions(caseID, execID, addCandidate)

	// 3. Stage 8 Correlation & Normalization artifacts (strictly case-scoped)
	var indicators []string
	for _, eid := range execIDs {
		evIndicators := r.loadStage8Artifacts(caseID, eid, addCandidate)
		indicators = append(indicators, evIndicators...)
	}

	// 4. Stage 9 Local Threat Intel matches for observed indicators
	if r.intelStore != nil {
		seenInd := make(map[string]struct{})
		for _, ind := range indicators {
			if _, ok := seenInd[ind]; ok {
				continue
			}
			seenInd[ind] = struct{}{}
			lookup, err := r.intelStore.Lookup(ctx, "", ind)
			if err != nil || !lookup.Matched {
				continue
			}
			for _, m := range lookup.Matches {
				content, _ := json.Marshal(map[string]any{
					"record_id":      m.Record.RecordID,
					"indicator":      lookup.NormalizedValue,
					"indicator_type": lookup.IndicatorType,
					"source_id":      m.Record.SourceID,
					"source_trust":   m.Record.SourceTrust,
					"classification": m.Record.Classification,
					"confidence":     m.Record.Confidence,
					"freshness":      m.Freshness,
					"note":           "contextual intelligence only; not proof of maliciousness",
				})
				addCandidate(RetrievedItem{
					RefID:      m.Record.RecordID,
					CaseID:     caseID,
					SourceType: "threat_intel",
					EventType:  string(lookup.IndicatorType),
					Timestamp:  m.Record.UpdatedAt.UTC(),
					Content:    string(content),
				})
			}
		}
	}

	// Apply filters
	filtered := applyRetrieveFilters(candidates, filter)

	// Deterministic priority sort: behavioral_record -> correlation -> threat_intel -> normalized_event -> evidence_record -> execution_job
	sort.Slice(filtered, func(i, j int) bool {
		pi := sourcePriority(filtered[i].SourceType)
		pj := sourcePriority(filtered[j].SourceType)
		if pi != pj {
			return pi < pj
		}
		if !filtered[i].Timestamp.Equal(filtered[j].Timestamp) {
			return filtered[i].Timestamp.Before(filtered[j].Timestamp)
		}
		return filtered[i].RefID < filtered[j].RefID
	})

	totalCandidates := len(filtered)
	selected := make([]RetrievedItem, 0, len(filtered))
	estTokens := 0
	truncated := false
	for _, item := range filtered {
		itemTokens := (len(item.Content) + 3) / 4
		if len(selected) >= r.cfg.AI.MaxRetrievedItems || estTokens+itemTokens > r.cfg.AI.MaxContextTokens {
			truncated = true
			break
		}
		selected = append(selected, item)
		estTokens += itemTokens
	}

	validRefs := make(map[string]struct{}, len(selected)*2)
	validList := make([]string, 0, len(selected)*2)
	addRef := func(ref string) {
		if ref == "" {
			return
		}
		if _, ok := validRefs[ref]; !ok {
			validRefs[ref] = struct{}{}
			validList = append(validList, ref)
		}
	}
	for _, item := range selected {
		addRef(item.RefID)
		addRef(item.SourceEvidenceID)
	}
	sort.Strings(validList)

	summary := RetrievalSummary{
		StrategyVersion: r.cfg.AI.RetrievalVersion,
		CaseID:          caseID,
		ExecutionID:     execID,
		TotalCandidates: totalCandidates,
		RetrievedCount:  len(selected),
		ExcludedCount:   totalCandidates - len(selected),
		Truncated:       truncated,
		EstimatedTokens: estTokens,
		ValidRefSet:     validList,
	}
	return selected, summary, validRefs, nil
}

func (r *Retriever) discoverCaseExecutions(caseID, targetExecID string, add func(RetrievedItem)) []string {
	execDir := strings.TrimSpace(r.cfg.Storage.ExecutionDir)
	if execDir == "" {
		return nil
	}
	var jobFiles []string
	if targetExecID != "" {
		jobFiles = []string{filepath.Join(execDir, "jobs", targetExecID, "job.json")}
	} else {
		matches, _ := filepath.Glob(filepath.Join(execDir, "jobs", "*", "job.json"))
		jobFiles = matches
	}

	var execIDs []string
	for _, p := range jobFiles {
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var job execution.Job
		if err := json.Unmarshal(raw, &job); err != nil {
			continue
		}
		if string(job.CaseID) != caseID {
			continue
		}
		execIDs = append(execIDs, string(job.ExecutionID))
		content, _ := json.Marshal(map[string]any{
			"execution_id":       job.ExecutionID,
			"source_evidence_id": job.SourceEvidenceID,
			"state":              job.State,
			"error":              job.Error,
		})
		add(RetrievedItem{
			RefID:            string(job.ExecutionID),
			SourceEvidenceID: string(job.SourceEvidenceID),
			CaseID:           string(job.CaseID),
			ExecutionID:      string(job.ExecutionID),
			SourceType:       "execution_job",
			EventType:        string(job.State),
			Timestamp:        job.UpdatedAt.UTC(),
			Content:          string(content),
		})
	}
	if targetExecID != "" && len(execIDs) == 0 {
		// Allow Stage 8 directory lookup if execution job file is absent in synthetic test setups,
		// while still strictly verifying CaseID inside each Stage 8 record.
		execIDs = append(execIDs, targetExecID)
	}
	sort.Strings(execIDs)
	return execIDs
}

func (r *Retriever) loadStage8Artifacts(caseID, execID string, add func(RetrievedItem)) []string {
	procDir := strings.TrimSpace(r.cfg.Storage.ProcessingDir)
	if procDir == "" || execID == "" {
		return nil
	}
	base := filepath.Join(procDir, "executions", execID)
	var indicators []string

	if raw, err := os.ReadFile(filepath.Join(base, "behavioral-records.json")); err == nil {
		var records []correlation.BehavioralRecord
		if json.Unmarshal(raw, &records) == nil {
			for _, b := range records {
				if string(b.CaseID) != caseID {
					continue
				}
				content, _ := json.Marshal(b)
				var srcEv string
				if len(b.SourceEvidenceIDs) > 0 {
					srcEv = string(b.SourceEvidenceIDs[0])
				}
				add(RetrievedItem{
					RefID:            b.RecordID,
					SourceEvidenceID: srcEv,
					CaseID:           string(b.CaseID),
					ExecutionID:      string(b.ExecutionID),
					SourceType:       "behavioral_record",
					EventType:        strings.Join(b.RuleIDs, ","),
					Content:          string(content),
				})
			}
		}
	}

	if raw, err := os.ReadFile(filepath.Join(base, "correlations.json")); err == nil {
		var corrs []correlation.Correlation
		if json.Unmarshal(raw, &corrs) == nil {
			for _, c := range corrs {
				if string(c.CaseID) != caseID {
					continue
				}
				content, _ := json.Marshal(c)
				var srcEv string
				if len(c.SourceEvidenceIDs) > 0 {
					srcEv = string(c.SourceEvidenceIDs[0])
				}
				add(RetrievedItem{
					RefID:            c.CorrelationID,
					SourceEvidenceID: srcEv,
					CaseID:           string(c.CaseID),
					ExecutionID:      string(c.ExecutionID),
					SourceType:       "correlation",
					EventType:        c.RuleID,
					Timestamp:        c.WindowStart.UTC(),
					Content:          string(content),
				})
			}
		}
	}

	if raw, err := os.ReadFile(filepath.Join(base, "normalized-events.json")); err == nil {
		var events []correlation.NormalizedEvent
		if json.Unmarshal(raw, &events) == nil {
			for _, ev := range events {
				if string(ev.CaseID) != caseID {
					continue
				}
				if ev.DNSQuery != "" {
					indicators = append(indicators, ev.DNSQuery)
				}
				if ev.NetworkEndpoint != "" {
					indicators = append(indicators, ev.NetworkEndpoint)
				}
				if ev.FileRef != "" {
					indicators = append(indicators, ev.FileRef)
				}
				content, _ := json.Marshal(ev)
				add(RetrievedItem{
					RefID:            ev.NormalizedID,
					SourceEvidenceID: string(ev.SourceEvidenceID),
					CaseID:           string(ev.CaseID),
					ExecutionID:      string(ev.ExecutionID),
					SourceType:       "normalized_event",
					EventType:        string(ev.Category),
					Timestamp:        ev.NormalizedTimestamp.UTC(),
					Content:          string(content),
				})
			}
		}
	}
	return indicators
}

func applyRetrieveFilters(items []RetrievedItem, f RetrieveFilter) []RetrievedItem {
	eventSet := toLowerSet(f.EventTypes)
	sourceSet := toLowerSet(f.Sources)

	out := make([]RetrievedItem, 0, len(items))
	for _, it := range items {
		if len(eventSet) > 0 {
			if _, ok := eventSet[strings.ToLower(it.EventType)]; !ok {
				continue
			}
		}
		if len(sourceSet) > 0 {
			if _, ok := sourceSet[strings.ToLower(it.SourceType)]; !ok {
				continue
			}
		}
		if f.Since != nil && !it.Timestamp.IsZero() && it.Timestamp.Before(f.Since.UTC()) {
			continue
		}
		if f.Until != nil && !it.Timestamp.IsZero() && it.Timestamp.After(f.Until.UTC()) {
			continue
		}
		out = append(out, it)
	}
	return out
}

func toLowerSet(in []string) map[string]struct{} {
	if len(in) == 0 {
		return nil
	}
	m := make(map[string]struct{}, len(in))
	for _, s := range in {
		t := strings.ToLower(strings.TrimSpace(s))
		if t != "" {
			m[t] = struct{}{}
		}
	}
	return m
}

func sourcePriority(srcType string) int {
	switch srcType {
	case "behavioral_record":
		return 1
	case "correlation":
		return 2
	case "threat_intel":
		return 3
	case "normalized_event":
		return 4
	case "evidence_record":
		return 5
	case "execution_job":
		return 6
	default:
		return 9
	}
}
