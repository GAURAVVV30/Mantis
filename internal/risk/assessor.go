package risk

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/attack"
	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/correlation"
	"github.com/GAURAVVV30/Mantis/internal/evidence"
	"github.com/GAURAVVV30/Mantis/internal/execution"
	"github.com/GAURAVVV30/Mantis/internal/intel"
	"github.com/GAURAVVV30/Mantis/internal/interfaces"
)

const (
	// SchemaVersion identifies Stage 11 explainable risk assessment records.
	SchemaVersion = "mantis.stage11.risk/v1"
)

// AssessmentStatus reports whether sufficient evidence existed to compute a risk assessment.
type AssessmentStatus string

const (
	StatusCompleted            AssessmentStatus = "completed"
	StatusInsufficientEvidence AssessmentStatus = "insufficient_evidence"
)

// RiskCategory is an analytical risk tier (never a malware verdict).
type RiskCategory string

const (
	CategoryLow          RiskCategory = "low"
	CategoryMedium       RiskCategory = "medium"
	CategoryHigh         RiskCategory = "high"
	CategoryCritical     RiskCategory = "critical"
	CategoryInsufficient RiskCategory = "insufficient_evidence"
)

// ConfidenceLevel is kept strictly separate from risk severity/score.
type ConfidenceLevel string

const (
	ConfidenceHigh   ConfidenceLevel = "high"
	ConfidenceMedium ConfidenceLevel = "medium"
	ConfidenceLow    ConfidenceLevel = "low"
)

// Factor documents a single deterministic contribution to the risk score.
type Factor struct {
	Name            string   `json:"name"`
	Weight          float64  `json:"weight"`
	NormalizedValue float64  `json:"normalized_value"`
	Contribution    float64  `json:"contribution_points"`
	Rationale       string   `json:"rationale"`
	EvidenceRefs    []string `json:"evidence_refs,omitempty"`
}

// Assessment is the persisted, explainable Stage 11 risk assessment record.
type Assessment struct {
	SchemaVersion        string           `json:"schema_version"`
	AssessmentID         string           `json:"assessment_id"`
	CaseID               string           `json:"case_id"`
	ExecutionID          string           `json:"execution_id"`
	Status               AssessmentStatus `json:"status"`
	RiskCategory         RiskCategory     `json:"risk_category"`
	Score                *float64         `json:"score,omitempty"`
	ScoreScale           string           `json:"score_scale"`
	Confidence           ConfidenceLevel  `json:"confidence"`
	ConfidenceRationale  string           `json:"confidence_rationale"`
	Factors              []Factor         `json:"factors,omitempty"`
	EvidenceRefs         []string         `json:"evidence_refs,omitempty"`
	AttackMappingsUsed   []string         `json:"attack_mappings_used,omitempty"`
	AttackDatasetVersion string           `json:"attack_dataset_version,omitempty"`
	ModelVersion         string           `json:"model_version"`
	CoverageLimitations  []string         `json:"coverage_limitations,omitempty"`
	Uncertainty          string           `json:"uncertainty"`
	Explanation          string           `json:"explanation"`
	Superseded           bool             `json:"superseded,omitempty"`
	SupersededBy         string           `json:"superseded_by,omitempty"`
	DerivedEvidenceID    string           `json:"derived_evidence_id,omitempty"`
	AssessedAt           time.Time        `json:"assessed_at"`
	VerdictDisclaimer    string           `json:"verdict_disclaimer"`
}

// Assessor computes deterministic, explainable risk assessments from Stage 3/6/8/9/11 artifacts.
type Assessor struct {
	mu         sync.Mutex
	cfg        config.Config
	riskDir    string
	evRepo     evidence.Repository
	intelStore *intel.Store
	attackMap  *attack.Mapper
	now        func() time.Time
}

// NewAssessor initializes a Stage 11 risk assessor.
func NewAssessor(cfg config.Config, evRepo evidence.Repository, intelStore *intel.Store, attackMap *attack.Mapper) (*Assessor, error) {
	riskDir := filepath.Clean(strings.TrimSpace(cfg.Storage.RiskDir))
	if riskDir == "" {
		return nil, errors.New("storage.risk_dir must not be empty")
	}
	if err := os.MkdirAll(filepath.Join(riskDir, "assessments"), 0o750); err != nil {
		return nil, fmt.Errorf("create risk assessments dir: %w", err)
	}
	return &Assessor{
		cfg:        cfg,
		riskDir:    riskDir,
		evRepo:     evRepo,
		intelStore: intelStore,
		attackMap:  attackMap,
		now:        func() time.Time { return time.Now().UTC() },
	}, nil
}

// AssessExecution evaluates case-scoped execution evidence and ATT&CK mappings without double-counting.
func (a *Assessor) AssessExecution(ctx context.Context, caseID, execID string) (*Assessment, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	caseID = strings.TrimSpace(caseID)
	execID = strings.TrimSpace(execID)
	if caseID == "" || execID == "" {
		return nil, errors.New("case_id and execution_id must not be empty")
	}
	if strings.ContainsAny(caseID, "/\\") || strings.Contains(caseID, "..") ||
		strings.ContainsAny(execID, "/\\") || strings.Contains(execID, "..") {
		return nil, errors.New("case_id or execution_id contains invalid path characters")
	}

	now := a.now()
	out := &Assessment{
		SchemaVersion:     SchemaVersion,
		AssessmentID:      newRiskID(now),
		CaseID:            caseID,
		ExecutionID:       execID,
		ScoreScale:        "0-100",
		ModelVersion:      a.cfg.Risk.ModelVersion,
		AssessedAt:        now,
		VerdictDisclaimer: "Risk category and score are analytical indicators for triage only, not a definitive malware verdict or actor attribution.",
	}

	events, corrs, job, evRefs, limitations := a.loadInputs(ctx, caseID, execID)
	out.EvidenceRefs = evRefs
	out.CoverageLimitations = append(out.CoverageLimitations, limitations...)

	// Inspect fresh vs stale threat intel matches
	freshIntelScore, intelRefs, staleNotes := a.evaluateIntel(ctx, events)
	out.CoverageLimitations = append(out.CoverageLimitations, staleNotes...)

	// Inspect latest ATT&CK mapping set for this execution
	var mappings []attack.Mapping
	if a.attackMap != nil {
		if sets, err := a.attackMap.ListMappings(ctx, execID); err == nil && len(sets) > 0 {
			for _, s := range sets {
				if s.CaseID == caseID {
					mappings = s.Mappings
					out.AttackDatasetVersion = s.DatasetVersion
					for _, mp := range s.Mappings {
						out.AttackMappingsUsed = append(out.AttackMappingsUsed, mp.MappingID)
					}
					break
				}
			}
		}
	}

	// Guard against insufficient evidence: do not fabricate a numerical score
	if len(events) < a.cfg.Risk.MinObservations && freshIntelScore == 0 {
		out.Status = StatusInsufficientEvidence
		out.RiskCategory = CategoryInsufficient
		out.Score = nil
		out.Confidence = ConfidenceLow
		out.ConfidenceRationale = "Insufficient normalized behavioral observations to support a quantitative risk score."
		out.Uncertainty = "High uncertainty due to missing or insufficient telemetry observations."
		out.Explanation = fmt.Sprintf("Assessment could not compute a numerical risk score: observed %d normalized events (minimum required: %d).", len(events), a.cfg.Risk.MinObservations)
		out.CoverageLimitations = append(out.CoverageLimitations, "Insufficient telemetry/behavioral data; absence of score does not imply benignity.")
		return a.finalizeAndPersist(ctx, out)
	}

	// Factor 1: Observed behavioral category diversity (weight 0.35, deduplicated by category)
	catSet := make(map[string]struct{})
	netSet := make(map[string]struct{})
	clockSkewCount := 0
	for _, ev := range events {
		if ev.Category != "" {
			catSet[string(ev.Category)] = struct{}{}
		}
		if ev.DNSQuery != "" {
			netSet[strings.ToLower(strings.TrimSpace(ev.DNSQuery))] = struct{}{}
		}
		if ev.NetworkEndpoint != "" {
			netSet[strings.ToLower(strings.TrimSpace(ev.NetworkEndpoint))] = struct{}{}
		}
		if ev.ClockSkewDetected || ev.OrderingUncertain {
			clockSkewCount++
		}
	}
	behNorm := math.Min(1.0, float64(len(catSet))/4.0)

	// Factor 2: Unique network/DNS interaction indicators (weight 0.20)
	netNorm := math.Min(1.0, float64(len(netSet))/3.0)

	// Factor 3: Contextual fresh threat intel (weight 0.20)
	intelNorm := math.Min(1.0, freshIntelScore)

	// Factor 4: Execution & correlation context (weight 0.15)
	execNorm := 0.0
	if len(corrs) > 0 {
		execNorm += math.Min(0.6, float64(len(corrs))*0.2)
	}
	if job != nil && (job.State == execution.StateTimedOut || job.State == execution.StateFailed) {
		execNorm += 0.4
	}
	execNorm = math.Min(1.0, execNorm)

	// Factor 5: ATT&CK corroboration deduplicated by underlying source event/evidence (weight 0.10)
	// High technique count alone cannot drive high risk and duplicate observations are not double-counted.
	uniqueMappedObs := make(map[string]struct{})
	hasObservedMapping := false
	for _, mp := range mappings {
		if mp.Classification == attack.ClassObserved {
			hasObservedMapping = true
		}
		if len(mp.SourceEventIDs) > 0 {
			for _, id := range mp.SourceEventIDs {
				uniqueMappedObs[id] = struct{}{}
			}
		} else {
			for _, ref := range mp.EvidenceRefs {
				uniqueMappedObs[ref] = struct{}{}
			}
		}
	}
	attackNorm := 0.0
	if len(uniqueMappedObs) > 0 {
		attackNorm = math.Min(1.0, float64(len(uniqueMappedObs))/4.0)
		if !hasObservedMapping {
			attackNorm = math.Min(0.25, attackNorm) // inferred-only mappings capped
		}
	}

	factors := []Factor{
		{
			Name:            "observed_behavior_impact",
			Weight:          0.35,
			NormalizedValue: round2(behNorm),
			Contribution:    round2(behNorm * 35.0),
			Rationale:       fmt.Sprintf("%d unique observed behavioral categories across %d normalized events.", len(catSet), len(events)),
			EvidenceRefs:    evRefs,
		},
		{
			Name:            "network_and_external_interaction",
			Weight:          0.20,
			NormalizedValue: round2(netNorm),
			Contribution:    round2(netNorm * 20.0),
			Rationale:       fmt.Sprintf("%d unique network/DNS indicators observed in isolated analysis.", len(netSet)),
			EvidenceRefs:    evRefs,
		},
		{
			Name:            "contextual_threat_intel",
			Weight:          0.20,
			NormalizedValue: round2(intelNorm),
			Contribution:    round2(intelNorm * 20.0),
			Rationale:       fmt.Sprintf("Fresh local threat intelligence score %.2f from %d matching record(s) (contextual only).", intelNorm, len(intelRefs)),
			EvidenceRefs:    intelRefs,
		},
		{
			Name:            "execution_and_correlation_context",
			Weight:          0.15,
			NormalizedValue: round2(execNorm),
			Contribution:    round2(execNorm * 15.0),
			Rationale:       fmt.Sprintf("%d Stage 8 correlation(s) considered without double-counting.", len(corrs)),
			EvidenceRefs:    evRefs,
		},
		{
			Name:            "attack_mapping_corroboration",
			Weight:          0.10,
			NormalizedValue: round2(attackNorm),
			Contribution:    round2(attackNorm * 10.0),
			Rationale:       fmt.Sprintf("%d unique underlying observation(s) corroborated by %d ATT&CK mapping(s) (capped to avoid technique-count inflation).", len(uniqueMappedObs), len(mappings)),
			EvidenceRefs:    evRefs,
		},
	}

	totalScore := 0.0
	for _, f := range factors {
		totalScore += f.Contribution
	}
	totalScore = round2(math.Min(100.0, totalScore))

	out.Status = StatusCompleted
	out.Score = &totalScore
	out.RiskCategory = categoryFromScore(totalScore)
	out.Factors = factors

	// Separate confidence assessment
	if len(events) >= 3 && clockSkewCount == 0 && len(evRefs) > 0 {
		out.Confidence = ConfidenceHigh
		out.ConfidenceRationale = "High confidence: multiple verified evidence records and consistent telemetry timestamps."
	} else if len(events) >= 1 && len(evRefs) > 0 {
		out.Confidence = ConfidenceMedium
		out.ConfidenceRationale = "Medium confidence: limited telemetry volume or timestamp ordering uncertainty."
	} else {
		out.Confidence = ConfidenceLow
		out.ConfidenceRationale = "Low confidence: sparse telemetry or missing upstream evidence verification."
	}
	if clockSkewCount > 0 {
		out.CoverageLimitations = append(out.CoverageLimitations, fmt.Sprintf("%d normalized event(s) had clock-skew or ordering uncertainty.", clockSkewCount))
	}
	out.Uncertainty = "Automated risk score reflects observed telemetry and local intel only; guest-side blind spots or uncaptured behaviors may exist."
	out.Explanation = fmt.Sprintf("Computed %s risk (%.2f/100) across 5 weighted factors with %s confidence.", out.RiskCategory, totalScore, out.Confidence)

	return a.finalizeAndPersist(ctx, out)
}

// GetAssessment retrieves a persisted Assessment by ID.
func (a *Assessor) GetAssessment(ctx context.Context, assessmentID string) (*Assessment, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	trimmed := strings.TrimSpace(assessmentID)
	if trimmed == "" || strings.ContainsAny(trimmed, "/\\") || strings.Contains(trimmed, "..") {
		return nil, fmt.Errorf("invalid assessment_id %q", assessmentID)
	}
	raw, err := os.ReadFile(filepath.Join(a.riskDir, "assessments", trimmed+".json"))
	if err != nil {
		return nil, fmt.Errorf("read assessment %q: %w", trimmed, err)
	}
	var res Assessment
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, fmt.Errorf("decode assessment %q: %w", trimmed, err)
	}
	return &res, nil
}

// History returns all persisted Assessments for an execution (newest first), including superseded runs.
func (a *Assessor) History(ctx context.Context, execID string) ([]Assessment, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	files, err := filepath.Glob(filepath.Join(a.riskDir, "assessments", "*.json"))
	if err != nil {
		return nil, err
	}
	var out []Assessment
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var item Assessment
		if json.Unmarshal(raw, &item) != nil {
			continue
		}
		if execID == "" || item.ExecutionID == execID {
			out = append(out, item)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].AssessedAt.After(out[j].AssessedAt)
	})
	return out, nil
}

func (a *Assessor) loadInputs(ctx context.Context, caseID, execID string) ([]correlation.NormalizedEvent, []correlation.Correlation, *execution.Job, []string, []string) {
	var limitations []string
	evRefSet := make(map[string]struct{})

	if a.evRepo != nil {
		if recs, err := a.evRepo.ListByCase(ctx, interfaces.CaseID(caseID)); err == nil {
			for _, r := range recs {
				evRefSet[string(r.ID)] = struct{}{}
			}
		}
	}

	var job *execution.Job
	if a.cfg.Storage.ExecutionDir != "" {
		jobPath := filepath.Join(filepath.Clean(a.cfg.Storage.ExecutionDir), "jobs", execID, "job.json")
		if raw, err := os.ReadFile(jobPath); err == nil {
			var j execution.Job
			if json.Unmarshal(raw, &j) == nil && string(j.CaseID) == caseID {
				job = &j
			}
		}
	}

	procBase := filepath.Join(filepath.Clean(a.cfg.Storage.ProcessingDir), "executions", execID)
	var events []correlation.NormalizedEvent
	if raw, err := os.ReadFile(filepath.Join(procBase, "normalized-events.json")); err == nil {
		var parsed []correlation.NormalizedEvent
		if json.Unmarshal(raw, &parsed) == nil {
			for _, ev := range parsed {
				if string(ev.CaseID) == caseID {
					events = append(events, ev)
					if ev.SourceEvidenceID != "" {
						evRefSet[string(ev.SourceEvidenceID)] = struct{}{}
					}
				}
			}
		}
	} else {
		limitations = append(limitations, "Stage 8 normalized-events.json not present for execution.")
	}

	var corrs []correlation.Correlation
	if raw, err := os.ReadFile(filepath.Join(procBase, "correlations.json")); err == nil {
		var parsed []correlation.Correlation
		if json.Unmarshal(raw, &parsed) == nil {
			for _, c := range parsed {
				if string(c.CaseID) == caseID {
					corrs = append(corrs, c)
				}
			}
		}
	}

	evRefs := make([]string, 0, len(evRefSet))
	for k := range evRefSet {
		evRefs = append(evRefs, k)
	}
	sort.Strings(evRefs)
	return events, corrs, job, evRefs, limitations
}

func (a *Assessor) evaluateIntel(ctx context.Context, events []correlation.NormalizedEvent) (float64, []string, []string) {
	if a.intelStore == nil {
		return 0, nil, nil
	}
	seen := make(map[string]struct{})
	var indicators []string
	for _, ev := range events {
		for _, cand := range []string{ev.DNSQuery, ev.NetworkEndpoint, ev.FileRef} {
			t := strings.TrimSpace(cand)
			if t == "" {
				continue
			}
			if _, ok := seen[t]; !ok {
				seen[t] = struct{}{}
				indicators = append(indicators, t)
			}
		}
	}

	score := 0.0
	var refs []string
	var notes []string
	for _, ind := range indicators {
		res, err := a.intelStore.Lookup(ctx, "", ind)
		if err != nil || !res.Matched {
			continue
		}
		for _, m := range res.Matches {
			if m.Freshness == intel.FreshnessExpired || m.Freshness == intel.FreshnessRevoked {
				if !a.cfg.Risk.AllowStaleIntel {
					notes = append(notes, fmt.Sprintf("Ignored stale/revoked intel record %s (%s) for %s.", m.Record.RecordID, m.Freshness, res.NormalizedValue))
					continue
				}
			}
			refs = append(refs, m.Record.RecordID)
			switch strings.ToLower(m.Record.Classification) {
			case "malicious":
				score += 0.50
			case "suspicious":
				score += 0.25
			}
		}
	}
	sort.Strings(refs)
	return math.Min(1.0, score), refs, notes
}

func (a *Assessor) finalizeAndPersist(ctx context.Context, out *Assessment) (*Assessment, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.evRepo != nil && out.CaseID != "" {
		var parentID interfaces.EvidenceID
		if len(out.EvidenceRefs) > 0 {
			parentID = interfaces.EvidenceID(out.EvidenceRefs[0])
		}
		payload, err := json.MarshalIndent(out, "", "  ")
		if err == nil {
			acq, acqErr := a.evRepo.Acquire(ctx, evidence.AcquireRequest{
				CaseID:           interfaces.CaseID(out.CaseID),
				Class:            evidence.ClassDerived,
				Type:             "risk_assessment",
				OriginalFilename: out.AssessmentID + ".json",
				AcquiredAt:       out.AssessedAt,
				Provenance: evidence.Provenance{
					Source:    "risk_assessor",
					Method:    "stage11_explainable_risk",
					Actor:     "mantis",
					OriginRef: out.ExecutionID,
				},
				ParentEvidenceID: parentID,
			}, bytes.NewReader(payload))
			if acqErr == nil {
				out.DerivedEvidenceID = string(acq.Record.ID)
			}
		}
	}

	// Mark prior non-superseded assessments for this execution as superseded (preserving history)
	files, _ := filepath.Glob(filepath.Join(a.riskDir, "assessments", "*.json"))
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var prev Assessment
		if json.Unmarshal(raw, &prev) != nil {
			continue
		}
		if prev.ExecutionID == out.ExecutionID && prev.CaseID == out.CaseID && !prev.Superseded {
			prev.Superseded = true
			prev.SupersededBy = out.AssessmentID
			_ = writeJSONAtomic(f, prev)
		}
	}

	target := filepath.Join(a.riskDir, "assessments", out.AssessmentID+".json")
	if err := writeJSONAtomic(target, out); err != nil {
		return nil, fmt.Errorf("persist risk assessment: %w", err)
	}
	return out, nil
}

func categoryFromScore(score float64) RiskCategory {
	switch {
	case score >= 80:
		return CategoryCritical
	case score >= 55:
		return CategoryHigh
	case score >= 25:
		return CategoryMedium
	default:
		return CategoryLow
	}
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

func newRiskID(now time.Time) string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("risk-%s-%s", now.UTC().Format("20060102T150405Z"), hex.EncodeToString(b[:]))
}

func writeJSONAtomic(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Chmod(0o640); err != nil {
		tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}
