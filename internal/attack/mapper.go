package attack

import (
	"bytes"
	"context"
	"crypto/rand"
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
	"github.com/GAURAVVV30/Mantis/internal/interfaces"
)

// Classification distinguishes directly observed behaviors from inferred interpretations.
type Classification string

const (
	ClassObserved Classification = "observed"
	ClassInferred Classification = "inferred"
)

// MappingMethod identifies how a behavioral mapping was produced.
type MappingMethod string

const (
	MethodDeterministicRule MappingMethod = "deterministic_rule"
	MethodAISuggestion      MappingMethod = "ai_suggestion"
)

// ConfidenceLevel documents deterministic vs heuristic confidence semantics.
type ConfidenceLevel string

const (
	ConfidenceHigh   ConfidenceLevel = "high"
	ConfidenceMedium ConfidenceLevel = "medium"
	ConfidenceLow    ConfidenceLevel = "low"
)

// Mapping represents a single evidence-backed MITRE ATT&CK technique mapping.
type Mapping struct {
	MappingID         string          `json:"mapping_id"`
	CaseID            string          `json:"case_id"`
	ExecutionID       string          `json:"execution_id"`
	DatasetVersion    string          `json:"dataset_version"`
	DatasetSHA256     string          `json:"dataset_sha256"`
	TechniqueID       string          `json:"technique_id"`
	ParentTechniqueID string          `json:"parent_technique_id,omitempty"`
	IsSubTechnique    bool            `json:"is_sub_technique"`
	TechniqueName     string          `json:"technique_name"`
	Tactics           []string        `json:"tactics,omitempty"`
	EvidenceRefs      []string        `json:"evidence_refs"`
	SourceEventIDs    []string        `json:"source_event_ids,omitempty"`
	Rationale         string          `json:"rationale"`
	Method            MappingMethod   `json:"method"`
	Classification    Classification  `json:"classification"`
	Confidence        ConfidenceLevel `json:"confidence"`
	ConfidenceMeaning string          `json:"confidence_meaning"`
	RuleID            string          `json:"rule_id,omitempty"`
	RuleVersion       string          `json:"rule_version"`
	ValidationStatus  string          `json:"validation_status"`
	Uncertainty       string          `json:"uncertainty,omitempty"`
	CreatedAt         time.Time       `json:"created_at"`
}

// AISuggestion represents an untrusted ATT&CK mapping proposal from Stage 10 AI analysis.
type AISuggestion struct {
	AnalysisID   string   `json:"analysis_id,omitempty"`
	TechniqueID  string   `json:"technique_id"`
	EvidenceRefs []string `json:"evidence_refs"`
	Rationale    string   `json:"rationale"`
}

// RejectedSuggestion records an AI-suggested mapping rejected by dataset or citation validation.
type RejectedSuggestion struct {
	TechniqueID string `json:"technique_id"`
	Reason      string `json:"reason"`
}

// MappingSet persists all validated ATT&CK mappings for an execution run.
type MappingSet struct {
	SchemaVersion       string               `json:"schema_version"`
	MappingSetID        string               `json:"mapping_set_id"`
	CaseID              string               `json:"case_id"`
	ExecutionID         string               `json:"execution_id"`
	DatasetVersion      string               `json:"dataset_version"`
	DatasetSHA256       string               `json:"dataset_sha256"`
	RuleVersion         string               `json:"rule_version"`
	CreatedAt           time.Time            `json:"created_at"`
	Mappings            []Mapping            `json:"mappings"`
	RejectedSuggestions []RejectedSuggestion `json:"rejected_suggestions,omitempty"`
	DerivedEvidenceID   string               `json:"derived_evidence_id,omitempty"`
	Limitations         []string             `json:"limitations,omitempty"`
	Note                string               `json:"note"`
}

// Mapper evaluates Stage 8/10 observations against the local versioned ATT&CK dataset.
type Mapper struct {
	cfg     config.Config
	dsStore *DatasetStore
	evRepo  evidence.Repository
	now     func() time.Time
}

// NewMapper constructs a Stage 11 behavioral ATT&CK mapper.
func NewMapper(cfg config.Config, dsStore *DatasetStore, evRepo evidence.Repository) *Mapper {
	return &Mapper{
		cfg:     cfg,
		dsStore: dsStore,
		evRepo:  evRepo,
		now:     func() time.Time { return time.Now().UTC() },
	}
}

// MapExecution deterministically maps Stage 8 execution observations (and optional validated AI proposals)
// against the active local MITRE ATT&CK dataset.
func (m *Mapper) MapExecution(ctx context.Context, caseID, execID string, aiSuggestions []AISuggestion) (*MappingSet, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	caseID = strings.TrimSpace(caseID)
	execID = strings.TrimSpace(execID)
	if caseID == "" || execID == "" {
		return nil, errors.New("case_id and execution_id must not be empty")
	}
	if hasUnsafePathChars(caseID) || hasUnsafePathChars(execID) {
		return nil, errors.New("case_id or execution_id contains invalid path characters")
	}

	ds, err := m.dsStore.ActiveDataset()
	if err != nil {
		return nil, err
	}

	events, corrs, validEvRefs, err := m.loadExecutionInputs(ctx, caseID, execID)
	if err != nil {
		return nil, err
	}

	now := m.now()
	setID := newID("amap", now)
	out := &MappingSet{
		SchemaVersion:  MappingSchemaVersion,
		MappingSetID:   setID,
		CaseID:         caseID,
		ExecutionID:    execID,
		DatasetVersion: ds.DatasetVersion,
		DatasetSHA256:  ds.ContentSHA256,
		RuleVersion:    m.cfg.Attack.RuleVersion,
		CreatedAt:      now,
		Mappings:       make([]Mapping, 0),
		Note:           "ATT&CK mapping is a behavioral classification, not proof of maliciousness, actor attribution, or malware family verdict.",
	}

	if len(events) == 0 && len(corrs) == 0 {
		out.Limitations = append(out.Limitations, "No Stage 8 normalized or correlated observations found for execution; no forced mappings generated.")
	}

	seenMapping := make(map[string]struct{})
	addMapping := func(mp Mapping) {
		key := mp.TechniqueID + "|" + string(mp.Method) + "|" + mp.RuleID
		if _, dup := seenMapping[key]; dup {
			return
		}
		seenMapping[key] = struct{}{}
		out.Mappings = append(out.Mappings, mp)
	}

	// Deterministic rule 1: Command / Scripting Interpreter (T1059.004 or T1059)
	if tech, ok := pickActiveTechnique(ds, "T1059.004", "T1059"); ok {
		evRefs, srcIDs := matchEvents(events, func(ev correlation.NormalizedEvent) bool {
			if ev.Category != "process" {
				return false
			}
			sub := strings.ToLower(ev.Subtype + " " + ev.Attributes["command"] + " " + ev.Attributes["process"])
			return strings.Contains(sub, "sh") || strings.Contains(sub, "bash") ||
				strings.Contains(sub, "python") || strings.Contains(sub, "script") || strings.Contains(sub, "exec")
		})
		if len(evRefs) > 0 {
			addMapping(buildDeterministicMapping(caseID, execID, ds, tech, evRefs, srcIDs,
				"Observed process/interpreter execution telemetry matching command/scripting pattern.",
				"MAP-R001-INTERPRETER", m.cfg.Attack.RuleVersion, ClassObserved, ConfidenceHigh,
				"High confidence: directly observed in normalized process telemetry.", now))
		}
	}

	// Deterministic rule 2: Application Layer Protocol - DNS (T1071.004 or T1071)
	if tech, ok := pickActiveTechnique(ds, "T1071.004", "T1071"); ok {
		evRefs, srcIDs := matchEvents(events, func(ev correlation.NormalizedEvent) bool {
			return strings.TrimSpace(ev.DNSQuery) != ""
		})
		if len(evRefs) > 0 {
			addMapping(buildDeterministicMapping(caseID, execID, ds, tech, evRefs, srcIDs,
				"Observed DNS query telemetry inside isolated analysis network.",
				"MAP-R002-DNS-PROTOCOL", m.cfg.Attack.RuleVersion, ClassObserved, ConfidenceMedium,
				"Medium confidence: DNS query observed, but benign vs C2 intent cannot be inferred from protocol use alone.", now))
		}
	}

	// Deterministic rule 3: Application Layer Protocol - Web (T1071.001 or T1071)
	if tech, ok := pickActiveTechnique(ds, "T1071.001", "T1071"); ok {
		evRefs, srcIDs := matchEvents(events, func(ev correlation.NormalizedEvent) bool {
			ep := strings.TrimSpace(ev.NetworkEndpoint)
			u := strings.TrimSpace(ev.Attributes["url"])
			return u != "" || strings.HasSuffix(ep, ":80") || strings.HasSuffix(ep, ":443") || strings.HasSuffix(ep, ":8080")
		})
		if len(evRefs) > 0 {
			addMapping(buildDeterministicMapping(caseID, execID, ds, tech, evRefs, srcIDs,
				"Observed HTTP/HTTPS-port network endpoint telemetry.",
				"MAP-R003-WEB-PROTOCOL", m.cfg.Attack.RuleVersion, ClassObserved, ConfidenceMedium,
				"Medium confidence: port/URL observed, but payload intent is not established.", now))
		}
	}

	// Deterministic rule 4: Ingress Tool Transfer / File Drop (T1105)
	if tech, ok := pickActiveTechnique(ds, "T1105"); ok {
		evRefs, srcIDs := matchEvents(events, func(ev correlation.NormalizedEvent) bool {
			if ev.Category != "file" {
				return false
			}
			sub := strings.ToLower(ev.Subtype)
			return strings.Contains(sub, "write") || strings.Contains(sub, "create") || strings.Contains(sub, "drop")
		})
		if len(evRefs) > 0 {
			addMapping(buildDeterministicMapping(caseID, execID, ds, tech, evRefs, srcIDs,
				"Inferred potential tool/payload transfer from observed file creation/write telemetry.",
				"MAP-R004-FILE-DROP", m.cfg.Attack.RuleVersion, ClassInferred, ConfidenceLow,
				"Low confidence: file creation alone does not prove external tool transfer without download correlation.", now))
		}
	}

	// Optional validated AI-suggested mappings (always treated as untrusted proposals, never promoted to observed)
	if len(aiSuggestions) > 0 {
		if !m.cfg.Attack.AllowAISuggest {
			for _, s := range aiSuggestions {
				out.RejectedSuggestions = append(out.RejectedSuggestions, RejectedSuggestion{
					TechniqueID: s.TechniqueID,
					Reason:      "ai_suggestions disabled by attack.allow_ai_suggestions=false",
				})
			}
		} else {
			for _, s := range aiSuggestions {
				mp, rej := m.validateAISuggestion(caseID, execID, ds, s, validEvRefs, now)
				if rej != nil {
					out.RejectedSuggestions = append(out.RejectedSuggestions, *rej)
					continue
				}
				addMapping(mp)
			}
		}
	}

	sort.Slice(out.Mappings, func(i, j int) bool {
		if out.Mappings[i].TechniqueID == out.Mappings[j].TechniqueID {
			return out.Mappings[i].MappingID < out.Mappings[j].MappingID
		}
		return out.Mappings[i].TechniqueID < out.Mappings[j].TechniqueID
	})

	if m.evRepo != nil {
		if evID, evErr := m.registerDerivedEvidence(ctx, out, validEvRefs); evErr == nil {
			out.DerivedEvidenceID = evID
		}
	}

	target := filepath.Join(m.dsStore.attackDir, "mappings", out.MappingSetID+".json")
	if err := writeJSONAtomic(target, out); err != nil {
		return nil, fmt.Errorf("persist mapping set: %w", err)
	}
	return out, nil
}

// ListMappings returns all persisted MappingSets for a given execution (newest first).
func (m *Mapper) ListMappings(ctx context.Context, execID string) ([]MappingSet, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	files, err := filepath.Glob(filepath.Join(m.dsStore.attackDir, "mappings", "*.json"))
	if err != nil {
		return nil, err
	}
	var out []MappingSet
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var ms MappingSet
		if json.Unmarshal(raw, &ms) != nil {
			continue
		}
		if execID == "" || ms.ExecutionID == execID {
			out = append(out, ms)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out, nil
}

func (m *Mapper) loadExecutionInputs(ctx context.Context, caseID, execID string) ([]correlation.NormalizedEvent, []correlation.Correlation, map[string]struct{}, error) {
	validEvRefs := make(map[string]struct{})
	if m.evRepo != nil {
		recs, err := m.evRepo.ListByCase(ctx, interfaces.CaseID(caseID))
		if err != nil {
			return nil, nil, nil, fmt.Errorf("list case evidence: %w", err)
		}
		for _, r := range recs {
			validEvRefs[string(r.ID)] = struct{}{}
		}
	}

	procBase := filepath.Join(filepath.Clean(m.cfg.Storage.ProcessingDir), "executions", execID)
	var events []correlation.NormalizedEvent
	if raw, err := os.ReadFile(filepath.Join(procBase, "normalized-events.json")); err == nil {
		var parsed []correlation.NormalizedEvent
		if json.Unmarshal(raw, &parsed) == nil {
			for _, ev := range parsed {
				if string(ev.CaseID) == caseID {
					events = append(events, ev)
					if ev.SourceEvidenceID != "" && m.evRepo == nil {
						validEvRefs[string(ev.SourceEvidenceID)] = struct{}{}
					}
				}
			}
		}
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
	return events, corrs, validEvRefs, nil
}

func (m *Mapper) validateAISuggestion(
	caseID, execID string,
	ds *Dataset,
	s AISuggestion,
	validEvRefs map[string]struct{},
	now time.Time,
) (Mapping, *RejectedSuggestion) {
	techID := strings.ToUpper(strings.TrimSpace(s.TechniqueID))
	tech, ok := ds.Techniques[techID]
	if !ok {
		return Mapping{}, &RejectedSuggestion{
			TechniqueID: s.TechniqueID,
			Reason:      fmt.Sprintf("technique %q not found in active ATT&CK dataset %s", s.TechniqueID, ds.DatasetVersion),
		}
	}
	if tech.Status != TechniqueActive {
		return Mapping{}, &RejectedSuggestion{
			TechniqueID: techID,
			Reason:      fmt.Sprintf("technique %q has non-active status %q", techID, tech.Status),
		}
	}
	if len(s.EvidenceRefs) == 0 {
		return Mapping{}, &RejectedSuggestion{
			TechniqueID: techID,
			Reason:      "AI-suggested mapping must cite at least one valid evidence reference",
		}
	}
	verifiedRefs := make([]string, 0, len(s.EvidenceRefs))
	for _, ref := range s.EvidenceRefs {
		if _, exists := validEvRefs[ref]; !exists {
			return Mapping{}, &RejectedSuggestion{
				TechniqueID: techID,
				Reason:      fmt.Sprintf("AI-suggested mapping cites nonexistent evidence reference %q", ref),
			}
		}
		verifiedRefs = append(verifiedRefs, ref)
	}
	sort.Strings(verifiedRefs)

	return Mapping{
		MappingID:         newID("map", now),
		CaseID:            caseID,
		ExecutionID:       execID,
		DatasetVersion:    ds.DatasetVersion,
		DatasetSHA256:     ds.ContentSHA256,
		TechniqueID:       tech.ID,
		ParentTechniqueID: tech.ParentID,
		IsSubTechnique:    tech.IsSubTechnique,
		TechniqueName:     tech.Name,
		Tactics:           append([]string{}, tech.Tactics...),
		EvidenceRefs:      verifiedRefs,
		Rationale:         strings.TrimSpace(s.Rationale),
		Method:            MethodAISuggestion,
		Classification:    ClassInferred, // never promoted to observed
		Confidence:        ConfidenceLow,
		ConfidenceMeaning: "Low confidence: AI-suggested proposal validated against dataset and evidence IDs; requires analyst review.",
		RuleID:            "AI-PROPOSAL:" + s.AnalysisID,
		RuleVersion:       m.cfg.Attack.RuleVersion,
		ValidationStatus:  "validated_inferred",
		Uncertainty:       "AI-assisted suggestion; treated as inferred interpretation only.",
		CreatedAt:         now,
	}, nil
}

func (m *Mapper) registerDerivedEvidence(ctx context.Context, out *MappingSet, validEvRefs map[string]struct{}) (string, error) {
	var parentID interfaces.EvidenceID
	for id := range validEvRefs {
		parentID = interfaces.EvidenceID(id)
		break
	}
	payload, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return "", err
	}
	acq, err := m.evRepo.Acquire(ctx, evidence.AcquireRequest{
		CaseID:           interfaces.CaseID(out.CaseID),
		Class:            evidence.ClassDerived,
		Type:             "attack_mapping",
		OriginalFilename: out.MappingSetID + ".json",
		AcquiredAt:       out.CreatedAt,
		Provenance: evidence.Provenance{
			Source:    "attack_mapper",
			Method:    "stage11_attack_mapping",
			Actor:     "mantis",
			OriginRef: out.ExecutionID,
		},
		ParentEvidenceID: parentID,
	}, bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	return string(acq.Record.ID), nil
}

func pickActiveTechnique(ds *Dataset, preferredIDs ...string) (Technique, bool) {
	for _, id := range preferredIDs {
		if t, ok := ds.Techniques[id]; ok && t.Status == TechniqueActive {
			return t, true
		}
	}
	return Technique{}, false
}

func matchEvents(events []correlation.NormalizedEvent, pred func(correlation.NormalizedEvent) bool) ([]string, []string) {
	evSet := make(map[string]struct{})
	srcSet := make(map[string]struct{})
	for _, ev := range events {
		if pred(ev) {
			if ev.SourceEvidenceID != "" {
				evSet[string(ev.SourceEvidenceID)] = struct{}{}
			}
			if ev.NormalizedID != "" {
				srcSet[ev.NormalizedID] = struct{}{}
			}
		}
	}
	evRefs := make([]string, 0, len(evSet))
	for k := range evSet {
		evRefs = append(evRefs, k)
	}
	sort.Strings(evRefs)
	srcIDs := make([]string, 0, len(srcSet))
	for k := range srcSet {
		srcIDs = append(srcIDs, k)
	}
	sort.Strings(srcIDs)
	return evRefs, srcIDs
}

func buildDeterministicMapping(
	caseID, execID string,
	ds *Dataset,
	tech Technique,
	evRefs, srcIDs []string,
	rationale, ruleID, ruleVersion string,
	class Classification,
	conf ConfidenceLevel,
	confMeaning string,
	now time.Time,
) Mapping {
	return Mapping{
		MappingID:         newID("map", now),
		CaseID:            caseID,
		ExecutionID:       execID,
		DatasetVersion:    ds.DatasetVersion,
		DatasetSHA256:     ds.ContentSHA256,
		TechniqueID:       tech.ID,
		ParentTechniqueID: tech.ParentID,
		IsSubTechnique:    tech.IsSubTechnique,
		TechniqueName:     tech.Name,
		Tactics:           append([]string{}, tech.Tactics...),
		EvidenceRefs:      evRefs,
		SourceEventIDs:    srcIDs,
		Rationale:         rationale,
		Method:            MethodDeterministicRule,
		Classification:    class,
		Confidence:        conf,
		ConfidenceMeaning: confMeaning,
		RuleID:            ruleID,
		RuleVersion:       ruleVersion,
		ValidationStatus:  "validated",
		CreatedAt:         now,
	}
}

func hasUnsafePathChars(s string) bool {
	return strings.ContainsAny(s, "/\\") || strings.Contains(s, "..") || strings.ContainsRune(s, 0)
}

func newID(prefix string, now time.Time) string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%s-%s-%s", prefix, now.UTC().Format("20060102T150405Z"), hex.EncodeToString(b[:]))
}
