package report

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/ai"
	"github.com/GAURAVVV30/Mantis/internal/attack"
	"github.com/GAURAVVV30/Mantis/internal/cases"
	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/correlation"
	"github.com/GAURAVVV30/Mantis/internal/evidence"
	"github.com/GAURAVVV30/Mantis/internal/execution"
	"github.com/GAURAVVV30/Mantis/internal/intel"
	"github.com/GAURAVVV30/Mantis/internal/interfaces"
	"github.com/GAURAVVV30/Mantis/internal/risk"
)

// Generator produces XSD-validated, integrity-hashed XML forensic reports from Stage 0-11 artifacts.
type Generator struct {
	mu            sync.Mutex
	cfg           config.Config
	reportDir     string
	mantisVersion string
	caseLookup    *cases.Manager
	evRepo        evidence.Repository
	intelStore    *intel.Store
	aiAnalyzer    *ai.Analyzer
	attackMapper  *attack.Mapper
	riskAssessor  *risk.Assessor
	now           func() time.Time
}

var _ interfaces.ReportGenerator = (*Generator)(nil)

// GenerateRequest scopes report generation to a case and optional execution.
type GenerateRequest struct {
	CaseID      string
	ExecutionID string
	OutputPath  string
}

// NewGenerator initializes the Stage 12 XML forensic report generator.
func NewGenerator(
	cfg config.Config,
	mantisVersion string,
	caseMgr *cases.Manager,
	evRepo evidence.Repository,
	intelStore *intel.Store,
	aiAnalyzer *ai.Analyzer,
	attackMapper *attack.Mapper,
	riskAssessor *risk.Assessor,
) (*Generator, error) {
	reportDir := filepath.Clean(strings.TrimSpace(cfg.Storage.ReportDir))
	if reportDir == "" {
		return nil, errors.New("storage.report_dir must not be empty")
	}
	if err := os.MkdirAll(filepath.Join(reportDir, "reports"), 0o750); err != nil {
		return nil, fmt.Errorf("create report dir: %w", err)
	}
	if strings.TrimSpace(mantisVersion) == "" {
		mantisVersion = "dev"
	}
	return &Generator{
		cfg:           cfg,
		reportDir:     reportDir,
		mantisVersion: mantisVersion,
		caseLookup:    caseMgr,
		evRepo:        evRepo,
		intelStore:    intelStore,
		aiAnalyzer:    aiAnalyzer,
		attackMapper:  attackMapper,
		riskAssessor:  riskAssessor,
		now:           func() time.Time { return time.Now().UTC() },
	}, nil
}

// GenerateXML implements interfaces.ReportGenerator by generating, XSD-validating, and writing XML to w.
func (g *Generator) GenerateXML(ctx context.Context, caseID interfaces.CaseID, w io.Writer) error {
	if w == nil {
		return errors.New("output writer must not be nil")
	}
	_, xmlBytes, err := g.GenerateReport(ctx, GenerateRequest{CaseID: string(caseID)})
	if err != nil {
		return err
	}
	_, err = w.Write(xmlBytes)
	return err
}

// GenerateReport collects Stage 2-11 data, builds deterministic XML, validates against XSD,
// computes canonical SHA-256, persists an immutable report revision, and registers derived evidence.
func (g *Generator) GenerateReport(ctx context.Context, req GenerateRequest) (*ReportMetadata, []byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	caseID := strings.TrimSpace(req.CaseID)
	execID := strings.TrimSpace(req.ExecutionID)
	if caseID == "" {
		return nil, nil, errors.New("case_id must not be empty")
	}
	if hasUnsafePath(caseID) || (execID != "" && hasUnsafePath(execID)) {
		return nil, nil, errors.New("case_id or execution_id contains invalid path characters")
	}
	if g.caseLookup == nil || g.evRepo == nil {
		return nil, nil, errors.New("case manager and evidence repository are required")
	}

	caseRec, err := g.caseLookup.GetCaseRecord(ctx, interfaces.CaseID(caseID))
	if err != nil {
		return nil, nil, fmt.Errorf("load case %q: %w", caseID, err)
	}
	evRecords, err := g.evRepo.ListByCase(ctx, interfaces.CaseID(caseID))
	if err != nil {
		return nil, nil, fmt.Errorf("list evidence for case %q: %w", caseID, err)
	}
	if len(evRecords) == 0 {
		return nil, nil, fmt.Errorf("case %q has zero evidence records", caseID)
	}

	sort.Slice(evRecords, func(i, j int) bool {
		return evRecords[i].ID < evRecords[j].ID
	})

	now := g.now()
	reportID := newReportID(now)

	rep := &ForensicReport{
		SchemaVersion:    g.cfg.Report.SchemaVersion,
		GeneratorVersion: g.cfg.Report.GeneratorVersion,
		Metadata: MetadataSection{
			ReportID:      reportID,
			MantisVersion: g.mantisVersion,
			GeneratedAt:   now.UTC().Format(time.RFC3339),
		},
		Case: CaseSection{
			CaseID:    string(caseRec.ID),
			Status:    string(caseRec.State),
			CreatedAt: caseRec.CreatedAt.UTC().Format(time.RFC3339),
			Title:     strings.TrimSpace(caseRec.OriginalFilename),
		},
	}

	// Sample & Provenance sections
	var primarySample *evidence.Record
	allVerified := true
	provItems := make([]ProvenanceItem, 0, len(evRecords))
	for i := range evRecords {
		r := evRecords[i]
		if primarySample == nil && r.Class == evidence.ClassRaw {
			primarySample = &evRecords[i]
		}
		if r.VerificationStatus != evidence.VerificationVerified {
			allVerified = false
		}
		provItems = append(provItems, ProvenanceItem{
			EvidenceID:         string(r.ID),
			Class:              string(r.Class),
			Type:               r.Type,
			SHA256:             r.SHA256,
			VerificationStatus: string(r.VerificationStatus),
			ParentEvidenceID:   string(r.ParentEvidenceID),
			AuthenticityNote:   "SHA-256 verifies stored blob integrity; it does not independently prove off-host chain-of-custody authenticity.",
		})
	}
	if primarySample == nil {
		primarySample = &evRecords[0]
	}
	rep.Sample = SampleSection{
		EvidenceID:         string(primarySample.ID),
		OriginalFilename:   primarySample.OriginalFilename,
		SHA256:             primarySample.SHA256,
		SizeBytes:          primarySample.SizeBytes,
		FileType:           primarySample.Type,
		AcquiredAt:         primarySample.AcquiredAt.UTC().Format(time.RFC3339),
		Source:             primarySample.Source,
		VerificationStatus: string(primarySample.VerificationStatus),
	}
	rep.EvidenceProvenance = ProvenanceSection{Items: provItems}

	// Stage 6 Execution Jobs (case-scoped)
	jobs := g.loadCaseExecutions(caseID, execID)
	execCompleted := false
	if len(jobs) > 0 {
		execItems := make([]ExecutionItem, 0, len(jobs))
		for _, j := range jobs {
			if j.State == execution.StateCompleted {
				execCompleted = true
			}
			var started, finished string
			if j.StartedAt != nil {
				started = j.StartedAt.UTC().Format(time.RFC3339)
			}
			if j.FinishedAt != nil {
				finished = j.FinishedAt.UTC().Format(time.RFC3339)
			}
			lim := j.Error
			if j.CleanupError != "" {
				lim = strings.TrimSpace(lim + " cleanup_error=" + j.CleanupError)
			}
			execItems = append(execItems, ExecutionItem{
				ExecutionID:       string(j.ExecutionID),
				RuntimeBackend:    g.cfg.Sandbox.Runtime,
				LifecycleState:    string(j.State),
				IsolationVerified: j.NetworkID != "" && j.Error == "",
				TimedOut:          j.State == execution.StateTimedOut,
				StartedAt:         started,
				FinishedAt:        finished,
				Limitations:       lim,
			})
		}
		rep.Executions = &ExecutionsSection{Items: execItems}
	}

	// Stage 8 Telemetry, Correlations & Behavioral Records
	targetExecID := execID
	if targetExecID == "" && len(jobs) > 0 {
		targetExecID = string(jobs[0].ExecutionID)
	}
	events, corrs, behRecords, telPartial := g.loadStage8Data(caseID, targetExecID)
	procCount, fileCount, netCount, dnsCount := 0, 0, 0, 0
	for _, ev := range events {
		switch ev.Category {
		case "process":
			procCount++
		case "file":
			fileCount++
		case "network":
			netCount++
		}
		if strings.TrimSpace(ev.DNSQuery) != "" {
			dnsCount++
		}
	}
	coverageNote := fmt.Sprintf("Observed %d normalized events across %d correlations and %d behavioral records.", len(events), len(corrs), len(behRecords))
	if len(events) == 0 {
		coverageNote = "No normalized telemetry events were present for this case/execution; absence of telemetry is not proof of benignity."
	}
	rep.TelemetrySummary = TelemetrySummarySection{
		ProcessEventsCount:     procCount,
		FileEventsCount:        fileCount,
		NetworkEventsCount:     netCount,
		DNSObservationsCount:   dnsCount,
		CorrelationsCount:      len(corrs),
		BehavioralRecordsCount: len(behRecords),
		CoverageNotes:          coverageNote,
	}

	// Build factual Findings from Stage 8 behavioral records (bounded by MaxFindings)
	var findings []FindingItem
	for _, b := range behRecords {
		if len(findings) >= g.cfg.Report.MaxFindings {
			break
		}
		refs := make([]string, 0, len(b.SourceEvidenceIDs))
		for _, id := range b.SourceEvidenceIDs {
			refs = append(refs, string(id))
		}
		if len(refs) == 0 {
			refs = append(refs, string(primarySample.ID))
		}
		findings = append(findings, FindingItem{
			FindingID:                   b.RecordID,
			Category:                    strings.Join(b.RuleIDs, ","),
			Description:                 b.Summary,
			ObservationOrInterpretation: "observation",
			SourceSubsystem:             "stage8_correlation",
			Confidence:                  "factual_observation",
			Rationale:                   b.Provenance,
			EvidenceRefs:                refs,
			Limitations:                 b.Limitations,
		})
	}

	// Stage 9 Local Threat Intel matches (contextual only)
	if g.intelStore != nil && len(events) > 0 {
		var intelItems []ThreatIntelItem
		seenInd := make(map[string]struct{})
		for _, ev := range events {
			for _, cand := range []string{ev.DNSQuery, ev.NetworkEndpoint, ev.FileRef} {
				if cand == "" {
					continue
				}
				if _, ok := seenInd[cand]; ok {
					continue
				}
				seenInd[cand] = struct{}{}
				res, err := g.intelStore.Lookup(ctx, "", cand)
				if err != nil || !res.Matched {
					continue
				}
				for _, m := range res.Matches {
					intelItems = append(intelItems, ThreatIntelItem{
						RecordID:       m.Record.RecordID,
						Indicator:      res.NormalizedValue,
						IndicatorType:  string(res.IndicatorType),
						SourceID:       m.Record.SourceID,
						Freshness:      string(m.Freshness),
						Classification: m.Record.Classification,
						ContextualNote: "Contextual local intelligence only; not proof of maliciousness.",
					})
				}
			}
		}
		if len(intelItems) > 0 {
			rep.ThreatIntelligence = &ThreatIntelSection{Items: intelItems}
		}
	}

	// Stage 11 ATT&CK Mappings
	attackStatus := "unavailable"
	if g.attackMapper != nil && targetExecID != "" {
		if sets, err := g.attackMapper.ListMappings(ctx, targetExecID); err == nil && len(sets) > 0 {
			for _, s := range sets {
				if s.CaseID == caseID {
					attackStatus = "mapped:" + s.DatasetVersion
					var mItems []AttackMappingItem
					for _, mp := range s.Mappings {
						refs := append([]string{}, mp.EvidenceRefs...)
						if len(refs) == 0 {
							refs = append(refs, string(primarySample.ID))
						}
						mItems = append(mItems, AttackMappingItem{
							MappingID:      mp.MappingID,
							DatasetVersion: mp.DatasetVersion,
							TechniqueID:    mp.TechniqueID,
							TechniqueName:  mp.TechniqueName,
							Classification: string(mp.Classification),
							Confidence:     string(mp.Confidence),
							Rationale:      mp.Rationale,
							EvidenceRefs:   refs,
						})
					}
					if len(mItems) > 0 {
						rep.AttackMappings = &AttackMappingsSection{Items: mItems}
					}
					break
				}
			}
		}
	}

	// Stage 11 Risk Assessment
	riskStatus := "unavailable"
	if g.riskAssessor != nil && targetExecID != "" {
		if hist, err := g.riskAssessor.History(ctx, targetExecID); err == nil && len(hist) > 0 {
			for _, h := range hist {
				if h.CaseID == caseID && !h.Superseded {
					riskStatus = string(h.Status)
					scoreStr := ""
					if h.Score != nil {
						scoreStr = fmt.Sprintf("%.2f/100", *h.Score)
					}
					rep.RiskAssessment = &RiskAssessmentSection{
						AssessmentID:      h.AssessmentID,
						ModelVersion:      h.ModelVersion,
						Status:            string(h.Status),
						RiskCategory:      string(h.RiskCategory),
						Score:             scoreStr,
						Confidence:        string(h.Confidence),
						Uncertainty:       h.Uncertainty,
						Explanation:       h.Explanation,
						VerdictDisclaimer: h.VerdictDisclaimer,
						AssessedAt:        h.AssessedAt.UTC().Format(time.RFC3339),
					}
					break
				}
			}
		}
	}

	// Stage 10 AI Analysis (concise grounded summary & findings only, no hidden reasoning)
	aiStatus := "skipped_or_unavailable"
	if g.aiAnalyzer != nil {
		if analyses, err := g.aiAnalyzer.ListAnalyses(ctx); err == nil {
			for _, a := range analyses {
				if a.CaseID == caseID && (targetExecID == "" || a.ExecutionID == "" || a.ExecutionID == targetExecID) {
					aiStatus = string(a.Status)
					if a.Output != nil {
						rep.AIAnalysis = &AIAnalysisSection{
							AnalysisID:       a.AnalysisID,
							Backend:          a.Backend,
							Model:            a.Model,
							PromptVersion:    a.PromptVersion,
							RetrievalVersion: a.RetrievalVersion,
							Status:           string(a.Status),
							Summary:          a.Output.Summary,
							Uncertainty:      a.Output.Uncertainty,
							Limitations:      strings.Join(a.Output.Limitations, "; "),
						}
						for _, af := range a.Output.Findings {
							if len(findings) >= g.cfg.Report.MaxFindings {
								break
							}
							refs := append([]string{}, af.SupportingEvidenceRefs...)
							if len(refs) == 0 {
								refs = append(refs, string(primarySample.ID))
							}
							confText := strings.TrimSpace(af.ConfidenceExplanation)
							if confText == "" {
								confText = "model_interpretation_uncalibrated"
							}
							ratText := strings.TrimSpace(af.Title)
							if ratText == "" {
								ratText = "grounded_ai_finding"
							}
							findings = append(findings, FindingItem{
								FindingID:                   af.FindingID,
								Category:                    "ai_" + string(af.Classification),
								Description:                 af.FactualSummary,
								ObservationOrInterpretation: string(af.Classification),
								SourceSubsystem:             "stage10_local_ai",
								Confidence:                  confText,
								Rationale:                   ratText,
								EvidenceRefs:                refs,
								Limitations:                 strings.Join(af.Limitations, "; "),
							})
						}
					}
					break
				}
			}
		}
	}

	if len(findings) > 0 {
		rep.Findings = &FindingsSection{Items: findings}
	}

	// Completeness classification
	compStatus := "complete"
	var compNotes []string
	if !execCompleted || telPartial || aiStatus != string(ai.StatusCompleted) || attackStatus == "unavailable" || riskStatus != string(risk.StatusCompleted) || !allVerified {
		compStatus = "partial"
	}
	if len(events) == 0 && len(jobs) == 0 {
		compStatus = "incomplete"
		compNotes = append(compNotes, "No dynamic execution or telemetry was present; report covers static ingestion/provenance only.")
	}
	if !allVerified {
		compNotes = append(compNotes, "One or more evidence items are not in verified state.")
	}
	rep.Metadata.CompletenessStatus = compStatus
	rep.Completeness = CompletenessSection{
		ExecutionCompleted:        execCompleted,
		TelemetryPartial:          telPartial,
		AIAnalysisStatus:          aiStatus,
		AttackDatasetStatus:       attackStatus,
		RiskAssessmentStatus:      riskStatus,
		EvidenceIntegrityVerified: allVerified,
		Notes:                     compNotes,
	}

	// Serialize + canonical digest + XSD validation
	xmlBytes, digest, err := MarshalCanonicalAndDigest(rep)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal XML report: %w", err)
	}
	if err := ValidateXMLBytes(xmlBytes, g.cfg.Report.MaxReportBytes); err != nil {
		return nil, nil, fmt.Errorf("XSD validation failed: %w", err)
	}

	// Persist immutable report & detached metadata
	xmlPath := filepath.Join(g.reportDir, "reports", reportID+".xml")
	if err := writeImmutableFile(xmlPath, xmlBytes, 0o440); err != nil {
		return nil, nil, fmt.Errorf("persist XML report: %w", err)
	}

	if req.OutputPath != "" {
		if err := safeWriteOutputPath(req.OutputPath, xmlBytes); err != nil {
			return nil, nil, fmt.Errorf("write output path %q: %w", req.OutputPath, err)
		}
	}

	meta := &ReportMetadata{
		ReportID:           reportID,
		CaseID:             caseID,
		ExecutionID:        targetExecID,
		XMLPath:            xmlPath,
		ReportSHA256:       digest,
		SchemaVersion:      rep.SchemaVersion,
		GeneratorVersion:   rep.GeneratorVersion,
		CompletenessStatus: compStatus,
		ValidationStatus:   "xsd_valid",
		GeneratedAt:        now,
	}

	// Register derived evidence in Stage 3
	if acq, acqErr := g.evRepo.Acquire(ctx, evidence.AcquireRequest{
		CaseID:           interfaces.CaseID(caseID),
		Class:            evidence.ClassDerived,
		Type:             "forensic_xml_report",
		OriginalFilename: reportID + ".xml",
		AcquiredAt:       now,
		Provenance: evidence.Provenance{
			Source:    "report_generator",
			Method:    "stage12_xml_xsd_report",
			Actor:     "mantis",
			OriginRef: reportID,
		},
		ParentEvidenceID: primarySample.ID,
	}, bytes.NewReader(xmlBytes)); acqErr == nil {
		meta.DerivedEvidenceID = string(acq.Record.ID)
	}

	metaBytes, _ := json.MarshalIndent(meta, "", "  ")
	metaBytes = append(metaBytes, '\n')
	if err := writeImmutableFile(filepath.Join(g.reportDir, "reports", reportID+".meta.json"), metaBytes, 0o440); err != nil {
		return nil, nil, fmt.Errorf("persist report metadata: %w", err)
	}

	return meta, xmlBytes, nil
}

// ValidateXMLFile reads an untrusted XML file safely and validates it against the embedded XSD.
func (g *Generator) ValidateXMLFile(path string) error {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" || hasUnsafePath(trimmed) {
		return fmt.Errorf("invalid XML path %q", path)
	}
	info, err := os.Lstat(trimmed)
	if err != nil {
		return fmt.Errorf("stat XML file %q: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("XML path %q must be a regular non-symlink file", path)
	}
	if info.Size() > g.cfg.Report.MaxReportBytes {
		return fmt.Errorf("XML file size %d exceeds max_report_bytes %d", info.Size(), g.cfg.Report.MaxReportBytes)
	}
	f, err := os.OpenFile(trimmed, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, g.cfg.Report.MaxReportBytes+1))
	if err != nil {
		return err
	}
	return ValidateXMLBytes(raw, g.cfg.Report.MaxReportBytes)
}

// VerifyReport checks both XSD validity and canonical SHA-256 integrity of a stored report.
func (g *Generator) VerifyReport(ctx context.Context, reportID string) (*VerifyResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	meta, err := g.InspectReport(ctx, reportID)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(meta.XMLPath)
	if err != nil {
		return nil, fmt.Errorf("read report XML %q: %w", meta.XMLPath, err)
	}
	res := &VerifyResult{
		ReportID:  meta.ReportID,
		CheckedAt: g.now(),
	}
	if xsdErr := ValidateXMLBytes(raw, g.cfg.Report.MaxReportBytes); xsdErr != nil {
		res.Error = xsdErr.Error()
		return res, xsdErr
	}
	res.ValidXSD = true

	claimed, ok, digErr := VerifyReportDigest(raw)
	res.ReportSHA256 = claimed
	if digErr != nil {
		res.Error = digErr.Error()
		return res, digErr
	}
	if !ok || claimed != meta.ReportSHA256 {
		res.Error = "report canonical SHA-256 digest mismatch"
		return res, errors.New(res.Error)
	}
	res.DigestValid = true
	return res, nil
}

// InspectReport loads persisted ReportMetadata by report ID.
func (g *Generator) InspectReport(ctx context.Context, reportID string) (*ReportMetadata, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	trimmed := strings.TrimSpace(reportID)
	if trimmed == "" || hasUnsafePath(trimmed) {
		return nil, fmt.Errorf("invalid report_id %q", reportID)
	}
	raw, err := os.ReadFile(filepath.Join(g.reportDir, "reports", trimmed+".meta.json"))
	if err != nil {
		return nil, fmt.Errorf("read report metadata %q: %w", trimmed, err)
	}
	var meta ReportMetadata
	if err := json.Unmarshal(raw, &meta); err != nil {
		return nil, err
	}
	return &meta, nil
}

// ListReports returns all persisted ReportMetadata records, optionally filtered by caseID (newest first).
func (g *Generator) ListReports(ctx context.Context, caseID string) ([]ReportMetadata, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	files, err := filepath.Glob(filepath.Join(g.reportDir, "reports", "*.meta.json"))
	if err != nil {
		return nil, err
	}
	var out []ReportMetadata
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var meta ReportMetadata
		if json.Unmarshal(raw, &meta) != nil {
			continue
		}
		if caseID == "" || meta.CaseID == caseID {
			out = append(out, meta)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].GeneratedAt.After(out[j].GeneratedAt)
	})
	return out, nil
}

func (g *Generator) loadCaseExecutions(caseID, targetExecID string) []execution.Job {
	execDir := strings.TrimSpace(g.cfg.Storage.ExecutionDir)
	if execDir == "" {
		return nil
	}
	var files []string
	if targetExecID != "" {
		files = []string{filepath.Join(execDir, "jobs", targetExecID, "job.json")}
	} else {
		files, _ = filepath.Glob(filepath.Join(execDir, "jobs", "*", "job.json"))
	}
	var out []execution.Job
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var j execution.Job
		if json.Unmarshal(raw, &j) == nil && string(j.CaseID) == caseID {
			out = append(out, j)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ExecutionID < out[j].ExecutionID
	})
	return out
}

func (g *Generator) loadStage8Data(caseID, execID string) ([]correlation.NormalizedEvent, []correlation.Correlation, []correlation.BehavioralRecord, bool) {
	if execID == "" || g.cfg.Storage.ProcessingDir == "" {
		return nil, nil, nil, true
	}
	base := filepath.Join(filepath.Clean(g.cfg.Storage.ProcessingDir), "executions", execID)
	partial := false

	var events []correlation.NormalizedEvent
	if raw, err := os.ReadFile(filepath.Join(base, "normalized-events.json")); err == nil {
		var parsed []correlation.NormalizedEvent
		if json.Unmarshal(raw, &parsed) == nil {
			for _, ev := range parsed {
				if string(ev.CaseID) == caseID {
					events = append(events, ev)
				}
			}
		}
	} else {
		partial = true
	}

	var corrs []correlation.Correlation
	if raw, err := os.ReadFile(filepath.Join(base, "correlations.json")); err == nil {
		var parsed []correlation.Correlation
		if json.Unmarshal(raw, &parsed) == nil {
			for _, c := range parsed {
				if string(c.CaseID) == caseID {
					corrs = append(corrs, c)
				}
			}
		}
	}

	var beh []correlation.BehavioralRecord
	if raw, err := os.ReadFile(filepath.Join(base, "behavioral-records.json")); err == nil {
		var parsed []correlation.BehavioralRecord
		if json.Unmarshal(raw, &parsed) == nil {
			for _, b := range parsed {
				if string(b.CaseID) == caseID {
					beh = append(beh, b)
				}
			}
		}
	}

	return events, corrs, beh, partial
}

func safeWriteOutputPath(path string, data []byte) error {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" || hasUnsafePath(trimmed) {
		return fmt.Errorf("unsafe output path %q", path)
	}
	if info, err := os.Lstat(trimmed); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to write to symlink %q", path)
		}
		return fmt.Errorf("refusing to overwrite existing file %q", path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return writeImmutableFile(trimmed, data, 0o640)
}

func writeImmutableFile(path string, data []byte, mode os.FileMode) error {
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
	if err := tmp.Chmod(mode); err != nil {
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

func hasUnsafePath(s string) bool {
	if strings.ContainsRune(s, 0) {
		return true
	}
	for _, seg := range strings.Split(filepath.ToSlash(s), "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func newReportID(now time.Time) string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("RPT-%s-%s", now.UTC().Format("20060102T150405Z"), hex.EncodeToString(b[:]))
}
