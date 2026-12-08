package tools

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/attack"
	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/datalake"
	"github.com/GAURAVVV30/Mantis/internal/detonation"
	"github.com/GAURAVVV30/Mantis/internal/evidence"
	"github.com/GAURAVVV30/Mantis/internal/forensics"
	"github.com/GAURAVVV30/Mantis/internal/intel"
	"github.com/GAURAVVV30/Mantis/internal/interfaces"
	"github.com/GAURAVVV30/Mantis/internal/report"
	"github.com/GAURAVVV30/Mantis/internal/staticanalysis"
	"github.com/GAURAVVV30/Mantis/internal/yara"
)

var (
	ErrUnknownTool      = errors.New("unknown or disallowed tool")
	ErrInvalidArguments = errors.New("invalid tool arguments")
	ErrUnauthorizedTool = errors.New("tool execution not authorized by policy")
	ErrUnsafePath       = errors.New("unsafe or out-of-scope file path")
	ErrHashMismatch     = errors.New("artifact SHA-256 verification failed")
)

// ToolSpec describes a Granite-callable tool using Ollama /api/chat JSON Schema format.
type ToolSpec struct {
	Type     string       `json:"type"` // "function"
	Function ToolFunction `json:"function"`
}

// ToolFunction defines the typed function contract.
type ToolFunction struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Parameters  map[string]any `json:"parameters"`
}

// ExecutionContext binds a tool call to an authorized investigation, case, and policy bounds.
type ExecutionContext struct {
	InvestigationID string
	CaseID          string
	AuthorizedBy    string // human/operator; AI cannot self-authorize sandbox detonation
	AllowSandbox    bool
	ApprovedRoots   []string
	ToolTimeout     time.Duration
}

// ToolCallRequest represents a validated call to the Go registry.
type ToolCallRequest struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

// ToolCallResult captures structured output, provenance, and evidence reference.
type ToolCallResult struct {
	ToolName         string         `json:"tool_name"`
	Success          bool           `json:"success"`
	ObservationClass string         `json:"observation_class"` // directly_observed, derived, retrieved, simulated
	EvidenceID       string         `json:"evidence_id,omitempty"`
	DurationMS       int64          `json:"duration_ms"`
	Data             map[string]any `json:"data,omitempty"`
	Error            string         `json:"error,omitempty"`
	ErrorCategory    string         `json:"error_category,omitempty"`
}

// KnowledgeSearcher abstracts hybrid RAG + intel lookup so tools stay decoupled from RAG internals.
type KnowledgeSearcher interface {
	Search(ctx context.Context, query string, topK int) (map[string]any, error)
}

// Registry is the single authoritative Go tool registry and policy gate.
type Registry struct {
	mu           sync.RWMutex
	cfg          config.Config
	evRepo       evidence.Repository
	intelStore   *intel.Store
	attackMapper *attack.Mapper
	reportGen    *report.Generator
	detCtrl      *detonation.Controller
	ragSearcher  KnowledgeSearcher
	yaraRules    []*yara.CompiledRule
	auditPath    string
}

// NewRegistry initializes the unified MANTIS tool registry.
func NewRegistry(
	cfg config.Config,
	evRepo evidence.Repository,
	intelStore *intel.Store,
	attackMapper *attack.Mapper,
	reportGen *report.Generator,
	detCtrl *detonation.Controller,
	ragSearcher KnowledgeSearcher,
	yaraRules []*yara.CompiledRule,
) *Registry {
	auditDir := filepath.Join(filepath.Clean(cfg.Storage.AIDir), "tool_audit")
	_ = os.MkdirAll(auditDir, 0o750)
	return &Registry{
		cfg:          cfg,
		evRepo:       evRepo,
		intelStore:   intelStore,
		attackMapper: attackMapper,
		reportGen:    reportGen,
		detCtrl:      detCtrl,
		ragSearcher:  ragSearcher,
		yaraRules:    yaraRules,
		auditPath:    filepath.Join(auditDir, "tool_calls.jsonl"),
	}
}

// SetYaraRules updates loaded compiled YARA/Signator rules.
func (r *Registry) SetYaraRules(rules []*yara.CompiledRule) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.yaraRules = append([]*yara.CompiledRule(nil), rules...)
}

// Specs returns the allowlisted tool specifications for Granite /api/chat.
func (r *Registry) Specs() []ToolSpec {
	return []ToolSpec{
		{
			Type: "function",
			Function: ToolFunction{
				Name:        "inspect_artifact",
				Description: "Run bounded static forensic analysis (hashes, file type, PE/ELF headers, sections, entropy, imports, strings, PE certificate, archive metadata) on an approved artifact path.",
				Parameters: map[string]any{
					"type": "object",
					"properties": map[string]any{
						"artifact_path":   map[string]any{"type": "string", "description": "Approved path to artifact"},
						"expected_sha256": map[string]any{"type": "string", "description": "Optional expected SHA-256 hex"},
					},
					"required": []string{"artifact_path"},
				},
			},
		},
		{
			Type: "function",
			Function: ToolFunction{
				Name:        "scan_yara_rules",
				Description: "Scan an approved artifact against loaded YARA and Malpedia Signator rules.",
				Parameters: map[string]any{
					"type": "object",
					"properties": map[string]any{
						"artifact_path": map[string]any{"type": "string"},
					},
					"required": []string{"artifact_path"},
				},
			},
		},
		{
			Type: "function",
			Function: ToolFunction{
				Name:        "analyze_forensic_artifact",
				Description: "Inspect specialized forensic artifacts (pcap, event_log, persistence, memory) safely.",
				Parameters: map[string]any{
					"type": "object",
					"properties": map[string]any{
						"artifact_path": map[string]any{"type": "string"},
						"artifact_kind": map[string]any{"type": "string", "enum": []string{"pcap", "event_log", "persistence", "memory"}},
					},
					"required": []string{"artifact_path", "artifact_kind"},
				},
			},
		},
		{
			Type: "function",
			Function: ToolFunction{
				Name:        "search_threat_intelligence",
				Description: "Query local hybrid RAG and threat intelligence (MITRE CTI, EMBER2024, Signator, MalwareBazaar, ThreatFox).",
				Parameters: map[string]any{
					"type": "object",
					"properties": map[string]any{
						"query": map[string]any{"type": "string"},
						"top_k": map[string]any{"type": "integer"},
					},
					"required": []string{"query"},
				},
			},
		},
		{
			Type: "function",
			Function: ToolFunction{
				Name:        "submit_to_sandbox",
				Description: "Submit an approved extracted artifact to the isolated Firecracker microVM sandbox (requires explicit operator authorization).",
				Parameters: map[string]any{
					"type": "object",
					"properties": map[string]any{
						"artifact_id":     map[string]any{"type": "string"},
						"evidence_id":     map[string]any{"type": "string"},
						"relative_path":   map[string]any{"type": "string"},
						"expected_sha256": map[string]any{"type": "string"},
						"mode":            map[string]any{"type": "string", "enum": []string{"observe_only", "exec_elf", "exec_pe_wine", "script_sandbox"}},
					},
					"required": []string{"artifact_id", "evidence_id", "relative_path", "expected_sha256"},
				},
			},
		},
		{
			Type: "function",
			Function: ToolFunction{
				Name:        "collect_sandbox_telemetry",
				Description: "Retrieve normalized behavioral timeline and manifest from a sandbox detonation job.",
				Parameters: map[string]any{
					"type": "object",
					"properties": map[string]any{
						"job_id": map[string]any{"type": "string"},
					},
					"required": []string{"job_id"},
				},
			},
		},
		{
			Type: "function",
			Function: ToolFunction{
				Name:        "correlate_findings",
				Description: "Correlate static, dynamic, and YARA observations within the current case.",
				Parameters: map[string]any{
					"type": "object",
					"properties": map[string]any{
						"indicators": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					},
					"required": []string{"indicators"},
				},
			},
		},
		{
			Type: "function",
			Function: ToolFunction{
				Name:        "map_findings_to_mitre",
				Description: "Map observed case evidence to MITRE ATT&CK techniques.",
				Parameters: map[string]any{
					"type": "object",
					"properties": map[string]any{
						"execution_id": map[string]any{"type": "string"},
					},
				},
			},
		},
		{
			Type: "function",
			Function: ToolFunction{
				Name:        "generate_forensic_report",
				Description: "Generate and XSD-validate the Stage 12 XML forensic report for the current case.",
				Parameters: map[string]any{
					"type": "object",
					"properties": map[string]any{
						"execution_id": map[string]any{"type": "string"},
					},
				},
			},
		},
	}
}

// Execute validates and executes a single tool call strictly under Go policy enforcement.
func (r *Registry) Execute(ctx context.Context, execCtx ExecutionContext, call ToolCallRequest) ToolCallResult {
	start := time.Now()
	timeout := execCtx.ToolTimeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	tCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var res ToolCallResult
	switch call.Name {
	case "inspect_artifact":
		res = r.execInspectArtifact(tCtx, execCtx, call.Arguments)
	case "scan_yara_rules":
		res = r.execScanYara(tCtx, execCtx, call.Arguments)
	case "analyze_forensic_artifact":
		res = r.execForensicArtifact(tCtx, execCtx, call.Arguments)
	case "search_threat_intelligence":
		res = r.execSearchIntel(tCtx, call.Arguments)
	case "submit_to_sandbox":
		res = r.execSubmitSandbox(tCtx, execCtx, call.Arguments)
	case "collect_sandbox_telemetry":
		res = r.execCollectTelemetry(tCtx, execCtx, call.Arguments)
	case "correlate_findings":
		res = r.execCorrelate(tCtx, execCtx, call.Arguments)
	case "map_findings_to_mitre":
		res = r.execMapAttack(tCtx, execCtx, call.Arguments)
	case "generate_forensic_report":
		res = r.execGenerateReport(tCtx, execCtx, call.Arguments)
	default:
		res = ToolCallResult{
			ToolName:      call.Name,
			Success:       false,
			ErrorCategory: "unknown_tool",
			Error:         fmt.Errorf("%w: %s", ErrUnknownTool, call.Name).Error(),
		}
	}

	res.ToolName = call.Name
	res.DurationMS = time.Since(start).Milliseconds()

	if res.Success && r.evRepo != nil && execCtx.CaseID != "" {
		if b, err := json.MarshalIndent(res.Data, "", "  "); err == nil {
			if acq, aErr := r.evRepo.Acquire(tCtx, evidence.AcquireRequest{
				CaseID:           interfaces.CaseID(execCtx.CaseID),
				Class:            evidence.ClassDerived,
				Type:             "tool_output_" + call.Name,
				OriginalFilename: call.Name + ".json",
				AcquiredAt:       time.Now().UTC(),
				Provenance: evidence.Provenance{
					Source: "mantis_tool_registry", Method: call.Name, Actor: "mantis", OriginRef: execCtx.InvestigationID,
				},
			}, bytes.NewReader(b)); aErr == nil {
				res.EvidenceID = string(acq.Record.ID)
			}
		}
	}

	r.recordAudit(execCtx, call.Name, res)
	return res
}

func (r *Registry) execInspectArtifact(ctx context.Context, execCtx ExecutionContext, rawArgs json.RawMessage) ToolCallResult {
	var args struct {
		ArtifactPath   string `json:"artifact_path"`
		ExpectedSHA256 string `json:"expected_sha256"`
	}
	if err := decodeStrictArgs(rawArgs, &args); err != nil || strings.TrimSpace(args.ArtifactPath) == "" {
		return failResult("invalid_arguments", "artifact_path is required")
	}
	path, err := confineToApprovedRoots(execCtx.ApprovedRoots, args.ArtifactPath)
	if err != nil {
		return failResult("policy_path_violation", err.Error())
	}
	var preStat syscall.Stat_t
	_ = syscall.Lstat(path, &preStat)

	pipe := staticanalysis.NewPipeline(r.cfg.StaticAnalysis)
	rep, err := pipe.AnalyzeFile(ctx, staticanalysis.AnalyzeRequest{
		CaseID:         execCtx.CaseID,
		JobID:          execCtx.InvestigationID,
		ArtifactID:     filepath.Base(path),
		Path:           path,
		ExpectedSHA256: args.ExpectedSHA256,
	})
	if err != nil {
		return failResult("execution_error", err.Error())
	}
	if args.ExpectedSHA256 != "" && (rep.Hashes.InconsistentWithExpect || !strings.EqualFold(rep.Hashes.SHA256, strings.TrimSpace(args.ExpectedSHA256))) {
		return failResult("hash_mismatch", fmt.Sprintf("%s: expected %s got %s", ErrHashMismatch.Error(), args.ExpectedSHA256, rep.Hashes.SHA256))
	}
	var postStat syscall.Stat_t
	if lErr := syscall.Lstat(path, &postStat); lErr != nil || preStat.Ino != postStat.Ino || preStat.Dev != postStat.Dev {
		return failResult("policy_path_violation", "file identity changed during inspection (TOCTOU)")
	}

	data := map[string]any{
		"report": rep,
	}
	if cert, cErr := forensics.InspectPECertificate(ctx, path); cErr == nil {
		data["pe_certificate"] = cert
	}
	if arch, aErr := forensics.InspectArchiveMetadata(ctx, path); aErr == nil {
		data["archive_metadata"] = arch
	}
	return ToolCallResult{Success: true, ObservationClass: "directly_observed", Data: data}
}

func (r *Registry) execScanYara(ctx context.Context, execCtx ExecutionContext, rawArgs json.RawMessage) ToolCallResult {
	var args struct {
		ArtifactPath string `json:"artifact_path"`
	}
	if err := decodeStrictArgs(rawArgs, &args); err != nil || strings.TrimSpace(args.ArtifactPath) == "" {
		return failResult("invalid_arguments", "artifact_path is required")
	}
	path, err := confineToApprovedRoots(execCtx.ApprovedRoots, args.ArtifactPath)
	if err != nil {
		return failResult("policy_path_violation", err.Error())
	}
	r.mu.RLock()
	rules := r.yaraRules
	r.mu.RUnlock()
	matches, err := yara.ScanFile(ctx, path, rules)
	if err != nil {
		return failResult("execution_error", err.Error())
	}
	return ToolCallResult{
		Success:          true,
		ObservationClass: "directly_observed",
		Data: map[string]any{
			"rules_evaluated": len(rules),
			"match_count":     len(matches),
			"matches":         matches,
		},
	}
}

func (r *Registry) execForensicArtifact(ctx context.Context, execCtx ExecutionContext, rawArgs json.RawMessage) ToolCallResult {
	var args struct {
		ArtifactPath string `json:"artifact_path"`
		ArtifactKind string `json:"artifact_kind"`
	}
	if err := decodeStrictArgs(rawArgs, &args); err != nil || args.ArtifactPath == "" {
		return failResult("invalid_arguments", "artifact_path and artifact_kind are required")
	}
	path, err := confineToApprovedRoots(execCtx.ApprovedRoots, args.ArtifactPath)
	if err != nil {
		return failResult("policy_path_violation", err.Error())
	}
	var out any
	switch args.ArtifactKind {
	case "pcap":
		out, err = forensics.InspectPCAP(ctx, path)
	case "event_log":
		out, err = forensics.InspectEventLogs(ctx, path)
	case "persistence":
		out, err = forensics.InspectPersistence(ctx, path)
	case "memory":
		out, err = forensics.InspectMemoryDump(ctx, path)
	default:
		return failResult("invalid_arguments", "unsupported artifact_kind")
	}
	if err != nil {
		return failResult("execution_error", err.Error())
	}
	return ToolCallResult{Success: true, ObservationClass: "directly_observed", Data: map[string]any{"artifact_kind": args.ArtifactKind, "summary": out}}
}

func (r *Registry) execSearchIntel(ctx context.Context, rawArgs json.RawMessage) ToolCallResult {
	var args struct {
		Query string `json:"query"`
		TopK  int    `json:"top_k"`
	}
	if err := decodeStrictArgs(rawArgs, &args); err != nil || strings.TrimSpace(args.Query) == "" {
		return failResult("invalid_arguments", "query is required")
	}
	topK := args.TopK
	if topK <= 0 || topK > 20 {
		topK = 6
	}
	data := map[string]any{"query": args.Query}
	if r.ragSearcher != nil {
		res, err := r.ragSearcher.Search(ctx, args.Query, topK)
		if err != nil {
			return failResult("execution_error", err.Error())
		}
		data["rag"] = res
	} else if r.intelStore != nil {
		matches, err := r.intelStore.Lookup(ctx, intel.IndicatorSHA256, args.Query)
		if err != nil {
			return failResult("execution_error", err.Error())
		}
		data["intel_matches"] = matches
	}
	return ToolCallResult{Success: true, ObservationClass: "retrieved", Data: data}
}

func (r *Registry) execSubmitSandbox(ctx context.Context, execCtx ExecutionContext, rawArgs json.RawMessage) ToolCallResult {
	if !execCtx.AllowSandbox || strings.TrimSpace(execCtx.AuthorizedBy) == "" || strings.HasPrefix(strings.ToLower(execCtx.AuthorizedBy), "ai:") {
		return failResult("unauthorized", ErrUnauthorizedTool.Error())
	}
	if r.detCtrl == nil {
		return failResult("unavailable", "sandbox detonation controller is not configured")
	}
	var args struct {
		ArtifactID     string `json:"artifact_id"`
		EvidenceID     string `json:"evidence_id"`
		RelativePath   string `json:"relative_path"`
		ExpectedSHA256 string `json:"expected_sha256"`
		Mode           string `json:"mode"`
	}
	if err := decodeStrictArgs(rawArgs, &args); err != nil || args.ArtifactID == "" || args.EvidenceID == "" || args.ExpectedSHA256 == "" {
		return failResult("invalid_arguments", "artifact_id, evidence_id, relative_path, expected_sha256 are required")
	}
	mode := detonation.ExecutionMode(args.Mode)
	if mode == "" {
		mode = detonation.ModeObserveOnly
	}
	job, err := r.detCtrl.RequestDetonation(ctx, detonation.DetonationRequest{
		Policy: detonation.ExecutionPolicy{
			PolicyVersion:             r.cfg.Detonation.PolicyVersion,
			CaseID:                    execCtx.CaseID,
			ArtifactID:                args.ArtifactID,
			EvidenceID:                args.EvidenceID,
			GuestImageID:              "mantis-guest-v1",
			AllowedMode:               mode,
			VCPUs:                     1,
			MemoryMB:                  256,
			DiskMB:                    512,
			MaxRuntime:                r.cfg.Detonation.DefaultTimeout,
			NetworkSimulationRequired: true,
			TelemetryRequired:         true,
			AbortOnTelemetryLoss:      r.cfg.Detonation.AbortOnTelemetryLoss,
			AuthorizedBy:              execCtx.AuthorizedBy,
		},
		RelativePath:   args.RelativePath,
		ExpectedSHA256: args.ExpectedSHA256,
	})
	if err != nil {
		return failResult("sandbox_error", err.Error())
	}
	return ToolCallResult{Success: true, ObservationClass: "simulated", Data: map[string]any{"job": job}}
}

func (r *Registry) execCollectTelemetry(ctx context.Context, execCtx ExecutionContext, rawArgs json.RawMessage) ToolCallResult {
	if r.detCtrl == nil {
		return failResult("unavailable", "detonation controller is not configured")
	}
	var args struct {
		JobID string `json:"job_id"`
	}
	if err := decodeStrictArgs(rawArgs, &args); err != nil || strings.TrimSpace(args.JobID) == "" {
		return failResult("invalid_arguments", "job_id is required")
	}
	st, err := r.detCtrl.GetDetonationStatus(ctx, args.JobID)
	if err != nil {
		return failResult("not_found", err.Error())
	}
	if execCtx.CaseID != "" && st.CaseID != execCtx.CaseID {
		return failResult("cross_case_violation", "detonation job belongs to a different case")
	}
	tl, err := r.detCtrl.RetrieveBehaviorTimeline(ctx, args.JobID)
	if err != nil {
		return failResult("not_found", err.Error())
	}
	return ToolCallResult{Success: true, ObservationClass: "derived", Data: map[string]any{"job_id": args.JobID, "events": tl}}
}

func (r *Registry) execCorrelate(ctx context.Context, execCtx ExecutionContext, rawArgs json.RawMessage) ToolCallResult {
	var args struct {
		Indicators []string `json:"indicators"`
	}
	if err := decodeStrictArgs(rawArgs, &args); err != nil {
		return failResult("invalid_arguments", "invalid indicators")
	}
	now := time.Now().UTC()
	var events []datalake.CanonicalEvent
	for i, ind := range args.Indicators {
		events = append(events, datalake.CanonicalEvent{
			EventID:            fmt.Sprintf("ind-%d", i+1),
			CaseID:             execCtx.CaseID,
			AnalysisJobID:      execCtx.InvestigationID,
			ArtifactID:         execCtx.InvestigationID,
			EventType:          "indicator",
			EventCategory:      "process",
			IngestionTimestamp: now,
			Source:             "agent_correlation_input",
			TrustLevel:         datalake.TrustDerived,
			SchemaVersion:      datalake.CanonicalSchemaVersion,
			Attributes:         map[string]string{"indicator": ind},
		})
	}
	return ToolCallResult{
		Success:          true,
		ObservationClass: "derived",
		Data: map[string]any{
			"indicator_count": len(args.Indicators),
			"events_assessed": len(events),
		},
	}
}

func (r *Registry) execMapAttack(ctx context.Context, execCtx ExecutionContext, rawArgs json.RawMessage) ToolCallResult {
	if r.attackMapper == nil {
		return failResult("unavailable", "attack mapper not configured")
	}
	var args struct {
		ExecutionID string `json:"execution_id"`
	}
	_ = decodeStrictArgs(rawArgs, &args)
	res, err := r.attackMapper.MapExecution(ctx, execCtx.CaseID, args.ExecutionID, nil)
	if err != nil {
		return failResult("execution_error", err.Error())
	}
	return ToolCallResult{Success: true, ObservationClass: "derived", Data: map[string]any{"attack_mapping": res}}
}

func (r *Registry) execGenerateReport(ctx context.Context, execCtx ExecutionContext, rawArgs json.RawMessage) ToolCallResult {
	if r.reportGen == nil {
		return failResult("unavailable", "report generator not configured")
	}
	var args struct {
		ExecutionID string `json:"execution_id"`
	}
	_ = decodeStrictArgs(rawArgs, &args)
	gen, _, err := r.reportGen.GenerateReport(ctx, report.GenerateRequest{
		CaseID:      execCtx.CaseID,
		ExecutionID: args.ExecutionID,
	})
	if err != nil {
		return failResult("execution_error", err.Error())
	}
	return ToolCallResult{Success: true, ObservationClass: "derived", Data: map[string]any{"report": gen}}
}

func decodeStrictArgs(raw json.RawMessage, dst any) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

func failResult(cat, msg string) ToolCallResult {
	return ToolCallResult{Success: false, ErrorCategory: cat, Error: msg}
}

func confineToApprovedRoots(roots []string, candidate string) (string, error) {
	if strings.ContainsRune(candidate, '\x00') {
		return "", fmt.Errorf("%w: NUL byte", ErrUnsafePath)
	}
	norm := strings.ReplaceAll(candidate, "\\", "/")
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".." {
			return "", fmt.Errorf("%w: '..' traversal rejected", ErrUnsafePath)
		}
	}
	absCand, err := filepath.Abs(candidate)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrUnsafePath, err)
	}
	if fi, err := os.Lstat(absCand); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%w: symlink rejected", ErrUnsafePath)
	}
	// Also resolve parent directory symlinks to prevent symlinked-directory escapes.
	evalParent, err := filepath.EvalSymlinks(filepath.Dir(absCand))
	if err != nil {
		return "", fmt.Errorf("%w: invalid parent directory: %v", ErrUnsafePath, err)
	}
	resolvedCand := filepath.Join(evalParent, filepath.Base(absCand))
	if len(roots) == 0 {
		return "", fmt.Errorf("%w: no approved roots configured", ErrUnsafePath)
	}
	for _, root := range roots {
		absRoot, err := filepath.Abs(root)
		if err != nil {
			continue
		}
		if evalRoot, rErr := filepath.EvalSymlinks(absRoot); rErr == nil {
			absRoot = evalRoot
		}
		rel, err := filepath.Rel(absRoot, resolvedCand)
		if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return resolvedCand, nil
		}
	}
	return "", fmt.Errorf("%w: path %q outside approved roots", ErrUnsafePath, absCand)
}

func verifyFileSHA256(path, expectedHex string) error {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("%w: target is not a regular file", ErrUnsafePath)
	}
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, 128<<20)); err != nil {
		return err
	}
	got := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(got, strings.TrimSpace(expectedHex)) {
		return fmt.Errorf("%w: expected %s got %s", ErrHashMismatch, expectedHex, got)
	}
	return nil
}

func (r *Registry) recordAudit(execCtx ExecutionContext, tool string, res ToolCallResult) {
	entry := map[string]any{
		"timestamp":        time.Now().UTC(),
		"investigation_id": execCtx.InvestigationID,
		"case_id":          execCtx.CaseID,
		"tool":             tool,
		"success":          res.Success,
		"error_category":   res.ErrorCategory,
		"evidence_id":      res.EvidenceID,
		"duration_ms":      res.DurationMS,
	}
	b, err := json.Marshal(entry)
	if err != nil {
		return
	}
	f, err := os.OpenFile(r.auditPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(b, '\n'))
}
