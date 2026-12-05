package correlation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/evidence"
	"github.com/GAURAVVV30/Mantis/internal/execution"
	"github.com/GAURAVVV30/Mantis/internal/interfaces"
	"github.com/GAURAVVV30/Mantis/internal/logger"
	"github.com/GAURAVVV30/Mantis/internal/telemetry"
)

const (
	procDirMode  = 0o700
	procFileMode = 0o600
)

// Processor executes the deterministic Stage 8 normalization and correlation pipeline.
type Processor struct {
	cfg           config.ProcessingConfig
	processingDir string
	evidence      evidence.Repository
	execution     *execution.Controller
	telemetry     *telemetry.Manager
	log           *slog.Logger
	sem           chan struct{}
	mu            sync.Mutex
}

// NewProcessor constructs a Stage 8 Processor.
func NewProcessor(
	cfg config.Config,
	log *slog.Logger,
	evStore evidence.Repository,
	execCtrl *execution.Controller,
	telMgr *telemetry.Manager,
) (*Processor, error) {
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid configuration: %w", err)
	}
	if evStore == nil {
		return nil, errors.New("evidence repository must not be nil")
	}

	absDir, err := filepath.Abs(cfg.Storage.ProcessingDir)
	if err != nil {
		return nil, fmt.Errorf("resolve processing_dir: %w", err)
	}
	execRoot := filepath.Join(absDir, "executions")
	for _, d := range []string{absDir, execRoot} {
		if err := ensureSafeDir(d); err != nil {
			return nil, err
		}
	}

	return &Processor{
		cfg:           cfg.Processing,
		processingDir: absDir,
		evidence:      evStore,
		execution:     execCtrl,
		telemetry:     telMgr,
		log:           logger.WithComponent(log, "telemetry-processor"),
		sem:           make(chan struct{}, cfg.Processing.MaxConcurrentJobs),
	}, nil
}

// ProcessExecution loads raw telemetry evidence for execID, normalizes and correlates events,
// persists outputs, and registers derived evidence without duplicating identical runs.
func (p *Processor) ProcessExecution(ctx context.Context, execID interfaces.ExecutionID) (Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := validateExecutionID(execID); err != nil {
		return Result{}, fmt.Errorf("%w: %v", ErrInvalidExecutionID, err)
	}

	select {
	case p.sem <- struct{}{}:
		defer func() { <-p.sem }()
	default:
		return Result{}, ErrTooManyConcurrentJobs
	}

	procCtx, cancel := context.WithTimeout(ctx, p.cfg.ProcessingTimeout)
	defer cancel()

	caseID, rawEvID, sumEvID, err := p.resolveTelemetryEvidence(procCtx, execID)
	if err != nil {
		return Result{}, err
	}

	if err := p.evidence.Verify(procCtx, rawEvID); err != nil {
		return Result{}, fmt.Errorf("verify raw telemetry evidence %s: %w", rawEvID, err)
	}

	insp, err := p.evidence.Inspect(procCtx, rawEvID)
	if err != nil {
		return Result{}, err
	}
	cfgDigest := configDigest(p.cfg)

	// Idempotent reprocessing: return existing verified result if input SHA256 and config match.
	if existing, ok := p.tryLoadIdempotent(procCtx, execID, insp.Record.SHA256, cfgDigest); ok {
		return existing, nil
	}

	var sourceLoss *telemetry.LossSummary
	if sumEvID != "" {
		if rc, _, sumErr := p.evidence.Retrieve(procCtx, sumEvID, "telemetry-processor"); sumErr == nil {
			var doc struct {
				Loss telemetry.LossSummary `json:"loss"`
			}
			_ = json.NewDecoder(rc).Decode(&doc)
			_ = rc.Close()
			sourceLoss = &doc.Loss
		}
	}

	rc, _, err := p.evidence.Retrieve(procCtx, rawEvID, "telemetry-processor")
	if err != nil {
		return Result{}, fmt.Errorf("retrieve raw telemetry %s: %w", rawEvID, err)
	}
	defer func() { _ = rc.Close() }()

	normOut, err := NormalizeStream(procCtx, rc, rawEvID, insp.Record.SHA256, caseID, execID, p.cfg)
	if err != nil {
		return Result{}, err
	}

	correlations, behaviors, corrTruncated := Correlate(normOut.Events, caseID, execID, rawEvID, p.cfg)
	truncated := normOut.Truncated || corrTruncated

	state := "complete"
	if truncated {
		state = "truncated"
	} else if normOut.MalformedCount > 0 || normOut.UnsupportedSchemaCount > 0 || (sourceLoss != nil && !sourceLoss.Complete) {
		state = "partial"
	}

	status := ProcessingStatus{
		ExecutionID:            execID,
		CaseID:                 caseID,
		State:                  state,
		SourceEvidenceID:       rawEvID,
		SourceSHA256:           insp.Record.SHA256,
		ConfigDigest:           cfgDigest,
		ProcessingVersion:      ProcessingVersion,
		ProcessedAt:            time.Now().UTC(),
		InputBytes:             normOut.InputBytes,
		TotalLinesRead:         normOut.TotalLinesRead,
		NormalizedCount:        len(normOut.Events),
		DuplicateCount:         normOut.DuplicateCount,
		MalformedCount:         normOut.MalformedCount,
		UnsupportedSchemaCount: normOut.UnsupportedSchemaCount,
		SequenceGaps:           normOut.SequenceGaps,
		ClockSkewCount:         normOut.ClockSkewCount,
		OrderingUncertain:      normOut.OrderingUncertain,
		CorrelationCount:       len(correlations),
		BehavioralRecordCount:  len(behaviors),
		SourceLoss:             sourceLoss,
		Errors:                 normOut.Errors,
		Truncated:              truncated,
	}

	// Register derived artifacts in Stage 3 evidence store.
	derivedIDs, err := p.registerDerivedArtifacts(procCtx, caseID, execID, rawEvID, normOut.Events, correlations, behaviors)
	if err != nil {
		return Result{}, err
	}
	status.DerivedEvidenceIDs = derivedIDs

	res := Result{
		Status:           status,
		NormalizedEvents: normOut.Events,
		Correlations:     correlations,
		Behaviors:        behaviors,
	}

	if err := p.persistResult(execID, res); err != nil {
		return Result{}, err
	}

	p.log.Info("telemetry_processing_completed",
		slog.String("execution_id", string(execID)),
		slog.String("case_id", string(caseID)),
		slog.String("state", status.State),
		slog.Int("normalized", status.NormalizedCount),
		slog.Int("correlations", status.CorrelationCount),
		slog.Int("behaviors", status.BehavioralRecordCount),
	)
	return res, nil
}

// Status returns persisted ProcessingStatus for execID without triggering processing.
func (p *Processor) Status(ctx context.Context, execID interfaces.ExecutionID) (ProcessingStatus, error) {
	if ctx != nil && ctx.Err() != nil {
		return ProcessingStatus{}, ctx.Err()
	}
	if err := validateExecutionID(execID); err != nil {
		return ProcessingStatus{}, fmt.Errorf("%w: %v", ErrInvalidExecutionID, err)
	}
	var st ProcessingStatus
	if err := readJSONFile(filepath.Join(p.execDir(execID), "processing-status.json"), &st); err != nil {
		return ProcessingStatus{}, err
	}
	return st, nil
}

// Correlations returns persisted correlations for execID without triggering processing.
func (p *Processor) Correlations(ctx context.Context, execID interfaces.ExecutionID) ([]Correlation, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err := validateExecutionID(execID); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidExecutionID, err)
	}
	var out []Correlation
	if err := readJSONFile(filepath.Join(p.execDir(execID), "correlations.json"), &out); err != nil {
		return nil, err
	}
	return out, nil
}

// Behaviors returns persisted behavioral records for execID without triggering processing.
func (p *Processor) Behaviors(ctx context.Context, execID interfaces.ExecutionID) ([]BehavioralRecord, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err := validateExecutionID(execID); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidExecutionID, err)
	}
	var out []BehavioralRecord
	if err := readJSONFile(filepath.Join(p.execDir(execID), "behavioral-records.json"), &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (p *Processor) resolveTelemetryEvidence(
	ctx context.Context,
	execID interfaces.ExecutionID,
) (interfaces.CaseID, interfaces.EvidenceID, interfaces.EvidenceID, error) {
	var caseID interfaces.CaseID
	var rawID, sumID interfaces.EvidenceID

	if p.telemetry != nil {
		if sess, err := p.telemetry.InspectSession(ctx, execID); err == nil {
			caseID = sess.CaseID
			rawID = sess.RawEvidenceID
			sumID = sess.SummaryEvidenceID
		}
	}

	if rawID == "" && p.execution != nil {
		if job, err := p.execution.Status(ctx, execID); err == nil {
			caseID = job.CaseID
			for _, evID := range job.CollectedEvidenceIDs {
				insp, inspErr := p.evidence.Inspect(ctx, evID)
				if inspErr != nil {
					continue
				}
				if insp.Record.Type == "telemetry_raw" {
					rawID = evID
				} else if insp.Record.Type == "telemetry_summary" {
					sumID = evID
				}
			}
		}
	}

	if rawID == "" {
		return "", "", "", fmt.Errorf("%w: %s", ErrNoTelemetryEvidence, execID)
	}
	return caseID, rawID, sumID, nil
}

func (p *Processor) tryLoadIdempotent(
	ctx context.Context,
	execID interfaces.ExecutionID,
	sourceSHA256 string,
	cfgDigest string,
) (Result, bool) {
	st, err := p.Status(ctx, execID)
	if err != nil {
		return Result{}, false
	}
	if st.SourceSHA256 != sourceSHA256 || st.ConfigDigest != cfgDigest || len(st.DerivedEvidenceIDs) == 0 {
		return Result{}, false
	}
	for _, evID := range st.DerivedEvidenceIDs {
		if p.evidence.Verify(ctx, evID) != nil {
			return Result{}, false
		}
	}
	cors, err := p.Correlations(ctx, execID)
	if err != nil {
		return Result{}, false
	}
	behs, err := p.Behaviors(ctx, execID)
	if err != nil {
		return Result{}, false
	}
	var norms []NormalizedEvent
	if err := readJSONFile(filepath.Join(p.execDir(execID), "normalized-events.json"), &norms); err != nil {
		return Result{}, false
	}
	return Result{
		Status:           st,
		NormalizedEvents: norms,
		Correlations:     cors,
		Behaviors:        behs,
	}, true
}

func (p *Processor) registerDerivedArtifacts(
	ctx context.Context,
	caseID interfaces.CaseID,
	execID interfaces.ExecutionID,
	parentEvID interfaces.EvidenceID,
	norms []NormalizedEvent,
	cors []Correlation,
	behs []BehavioralRecord,
) ([]interfaces.EvidenceID, error) {
	items := []struct {
		evType   string
		filename string
		payload  any
	}{
		{
			evType:   "normalized_telemetry",
			filename: fmt.Sprintf("%s-normalized.json", execID),
			payload:  norms,
		},
		{
			evType:   "telemetry_correlations",
			filename: fmt.Sprintf("%s-correlations.json", execID),
			payload:  cors,
		},
		{
			evType:   "behavioral_records",
			filename: fmt.Sprintf("%s-behaviors.json", execID),
			payload:  behs,
		},
	}

	ids := make([]interfaces.EvidenceID, 0, len(items))
	for _, it := range items {
		raw, err := json.MarshalIndent(it.payload, "", "  ")
		if err != nil {
			return ids, err
		}
		raw = append(raw, '\n')
		res, err := p.evidence.Acquire(ctx, evidence.AcquireRequest{
			CaseID:           caseID,
			Class:            evidence.ClassDerived,
			Type:             it.evType,
			OriginalFilename: it.filename,
			ParentEvidenceID: parentEvID,
			Provenance: evidence.Provenance{
				Source:    "telemetry-processor",
				Method:    ProcessingVersion,
				Actor:     "telemetry-processor",
				OriginRef: string(execID),
			},
		}, bytes.NewReader(raw))
		if err != nil {
			return ids, fmt.Errorf("register derived %s: %w", it.evType, err)
		}
		ids = append(ids, res.Record.ID)
	}
	return ids, nil
}

func (p *Processor) persistResult(execID interfaces.ExecutionID, res Result) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	dir := p.execDir(execID)
	if err := ensureSafeDir(dir); err != nil {
		return err
	}
	files := []struct {
		name string
		val  any
	}{
		{"normalized-events.json", res.NormalizedEvents},
		{"correlations.json", res.Correlations},
		{"behavioral-records.json", res.Behaviors},
		{"processing-status.json", res.Status},
	}
	for _, f := range files {
		if err := writeJSONAtomic(dir, filepath.Join(dir, f.name), f.val); err != nil {
			return err
		}
	}
	return nil
}

func (p *Processor) execDir(id interfaces.ExecutionID) string {
	return filepath.Join(p.processingDir, "executions", string(id))
}

func configDigest(cfg config.ProcessingConfig) string {
	raw, _ := json.Marshal(cfg)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func readJSONFile(path string, dst any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ErrProcessingNotFound
		}
		return err
	}
	return json.Unmarshal(data, dst)
}

func ensureSafeDir(dir string) error {
	info, err := os.Lstat(dir)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("path %q must be a non-symlink directory", dir)
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.MkdirAll(dir, procDirMode)
}

func writeJSONAtomic(tempDir, targetPath string, value any) error {
	payload, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	payload = append(payload, '\n')
	tmp, err := os.CreateTemp(tempDir, ".tmp-*.json")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	ok := false
	defer func() {
		if tmp != nil {
			_ = tmp.Close()
		}
		if !ok {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(payload); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		tmp = nil
		return err
	}
	tmp = nil
	if err := os.Chmod(tmpPath, procFileMode); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return err
	}
	ok = true
	return nil
}
