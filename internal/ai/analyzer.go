package ai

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
	"sync"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/evidence"
	"github.com/GAURAVVV30/Mantis/internal/intel"
	"github.com/GAURAVVV30/Mantis/internal/interfaces"
)

// Analyzer orchestrates bounded, evidence-grounded local AI analysis and RAG provenance.
type Analyzer struct {
	mu        sync.RWMutex
	cfg       config.Config
	aiDir     string
	backend   Backend
	retriever *Retriever
	evRepo    evidence.Repository
	sem       chan struct{}
	now       func() time.Time
}

var _ interfaces.AIAnalyzer = (*Analyzer)(nil)

// NewAnalyzer initializes the Stage 10 AI analysis service.
func NewAnalyzer(cfg config.Config, backend Backend, evRepo evidence.Repository, intelStore *intel.Store) (*Analyzer, error) {
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}
	aiDir := filepath.Clean(strings.TrimSpace(cfg.Storage.AIDir))
	if err := os.MkdirAll(filepath.Join(aiDir, "analyses"), 0o750); err != nil {
		return nil, fmt.Errorf("create ai analyses dir: %w", err)
	}
	if backend == nil {
		var err error
		backend, err = NewBackend(cfg.AI)
		if err != nil {
			return nil, err
		}
	}
	return &Analyzer{
		cfg:       cfg,
		aiDir:     aiDir,
		backend:   backend,
		retriever: NewRetriever(cfg, evRepo, intelStore),
		evRepo:    evRepo,
		sem:       make(chan struct{}, cfg.AI.MaxConcurrentAnalyses),
		now:       func() time.Time { return time.Now().UTC() },
	}, nil
}

// AnalyzeCase implements interfaces.AIAnalyzer and returns the validated analysis JSON.
func (a *Analyzer) AnalyzeCase(ctx context.Context, caseID interfaces.CaseID) (string, error) {
	rec, err := a.Analyze(ctx, RetrieveFilter{CaseID: string(caseID)})
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// Analyze executes bounded RAG retrieval, prompt construction, local inference, and strict validation.
func (a *Analyzer) Analyze(ctx context.Context, filter RetrieveFilter) (*AnalysisRecord, error) {
	select {
	case a.sem <- struct{}{}:
		defer func() { <-a.sem }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	runCtx, cancel := context.WithTimeout(ctx, a.cfg.AI.AnalysisTimeout)
	defer cancel()

	now := a.now()
	rec := &AnalysisRecord{
		SchemaVersion:     SchemaVersion,
		AnalysisID:        newAnalysisID(now),
		CaseID:            strings.TrimSpace(filter.CaseID),
		ExecutionID:       strings.TrimSpace(filter.ExecutionID),
		Status:            StatusFailed,
		Backend:           a.backend.Name(),
		Model:             a.cfg.AI.Model,
		ModelVersion:      a.cfg.AI.ModelVersion,
		PromptVersion:     a.cfg.AI.PromptVersion,
		RetrievalVersion:  a.cfg.AI.RetrievalVersion,
		CreatedAt:         now,
		DeterministicNote: "RAG retrieval is deterministic; local LLM inference may be non-deterministic across runs or model versions.",
	}

	items, summary, validRefs, err := a.retriever.Retrieve(runCtx, filter)
	if err != nil {
		rec.CompletedAt = a.now()
		rec.Error = err.Error()
		_ = a.persistAnalysis(rec)
		return rec, err
	}
	rec.Retrieval = summary
	rec.InputEvidenceRefs = summary.ValidRefSet
	rec.InputHashes = make(map[string]string, len(items))
	for _, it := range items {
		rec.InputHashes[it.RefID] = it.ContentHash
	}

	if len(items) == 0 {
		rec.Status = StatusIncomplete
		rec.CompletedAt = a.now()
		rec.Error = "no case-scoped evidence items retrieved for analysis"
		_ = a.persistAnalysis(rec)
		return rec, errors.New(rec.Error)
	}

	avail, loaded, modelVer, availMsg := a.backend.CheckAvailability(runCtx, a.cfg.AI.Model)
	if !avail || !loaded {
		rec.Status = StatusModelUnavailable
		rec.CompletedAt = a.now()
		rec.Error = availMsg
		_ = a.persistAnalysis(rec)
		return rec, errors.New(availMsg)
	}
	if modelVer != "" && rec.ModelVersion == "" {
		rec.ModelVersion = modelVer
	}

	sysPrompt, userPrompt, promptSHA, promptTrunc, err := BuildPrompt(rec.CaseID, rec.ExecutionID, items, a.cfg.AI.MaxPromptBytes)
	if err != nil {
		rec.CompletedAt = a.now()
		rec.Error = err.Error()
		_ = a.persistAnalysis(rec)
		return rec, err
	}
	if promptTrunc {
		rec.Retrieval.Truncated = true
	}
	rec.PromptSHA256 = promptSHA

	genResp, err := a.backend.Generate(runCtx, GenerateRequest{
		Model:            a.cfg.AI.Model,
		SystemPrompt:     sysPrompt,
		UserPrompt:       userPrompt,
		Temperature:      a.cfg.AI.Temperature,
		MaxContextTokens: a.cfg.AI.MaxContextTokens,
		MaxResponseBytes: a.cfg.AI.MaxResponseBytes,
	})
	if err != nil {
		if errors.Is(runCtx.Err(), context.Canceled) {
			rec.Status = StatusCancelled
		} else {
			rec.Status = StatusFailed
		}
		rec.CompletedAt = a.now()
		rec.Error = err.Error()
		_ = a.persistAnalysis(rec)
		return rec, err
	}
	if genResp.ModelVersion != "" {
		rec.ModelVersion = genResp.ModelVersion
	}

	validated, valErrs, err := ValidateModelOutput(genResp.RawOutput, validRefs, a.cfg.AI.MaxResponseBytes)
	if err != nil {
		rec.Status = StatusInvalid
		rec.ValidationErrors = valErrs
		rec.Error = err.Error()
		rec.CompletedAt = a.now()
		_ = a.persistAnalysis(rec)
		return rec, err
	}

	rec.Status = StatusCompleted
	rec.Output = validated
	rec.CompletedAt = a.now()

	if a.evRepo != nil && rec.CaseID != "" {
		if evID, evErr := a.registerDerivedEvidence(runCtx, rec, items); evErr == nil {
			rec.DerivedEvidenceID = evID
		}
	}

	if err := a.persistAnalysis(rec); err != nil {
		return rec, err
	}
	return rec, nil
}

// Status reports local backend availability and analysis count without triggering inference or downloads.
func (a *Analyzer) Status(ctx context.Context) (*StatusReport, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	avail, loaded, modelVer, msg := a.backend.CheckAvailability(ctx, a.cfg.AI.Model)
	if modelVer == "" {
		modelVer = a.cfg.AI.ModelVersion
	}
	analyses, _ := a.ListAnalyses(ctx)
	return &StatusReport{
		SchemaVersion:    SchemaVersion,
		Backend:          a.backend.Name(),
		Endpoint:         a.backend.Endpoint(),
		Model:            a.cfg.AI.Model,
		ModelVersion:     modelVer,
		Available:        avail,
		ModelLoaded:      loaded,
		Message:          msg,
		OfflineMode:      a.cfg.Security.OfflineMode,
		AllowNonLoopback: a.cfg.AI.AllowNonLoopback,
		AIDir:            a.aiDir,
		AnalysesCount:    len(analyses),
		CheckedAt:        a.now(),
	}, nil
}

// ListModels queries the configured local backend for available models.
func (a *Analyzer) ListModels(ctx context.Context) ([]ModelInfo, error) {
	return a.backend.ListModels(ctx)
}

// GetAnalysis loads a previously persisted AnalysisRecord by ID.
func (a *Analyzer) GetAnalysis(ctx context.Context, analysisID string) (*AnalysisRecord, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	trimmed := strings.TrimSpace(analysisID)
	if trimmed == "" || strings.ContainsAny(trimmed, "/\\") || strings.Contains(trimmed, "..") {
		return nil, fmt.Errorf("invalid analysis_id %q", analysisID)
	}
	a.mu.RLock()
	defer a.mu.RUnlock()

	raw, err := os.ReadFile(filepath.Join(a.aiDir, "analyses", trimmed+".json"))
	if err != nil {
		return nil, fmt.Errorf("read analysis %q: %w", trimmed, err)
	}
	var rec AnalysisRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, fmt.Errorf("decode analysis %q: %w", trimmed, err)
	}
	return &rec, nil
}

// ListAnalyses returns all persisted AnalysisRecords sorted newest-first.
func (a *Analyzer) ListAnalyses(ctx context.Context) ([]AnalysisRecord, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	a.mu.RLock()
	defer a.mu.RUnlock()

	files, err := filepath.Glob(filepath.Join(a.aiDir, "analyses", "*.json"))
	if err != nil {
		return nil, err
	}
	out := make([]AnalysisRecord, 0, len(files))
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var rec AnalysisRecord
		if json.Unmarshal(raw, &rec) == nil {
			out = append(out, rec)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out, nil
}

func (a *Analyzer) registerDerivedEvidence(ctx context.Context, rec *AnalysisRecord, items []RetrievedItem) (string, error) {
	var parentID interfaces.EvidenceID
	for _, it := range items {
		if it.SourceEvidenceID != "" {
			parentID = interfaces.EvidenceID(it.SourceEvidenceID)
			break
		}
	}
	payload, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return "", err
	}
	acq, err := a.evRepo.Acquire(ctx, evidence.AcquireRequest{
		CaseID:           interfaces.CaseID(rec.CaseID),
		Class:            evidence.ClassDerived,
		Type:             "ai_analysis",
		OriginalFilename: rec.AnalysisID + ".json",
		AcquiredAt:       rec.CompletedAt,
		Provenance: evidence.Provenance{
			Source:    "local_ai_rag",
			Method:    "stage10_grounded_analysis",
			Actor:     "mantis",
			OriginRef: rec.AnalysisID,
		},
		ParentEvidenceID: parentID,
	}, bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	return string(acq.Record.ID), nil
}

func (a *Analyzer) persistAnalysis(rec *AnalysisRecord) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	target := filepath.Join(a.aiDir, "analyses", rec.AnalysisID+".json")
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')

	dir := filepath.Dir(target)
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
	if err := os.Rename(tmpName, target); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

func newAnalysisID(now time.Time) string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("ai-%s-%s", now.UTC().Format("20060102T150405Z"), hex.EncodeToString(b[:]))
}
