package analytics

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/datalake"
	"github.com/GAURAVVV30/Mantis/internal/evidence"
	"github.com/GAURAVVV30/Mantis/internal/interfaces"
)

// Service orchestrates Stage 23 analytical queries, cross-source correlation, feature engineering,
// derived dataset lineage, resource limits, cancellation, and audit logging.
type Service struct {
	mu           sync.Mutex
	cfg          config.Config
	analyticsDir string
	datalakeDir  string
	catalog      *datalake.Catalog
	evRepo       evidence.Repository
	pyBackend    *PythonDuckDBPolarsBackend
	sem          chan struct{}
	cancels      map[string]context.CancelFunc
	now          func() time.Time

	queriesExecuted       atomic.Int64
	queryDurationMS       atomic.Int64
	inputDatasetsScanned  atomic.Int64
	outputRecordsWritten  atomic.Int64
	transformationsRun    atomic.Int64
	failedOperations      atomic.Int64
	cancelledOperations   atomic.Int64
	dataQualityIssues     atomic.Int64
	correlationsGenerated atomic.Int64
	featuresGenerated     atomic.Int64
	derivedDatasets       atomic.Int64
}

// NewService initializes the Stage 23 Analytics Service.
func NewService(cfg config.Config, catalog *datalake.Catalog, evRepo evidence.Repository) (*Service, error) {
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}
	aDir := filepath.Clean(strings.TrimSpace(cfg.Storage.AnalyticsDir))
	lDir := filepath.Clean(strings.TrimSpace(cfg.Storage.DataLakeDir))
	for _, sub := range []string{"derived", "audit"} {
		if err := os.MkdirAll(filepath.Join(aDir, sub), 0o750); err != nil {
			return nil, fmt.Errorf("create analytics dir: %w", err)
		}
	}
	return &Service{
		cfg:          cfg,
		analyticsDir: aDir,
		datalakeDir:  lDir,
		catalog:      catalog,
		evRepo:       evRepo,
		pyBackend:    &PythonDuckDBPolarsBackend{PythonBin: cfg.Analytics.PythonBin, ModuleRoot: "analytics"},
		sem:          make(chan struct{}, cfg.Analytics.MaxConcurrentJobs),
		cancels:      make(map[string]context.CancelFunc),
		now:          func() time.Time { return time.Now().UTC() },
	}, nil
}

// ExecuteQuery executes an allowlisted analytical query over confined Stage 22 Parquet datasets.
func (s *Service) ExecuteQuery(ctx context.Context, req QueryRequest) (*QueryResult, error) {
	if err := ctx.Err(); err != nil {
		s.cancelledOperations.Add(1)
		return nil, err
	}
	if err := ValidateQueryRequest(s.cfg.Analytics, req); err != nil {
		s.failedOperations.Add(1)
		s.appendAudit(AuditEntry{Timestamp: s.now(), Operation: "query", Template: string(req.Template), CaseID: SanitizeLogField(req.CaseID), Status: "rejected", Detail: err.Error()})
		return nil, err
	}

	qCtx, cancel := context.WithTimeout(ctx, s.cfg.Analytics.QueryTimeout)
	jobID := newAnalyticsID("aq", s.now())
	s.mu.Lock()
	s.cancels[jobID] = cancel
	s.mu.Unlock()
	defer func() {
		cancel()
		s.mu.Lock()
		delete(s.cancels, jobID)
		s.mu.Unlock()
	}()

	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	case <-qCtx.Done():
		s.cancelledOperations.Add(1)
		return nil, qCtx.Err()
	}

	start := time.Now()
	events, dsIDs, _, err := s.loadConfinedEvents(qCtx, req.CaseID, req.DatasetIDs)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			s.cancelledOperations.Add(1)
		} else {
			s.failedOperations.Add(1)
		}
		s.appendAudit(AuditEntry{Timestamp: s.now(), Operation: "query", Template: string(req.Template), CaseID: SanitizeLogField(req.CaseID), Status: "failed", Detail: err.Error()})
		return nil, err
	}

	dq := AssessDataQuality(events)
	rows, truncated := ExecuteAllowlistedQuery(req, events, s.cfg.Analytics.MaxResultRows, s.now())
	if b, err := json.Marshal(rows); err == nil && s.cfg.Analytics.MaxOutputBytes > 0 && int64(len(b)) > s.cfg.Analytics.MaxOutputBytes {
		s.failedOperations.Add(1)
		return nil, fmt.Errorf("%w: query output exceeds %d bytes", ErrResourceExhausted, s.cfg.Analytics.MaxOutputBytes)
	}

	durMS := time.Since(start).Milliseconds()
	s.queriesExecuted.Add(1)
	s.queryDurationMS.Add(durMS)
	s.inputDatasetsScanned.Add(int64(len(dsIDs)))
	s.outputRecordsWritten.Add(int64(len(rows)))
	if dq.MissingTimestamps > 0 || dq.ClockDriftEvents > 0 || dq.MissingProvenanceRefs > 0 {
		s.dataQualityIssues.Add(1)
	}

	res := &QueryResult{
		SchemaVersion: SchemaVersion,
		JobID:         jobID,
		Engine:        "native_go",
		Template:      req.Template,
		RowCount:      len(rows),
		Truncated:     truncated,
		DurationMS:    durMS,
		InputDatasets: dsIDs,
		Rows:          rows,
		DataQuality:   &dq,
		ExecutedAt:    s.now(),
	}
	s.appendAudit(AuditEntry{
		Timestamp:  s.now(),
		Operation:  "query",
		Engine:     res.Engine,
		Template:   string(req.Template),
		CaseID:     SanitizeLogField(req.CaseID),
		Status:     "ok",
		DurationMS: durMS,
	})
	return res, nil
}

// BuildDerivedFeatures computes versioned features and cross-source correlations, publishing an
// immutable derived dataset manifest without modifying Stage 22 raw or Parquet inputs.
func (s *Service) BuildDerivedFeatures(ctx context.Context, caseID, analysisJobID string, datasetIDs []string) (*DerivedDatasetManifest, error) {
	if err := ValidateSafeToken("case_id", caseID); err != nil {
		return nil, err
	}
	if analysisJobID != "" {
		if err := ValidateSafeToken("analysis_job_id", analysisJobID); err != nil {
			return nil, err
		}
	}
	for _, id := range datasetIDs {
		if err := ValidateSafeToken("dataset_id", id); err != nil {
			return nil, err
		}
	}

	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	case <-ctx.Done():
		s.cancelledOperations.Add(1)
		return nil, ctx.Err()
	}

	start := time.Now()
	events, inputIDs, inputHashes, err := s.loadConfinedEvents(ctx, caseID, datasetIDs)
	if err != nil {
		s.failedOperations.Add(1)
		return nil, err
	}
	if analysisJobID != "" {
		var scoped []datalake.CanonicalEvent
		for _, ev := range events {
			if ev.AnalysisJobID == analysisJobID {
				scoped = append(scoped, ev)
			}
		}
		events = scoped
	}

	idemKey := computeIdempotencyKey(caseID, analysisJobID, inputIDs, inputHashes, s.cfg.Analytics.FeatureSchemaVersion, s.cfg.Analytics.CorrelationRuleVersion)
	if existing, ok := s.findByIdempotencyKey(idemKey); ok {
		return existing, nil
	}

	dq := AssessDataQuality(events)
	corrs := CorrelateEvents(events, s.now())
	feats := ComputeFeatures(events)

	dsID := "drv-" + idemKey[:16]
	verDir := strings.ReplaceAll(s.cfg.Analytics.FeatureSchemaVersion, "/", "_")
	relOut := filepath.Join("derived", verDir, dsID, "derived_features.json")
	fullOut, err := ConfineDatasetPath(s.analyticsDir, filepath.Join(s.analyticsDir, relOut))
	if err != nil {
		return nil, err
	}

	manifest := DerivedDatasetManifest{
		SchemaVersion:         SchemaVersion,
		DerivedDatasetID:      dsID,
		IdempotencyKey:        idemKey,
		CaseID:                caseID,
		AnalysisJobID:         analysisJobID,
		Engine:                "native_go",
		FeatureSchemaVersion:  s.cfg.Analytics.FeatureSchemaVersion,
		CorrelationRuleVer:    s.cfg.Analytics.CorrelationRuleVersion,
		TransformationVersion: TransformationVersion,
		InputDatasetIDs:       inputIDs,
		InputParquetSHA256s:   inputHashes,
		OutputRelativePath:    relOut,
		FeatureCount:          len(feats),
		CorrelationCount:      len(corrs),
		DataQuality:           dq,
		Features:              feats,
		Correlations:          corrs,
		CreatedAt:             s.now(),
	}

	payload, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, err
	}
	payload = append(payload, '\n')
	sum := sha256.Sum256(payload)
	manifest.OutputSHA256 = hex.EncodeToString(sum[:])

	// Re-marshal with OutputSHA256 populated
	finalBytes, _ := json.MarshalIndent(manifest, "", "  ")
	finalBytes = append(finalBytes, '\n')
	if err := writeFileAtomic(fullOut, finalBytes, 0o440); err != nil {
		s.failedOperations.Add(1)
		return nil, err
	}

	if s.evRepo != nil {
		if acq, aErr := s.evRepo.Acquire(ctx, evidence.AcquireRequest{
			CaseID:           interfaces.CaseID(caseID),
			Class:            evidence.ClassDerived,
			Type:             "analytics_derived_features",
			OriginalFilename: dsID + ".json",
			AcquiredAt:       s.now(),
			Provenance: evidence.Provenance{
				Source: "stage23_analytics", Method: "feature_correlation", Actor: "mantis", OriginRef: dsID,
			},
		}, bytes.NewReader(finalBytes)); aErr == nil {
			manifest.EvidenceID = string(acq.Record.ID)
			_ = writeFileAtomic(fullOut, mustMarshalIndent(manifest), 0o440)
		}
	}

	durMS := time.Since(start).Milliseconds()
	s.transformationsRun.Add(1)
	s.inputDatasetsScanned.Add(int64(len(inputIDs)))
	s.correlationsGenerated.Add(int64(len(corrs)))
	s.featuresGenerated.Add(int64(len(feats)))
	s.derivedDatasets.Add(1)
	s.appendAudit(AuditEntry{
		Timestamp:  s.now(),
		Operation:  "build_derived_features",
		Engine:     manifest.Engine,
		CaseID:     SanitizeLogField(caseID),
		Status:     "ok",
		DurationMS: durMS,
		Detail:     dsID,
	})
	return &manifest, nil
}

// GetDerivedDataset retrieves a derived dataset manifest by ID.
func (s *Service) GetDerivedDataset(datasetID string) (*DerivedDatasetManifest, error) {
	if err := ValidateSafeToken("dataset_id", datasetID); err != nil {
		return nil, err
	}
	files, _ := filepath.Glob(filepath.Join(s.analyticsDir, "derived", "*", datasetID, "derived_features.json"))
	if len(files) == 0 {
		return nil, fmt.Errorf("%w: %s", ErrDatasetNotFound, datasetID)
	}
	raw, err := os.ReadFile(files[0])
	if err != nil {
		return nil, err
	}
	var m DerivedDatasetManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

// ListDerivedDatasets lists all persisted Stage 23 derived dataset manifests.
func (s *Service) ListDerivedDatasets() ([]DerivedDatasetManifest, error) {
	files, _ := filepath.Glob(filepath.Join(s.analyticsDir, "derived", "*", "*", "derived_features.json"))
	out := make([]DerivedDatasetManifest, 0, len(files))
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var m DerivedDatasetManifest
		if json.Unmarshal(raw, &m) == nil {
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

// CancelJob cancels an in-flight analytical query job.
func (s *Service) CancelJob(jobID string) error {
	if err := ValidateSafeToken("job_id", jobID); err != nil {
		return err
	}
	s.mu.Lock()
	cancel, ok := s.cancels[jobID]
	s.mu.Unlock()
	if !ok || cancel == nil {
		return fmt.Errorf("analytics job %s is not active", jobID)
	}
	cancel()
	s.cancelledOperations.Add(1)
	return nil
}

// Metrics returns Stage 23 observability counters.
func (s *Service) Metrics() MetricsSnapshot {
	return MetricsSnapshot{
		QueriesExecuted:       s.queriesExecuted.Load(),
		QueryDurationMS:       s.queryDurationMS.Load(),
		InputDatasetsScanned:  s.inputDatasetsScanned.Load(),
		OutputRecordsWritten:  s.outputRecordsWritten.Load(),
		TransformationsRun:    s.transformationsRun.Load(),
		FailedOperations:      s.failedOperations.Load(),
		CancelledOperations:   s.cancelledOperations.Load(),
		DataQualityIssues:     s.dataQualityIssues.Load(),
		CorrelationsGenerated: s.correlationsGenerated.Load(),
		FeaturesGenerated:     s.featuresGenerated.Load(),
		DerivedDatasets:       s.derivedDatasets.Load(),
	}
}

func (s *Service) loadConfinedEvents(ctx context.Context, caseID string, explicitIDs []string) ([]datalake.CanonicalEvent, []string, []string, error) {
	if s.catalog == nil {
		return nil, nil, nil, errors.New("datalake catalog is not configured")
	}
	datasets, err := s.catalog.ListDatasets(ctx, datalake.DatasetFilter{CaseID: caseID})
	if err != nil {
		return nil, nil, nil, err
	}
	wanted := map[string]bool{}
	for _, id := range explicitIDs {
		wanted[id] = true
	}

	var allEvents []datalake.CanonicalEvent
	var dsIDs, dsHashes []string
	pqRoot := filepath.Join(s.datalakeDir, "parquet")

	for _, ds := range datasets {
		if len(wanted) > 0 && !wanted[ds.DatasetID] {
			continue
		}
		if _, err := ConfineDatasetPath(pqRoot, filepath.Join(pqRoot, ds.RelativeFilePath)); err != nil {
			return nil, nil, nil, err
		}
		rows, manifest, err := s.catalog.ReadDatasetRows(ctx, ds.DatasetID)
		if err != nil {
			return nil, nil, nil, err
		}
		allEvents = append(allEvents, rows...)
		dsIDs = append(dsIDs, manifest.DatasetID)
		dsHashes = append(dsHashes, manifest.ParquetSHA256)
	}
	return allEvents, dsIDs, dsHashes, nil
}

func (s *Service) findByIdempotencyKey(key string) (*DerivedDatasetManifest, bool) {
	list, err := s.ListDerivedDatasets()
	if err != nil {
		return nil, false
	}
	for i := range list {
		if list[i].IdempotencyKey == key {
			return &list[i], true
		}
	}
	return nil, false
}

func (s *Service) appendAudit(e AuditEntry) {
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	f, err := os.OpenFile(filepath.Join(s.analyticsDir, "audit", "analytics_audit.jsonl"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(b, '\n'))
}

func computeIdempotencyKey(caseID, jobID string, ids, hashes []string, fVer, cVer string) string {
	sIDs := append([]string(nil), ids...)
	sHashes := append([]string(nil), hashes...)
	sort.Strings(sIDs)
	sort.Strings(sHashes)
	sum := sha256.Sum256([]byte(caseID + "|" + jobID + "|" + strings.Join(sIDs, ",") + "|" + strings.Join(sHashes, ",") + "|" + fVer + "|" + cVer))
	return hex.EncodeToString(sum[:])
}

func newAnalyticsID(prefix string, now time.Time) string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%s-%s-%s", prefix, now.UTC().Format("20060102T150405Z"), hex.EncodeToString(b[:]))
}

func mustMarshalIndent(v any) []byte {
	b, _ := json.MarshalIndent(v, "", "  ")
	return append(b, '\n')
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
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
	if err := tmp.Sync(); err != nil {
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
