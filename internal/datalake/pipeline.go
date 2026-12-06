package datalake

import (
	"context"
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
)

// DeadLetterRecord records failed normalization, schema, or storage operations without losing raw data.
type DeadLetterRecord struct {
	DeadLetterID    string    `json:"dead_letter_id"`
	EventReference  string    `json:"event_reference"`
	RawRecordID     string    `json:"raw_record_id,omitempty"`
	Source          string    `json:"source"`
	ErrorCategory   string    `json:"error_category"` // schema, validation, serialization, storage
	ProcessingStage string    `json:"processing_stage"`
	ErrorDetail     string    `json:"error_detail"`
	RetryEligible   bool      `json:"retry_eligible"`
	Timestamp       time.Time `json:"timestamp"`
	RecoveryStatus  string    `json:"recovery_status"` // pending_review, retried_failed
}

// MetricsSnapshot exposes Stage 22 ingestion observability without leaking sample payloads.
type MetricsSnapshot struct {
	EventsReceived         int64 `json:"events_received"`
	EventsNormalized       int64 `json:"events_normalized"`
	EventsRejected         int64 `json:"events_rejected"`
	EventsDelayed          int64 `json:"events_delayed"`
	EventsDeduplicated     int64 `json:"events_deduplicated"`
	EventsPersisted        int64 `json:"events_persisted"`
	ParquetFilesCreated    int64 `json:"parquet_files_created"`
	RowsWritten            int64 `json:"rows_written"`
	BytesWritten           int64 `json:"bytes_written"`
	QueueDepth             int64 `json:"queue_depth"`
	ProcessingLatencyNS    int64 `json:"processing_latency_ns"`
	StorageFailures        int64 `json:"storage_failures"`
	IntegrityFailures      int64 `json:"integrity_failures"`
	SchemaFailures         int64 `json:"schema_failures"`
	DeadLetterCount        int64 `json:"dead_letter_count"`
	BackpressureEvents     int64 `json:"backpressure_events"`
	BackpressureDurationNS int64 `json:"backpressure_duration_ns"`
}

type queuedItem struct {
	sub        RawSubmission
	rawRec     RawEventRecord
	ingestedAt time.Time
	bytesEst   int64
}

// Pipeline is the bounded, backpressure-aware Stage 22 ingestion and Parquet publication engine.
type Pipeline struct {
	cfg      config.DataLakeConfig
	baseDir  string
	dlqDir   string
	rawStore *RawStore
	catalog  *Catalog
	dedup    *Deduplicator

	queue         chan queuedItem
	bufferedBytes atomic.Int64
	pending       atomic.Int64
	closed        atomic.Bool
	closeOnce     sync.Once
	wg            sync.WaitGroup
	flushMu       sync.Mutex
	batch         []queuedItem
	now           func() time.Time

	// Atomic metrics
	eventsReceived         atomic.Int64
	eventsNormalized       atomic.Int64
	eventsRejected         atomic.Int64
	eventsDelayed          atomic.Int64
	eventsDeduplicated     atomic.Int64
	eventsPersisted        atomic.Int64
	parquetFilesCreated    atomic.Int64
	rowsWritten            atomic.Int64
	bytesWritten           atomic.Int64
	processingLatencyNS    atomic.Int64
	storageFailures        atomic.Int64
	integrityFailures      atomic.Int64
	schemaFailures         atomic.Int64
	deadLetterCount        atomic.Int64
	backpressureEvents     atomic.Int64
	backpressureDurationNS atomic.Int64
}

// NewPipeline initializes the Stage 22 Data Lake pipeline, recovering any orphaned .tmp-* files.
func NewPipeline(cfg config.Config) (*Pipeline, error) {
	baseDir := filepath.Clean(strings.TrimSpace(cfg.Storage.DataLakeDir))
	if baseDir == "" || baseDir == "." {
		return nil, errors.New("storage.datalake_dir must not be empty")
	}
	// Startup recovery: clean up orphaned temporary files from interrupted writes.
	_ = CleanupOrphanedTempFiles(baseDir)

	rawStore, err := NewRawStore(baseDir)
	if err != nil {
		return nil, err
	}
	catalog, err := NewCatalog(baseDir)
	if err != nil {
		return nil, err
	}
	dlqDir := filepath.Join(baseDir, "dlq")
	if err := os.MkdirAll(dlqDir, 0o750); err != nil {
		return nil, fmt.Errorf("create dlq dir: %w", err)
	}

	p := &Pipeline{
		cfg:      cfg.DataLake,
		baseDir:  baseDir,
		dlqDir:   dlqDir,
		rawStore: rawStore,
		catalog:  catalog,
		dedup:    NewDeduplicator(),
		queue:    make(chan queuedItem, cfg.DataLake.QueueCapacity),
		now:      func() time.Time { return time.Now().UTC() },
	}
	for i := 0; i < cfg.DataLake.Workers; i++ {
		p.wg.Add(1)
		go p.worker()
	}
	return p, nil
}

// Catalog returns the underlying Layer D Catalog for read-only Stage 23 queries and retention.
func (p *Pipeline) Catalog() *Catalog { return p.catalog }

// RawStore returns the Layer A RawStore.
func (p *Pipeline) RawStore() *RawStore { return p.rawStore }

// Submit preserves raw telemetry (Layer A) and enqueues the event with bounded backpressure.
func (p *Pipeline) Submit(ctx context.Context, sub RawSubmission) error {
	if p.closed.Load() {
		return errors.New("datalake pipeline is closed")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	p.eventsReceived.Add(1)
	now := p.now()

	payloadBytes, _ := json.Marshal(sub)
	rawRec, err := p.rawStore.Preserve(RawEventRecord{
		CaseID:              sub.CaseID,
		AnalysisJobID:       sub.AnalysisJobID,
		Source:              sub.Source,
		SourceEventID:       sub.SourceEventID,
		SourceSchemaVersion: sub.SourceSchemaVersion,
		EventTimestamp:      sub.EventTimestamp,
		CollectionTimestamp: sub.CollectionTimestamp,
		IngestionTimestamp:  now,
		CorrelationID:       sub.CorrelationID,
		EvidenceReference:   sub.EvidenceReference,
		InlinePayload:       string(payloadBytes),
		ParsingOutcome:      "preserved",
		Provenance:          "stage22_raw_ingestion",
	})
	if err != nil {
		p.storageFailures.Add(1)
		p.recordDLQ(sub, "", "storage", "raw_preservation", err, true)
		return fmt.Errorf("raw preservation failed: %w", err)
	}

	estBytes := int64(len(payloadBytes) + 256)
	if p.cfg.MaxBufferedBytes > 0 && p.bufferedBytes.Load()+estBytes > p.cfg.MaxBufferedBytes {
		p.backpressureEvents.Add(1)
	}

	item := queuedItem{sub: sub, rawRec: rawRec, ingestedAt: now, bytesEst: estBytes}
	bpStart := time.Now()
	select {
	case p.queue <- item:
		p.bufferedBytes.Add(estBytes)
		p.pending.Add(1)
		return nil
	default:
		p.backpressureEvents.Add(1)
		select {
		case p.queue <- item:
			p.bufferedBytes.Add(estBytes)
			p.pending.Add(1)
			p.backpressureDurationNS.Add(time.Since(bpStart).Nanoseconds())
			return nil
		case <-ctx.Done():
			p.backpressureDurationNS.Add(time.Since(bpStart).Nanoseconds())
			p.recordDLQ(sub, rawRec.RawRecordID, "storage", "queue_backpressure", ErrQueueSaturated, true)
			return fmt.Errorf("%w: %v", ErrQueueSaturated, ctx.Err())
		}
	}
}

// SubmitBatch enqueues a slice of RawSubmissions.
func (p *Pipeline) SubmitBatch(ctx context.Context, subs []RawSubmission) error {
	for _, s := range subs {
		if err := p.Submit(ctx, s); err != nil {
			return err
		}
	}
	return nil
}

// Flush drains all currently queued items and publishes Parquet datasets synchronously.
func (p *Pipeline) Flush(ctx context.Context) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if len(p.queue) == 0 && p.pending.Load() == 0 {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	p.flushMu.Lock()
	items := p.batch
	p.batch = nil
	p.flushMu.Unlock()
	if len(items) == 0 {
		return nil
	}
	return p.processBatch(ctx, items)
}

// Close gracefully drains the queue, flushes remaining batches, and shuts down workers.
func (p *Pipeline) Close(ctx context.Context) error {
	var err error
	p.closeOnce.Do(func() {
		p.closed.Store(true)
		close(p.queue)
		p.wg.Wait()
		p.flushMu.Lock()
		rem := p.batch
		p.batch = nil
		p.flushMu.Unlock()
		if len(rem) > 0 {
			err = p.processBatch(ctx, rem)
		}
	})
	return err
}

func (p *Pipeline) worker() {
	defer p.wg.Done()
	for item := range p.queue {
		p.bufferedBytes.Add(-item.bytesEst)
		p.flushMu.Lock()
		p.batch = append(p.batch, item)
		shouldFlush := len(p.batch) >= p.cfg.BatchSize
		var toProcess []queuedItem
		if shouldFlush {
			toProcess = p.batch
			p.batch = nil
		}
		p.flushMu.Unlock()

		if len(toProcess) > 0 {
			_ = p.processBatch(context.Background(), toProcess)
		}
		p.pending.Add(-1)
	}
}

func (p *Pipeline) processBatch(ctx context.Context, items []queuedItem) error {
	start := time.Now()
	defer func() {
		p.processingLatencyNS.Add(time.Since(start).Nanoseconds())
	}()

	type partGroup struct {
		key    PartitionKey
		events []CanonicalEvent
		rawIDs []string
	}
	groups := make(map[string]*partGroup)

	for _, it := range items {
		isDup, decision := p.dedup.Check(it.sub)
		if isDup {
			p.eventsDeduplicated.Add(1)
			continue
		}
		ev, err := NormalizeSubmission(it.sub, it.rawRec.RawRecordID, it.ingestedAt, p.cfg.SchemaVersion)
		if err != nil {
			p.eventsRejected.Add(1)
			cat := "validation"
			if errors.Is(err, ErrSchemaIncompatible) {
				cat = "schema"
				p.schemaFailures.Add(1)
			}
			p.recordDLQ(it.sub, it.rawRec.RawRecordID, cat, "normalization", err, false)
			continue
		}
		ev.DeduplicationDecision = decision
		p.eventsNormalized.Add(1)
		if ev.ProcessingStatus == StatusLateArriving {
			p.eventsDelayed.Add(1)
		}

		srcClass := strings.TrimSpace(it.sub.SourceClass)
		if srcClass == "" {
			srcClass = "general"
		}
		profID := strings.TrimSpace(ev.KernelProfileID)
		if profID == "" {
			profID = "default"
		}
		pk := PartitionKey{
			Date:        ev.IngestionTimestamp.UTC().Format("2006-01-02"),
			CaseID:      ev.CaseID,
			Category:    ev.EventCategory,
			SourceClass: srcClass,
			ProfileID:   profID,
		}
		pkStr := pk.RelativeDir()
		pg, ok := groups[pkStr]
		if !ok {
			pg = &partGroup{key: pk}
			groups[pkStr] = pg
		}
		pg.events = append(pg.events, ev)
		pg.rawIDs = append(pg.rawIDs, it.rawRec.RawRecordID)
	}

	var firstErr error
	for _, pg := range groups {
		if err := p.publishPartitionWithRetry(ctx, pg.key, pg.events, pg.rawIDs); err != nil {
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

func (p *Pipeline) publishPartitionWithRetry(ctx context.Context, pk PartitionKey, events []CanonicalEvent, rawIDs []string) error {
	spec, err := CanonicalSchemaSpec(p.cfg.SchemaVersion)
	if err != nil {
		p.schemaFailures.Add(1)
		return err
	}

	var lastErr error
	attempts := p.cfg.MaxRetries + 1
	for attempt := 0; attempt < attempts; attempt++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		dsID := newLakeID("ds", p.now())
		relPath := filepath.Join(pk.RelativeDir(), dsID+".parquet")
		fullPath := filepath.Join(p.catalog.parquetDir, relPath)

		res, err := WriteParquetFile(fullPath, events, spec, p.cfg.Compression, p.cfg.MaxRowsPerRowGroup)
		if err != nil {
			lastErr = err
			p.storageFailures.Add(1)
			continue
		}

		var minT, maxT *time.Time
		srcSet := map[string]bool{}
		tlSet := map[TrustLevel]bool{}
		for _, ev := range events {
			srcSet[ev.Source] = true
			tlSet[ev.TrustLevel] = true
			if ev.EventTimestamp != nil {
				t := *ev.EventTimestamp
				if minT == nil || t.Before(*minT) {
					minT = &t
				}
				if maxT == nil || t.After(*maxT) {
					maxT = &t
				}
			}
		}
		sources := make([]string, 0, len(srcSet))
		for s := range srcSet {
			sources = append(sources, s)
		}
		sort.Strings(sources)
		tls := make([]TrustLevel, 0, len(tlSet))
		for tl := range tlSet {
			tls = append(tls, tl)
		}
		sort.Slice(tls, func(i, j int) bool { return tls[i] < tls[j] })

		manifest := DatasetManifest{
			DatasetID:            dsID,
			SchemaVersion:        spec.Version,
			SchemaFingerprint:    spec.Fingerprint,
			NormalizationVersion: NormalizationVersion,
			Partition:            pk,
			RelativeFilePath:     relPath,
			ParquetSHA256:        res.SHA256,
			SizeBytes:            res.SizeBytes,
			RowCount:             res.RowCount,
			RowGroupCount:        res.RowGroupCount,
			Compression:          res.Compression,
			MinEventTime:         minT,
			MaxEventTime:         maxT,
			Sources:              sources,
			TrustLevels:          tls,
			RawRecordRefs:        rawIDs,
			ProcessingStatus:     "published",
			IntegrityVerified:    true,
			RetentionClass:       RetentionNormalized,
			CreatedAt:            p.now(),
		}
		if err := p.catalog.RegisterDataset(manifest); err != nil {
			lastErr = err
			p.storageFailures.Add(1)
			continue
		}

		p.parquetFilesCreated.Add(1)
		p.rowsWritten.Add(res.RowCount)
		p.bytesWritten.Add(res.SizeBytes)
		p.eventsPersisted.Add(res.RowCount)
		return nil
	}

	p.recordDLQ(RawSubmission{CaseID: pk.CaseID, Source: "parquet_writer"}, strings.Join(rawIDs, ","), "storage", "parquet_publish", lastErr, true)
	return lastErr
}

func (p *Pipeline) recordDLQ(sub RawSubmission, rawID, category, stage string, err error, retryEligible bool) {
	now := p.now()
	rec := DeadLetterRecord{
		DeadLetterID:    newLakeID("dlq", now),
		EventReference:  sub.SourceEventID,
		RawRecordID:     rawID,
		Source:          sub.Source,
		ErrorCategory:   category,
		ProcessingStage: stage,
		ErrorDetail:     err.Error(),
		RetryEligible:   retryEligible,
		Timestamp:       now,
		RecoveryStatus:  "pending_review",
	}
	_ = writeImmutableJSON(filepath.Join(p.dlqDir, rec.DeadLetterID+".json"), rec, 0o640)
	p.deadLetterCount.Add(1)
}

// ListDeadLetters returns persisted DeadLetterRecords for operator inspection/retry.
func (p *Pipeline) ListDeadLetters() ([]DeadLetterRecord, error) {
	files, _ := filepath.Glob(filepath.Join(p.dlqDir, "*.json"))
	out := make([]DeadLetterRecord, 0, len(files))
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var d DeadLetterRecord
		if json.Unmarshal(b, &d) == nil {
			out = append(out, d)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Timestamp.Before(out[j].Timestamp) })
	return out, nil
}

// Metrics returns a safe observability snapshot without exposing sensitive sample content.
func (p *Pipeline) Metrics() MetricsSnapshot {
	return MetricsSnapshot{
		EventsReceived:         p.eventsReceived.Load(),
		EventsNormalized:       p.eventsNormalized.Load(),
		EventsRejected:         p.eventsRejected.Load(),
		EventsDelayed:          p.eventsDelayed.Load(),
		EventsDeduplicated:     p.eventsDeduplicated.Load(),
		EventsPersisted:        p.eventsPersisted.Load(),
		ParquetFilesCreated:    p.parquetFilesCreated.Load(),
		RowsWritten:            p.rowsWritten.Load(),
		BytesWritten:           p.bytesWritten.Load(),
		QueueDepth:             int64(len(p.queue)),
		ProcessingLatencyNS:    p.processingLatencyNS.Load(),
		StorageFailures:        p.storageFailures.Load(),
		IntegrityFailures:      p.integrityFailures.Load(),
		SchemaFailures:         p.schemaFailures.Load(),
		DeadLetterCount:        p.deadLetterCount.Load(),
		BackpressureEvents:     p.backpressureEvents.Load(),
		BackpressureDurationNS: p.backpressureDurationNS.Load(),
	}
}
