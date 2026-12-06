package datalake

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/config"
)

func setupLakeConfig(t testing.TB) config.Config {
	t.Helper()
	root := t.TempDir()
	cfg := config.Default()
	cfg.Storage.DataDir = root
	cfg.Storage.TempDir = filepath.Join(root, "tmp")
	cfg.Storage.SamplesDir = filepath.Join(root, "samples")
	cfg.Storage.CasesDir = filepath.Join(root, "cases")
	cfg.Storage.EvidenceDir = filepath.Join(root, "evidence")
	cfg.Storage.RuntimeDir = filepath.Join(root, "runtime")
	cfg.Storage.NetworkDir = filepath.Join(root, "network")
	cfg.Storage.ExecutionDir = filepath.Join(root, "execution")
	cfg.Storage.TelemetryDir = filepath.Join(root, "telemetry")
	cfg.Storage.ProcessingDir = filepath.Join(root, "processing")
	cfg.Storage.IntelDir = filepath.Join(root, "intel")
	cfg.Storage.AIDir = filepath.Join(root, "ai")
	cfg.Storage.AttackDir = filepath.Join(root, "attack")
	cfg.Storage.RiskDir = filepath.Join(root, "risk")
	cfg.Storage.ReportDir = filepath.Join(root, "reports")
	cfg.Storage.IntakeDir = filepath.Join(root, "intake")
	cfg.Storage.DetonationDir = filepath.Join(root, "detonation")
	cfg.Storage.KernelDir = filepath.Join(root, "kernel")
	cfg.Storage.DataLakeDir = filepath.Join(root, "datalake")
	return cfg
}

func TestParquetRoundTripAndTrustPreservation(t *testing.T) {
	cfg := setupLakeConfig(t)
	for _, comp := range []string{"gzip", "uncompressed"} {
		t.Run(comp, func(t *testing.T) {
			cfgCopy := cfg
			cfgCopy.Storage.DataLakeDir = filepath.Join(t.TempDir(), "datalake")
			cfgCopy.DataLake.Compression = comp
			cfgCopy.DataLake.MaxRowsPerRowGroup = 2

			p, err := NewPipeline(cfgCopy)
			if err != nil {
				t.Fatalf("NewPipeline: %v", err)
			}
			defer p.Close(context.Background())

			now := time.Now().UTC().Truncate(time.Microsecond)
			subs := []RawSubmission{
				{
					CaseID:            "CASE-001",
					AnalysisJobID:     "JOB-001",
					ArtifactID:        "ART-001",
					VMID:              "VM-001",
					KernelProfileID:   "linux-6.1-lts-x86_64-kprobes-v1",
					Source:            "host_supervisor",
					SourceClass:       "host",
					SourceEventID:     "ev-1",
					EventType:         "vm_started",
					EventCategory:     "lifecycle",
					EventTimestamp:    &now,
					TrustLevel:        TrustHostObserved,
					EvidenceReference: "ev-ref-1",
					Attributes:        map[string]string{"pid": "1234", "mode": "isolated"},
				},
				{
					CaseID:          "CASE-001",
					AnalysisJobID:   "JOB-001",
					Source:          "guest_agent",
					SourceClass:     "host",
					SourceEventID:   "ev-2",
					EventType:       "exec",
					EventCategory:   "lifecycle",
					EventTimestamp:  nil, // missing optional timestamp -> ordering_ambiguous
					TrustLevel:      TrustSuspectedTampered,
					KernelProfileID: "linux-6.1-lts-x86_64-kprobes-v1",
				},
				{
					CaseID:          "CASE-001",
					AnalysisJobID:   "JOB-001",
					Source:          "inetsim",
					SourceClass:     "host",
					SourceEventID:   "ev-3",
					EventType:       "dns_query",
					EventCategory:   "lifecycle",
					EventTimestamp:  &now,
					TrustLevel:      TrustSimulated,
					KernelProfileID: "linux-6.1-lts-x86_64-kprobes-v1",
				},
			}

			if err := p.SubmitBatch(context.Background(), subs); err != nil {
				t.Fatalf("SubmitBatch: %v", err)
			}
			if err := p.Flush(context.Background()); err != nil {
				t.Fatalf("Flush: %v", err)
			}

			datasets, err := p.Catalog().ListDatasets(context.Background(), DatasetFilter{CaseID: "CASE-001"})
			if err != nil || len(datasets) != 1 {
				t.Fatalf("expected 1 dataset, got %d err=%v", len(datasets), err)
			}
			if err := p.Catalog().VerifyDatasetIntegrity(context.Background(), datasets[0].DatasetID); err != nil {
				t.Fatalf("VerifyDatasetIntegrity: %v", err)
			}

			rows, manifest, err := p.Catalog().ReadDatasetRows(context.Background(), datasets[0].DatasetID)
			if err != nil {
				t.Fatalf("ReadDatasetRows: %v", err)
			}
			if len(rows) != 3 || manifest.RowGroupCount != 2 {
				t.Fatalf("expected 3 rows across 2 row groups, got rows=%d rg=%d", len(rows), manifest.RowGroupCount)
			}
			if rows[0].TrustLevel != TrustHostObserved || rows[1].TrustLevel != TrustSuspectedTampered || rows[2].TrustLevel != TrustSimulated {
				t.Fatalf("trust levels altered: %v, %v, %v", rows[0].TrustLevel, rows[1].TrustLevel, rows[2].TrustLevel)
			}
			if rows[1].EventTimestamp != nil || rows[1].ProcessingStatus != StatusOrderingAmbiguous {
				t.Fatalf("expected nil timestamp & ordering_ambiguous, got ts=%v status=%s", rows[1].EventTimestamp, rows[1].ProcessingStatus)
			}
			if rows[0].Attributes["pid"] != "1234" {
				t.Fatalf("expected attributes preserved, got %+v", rows[0].Attributes)
			}
		})
	}
}

func TestDeduplicationClockDriftLateAndDeadLetterRawPreservation(t *testing.T) {
	cfg := setupLakeConfig(t)
	p, err := NewPipeline(cfg)
	if err != nil {
		t.Fatalf("NewPipeline: %v", err)
	}
	defer p.Close(context.Background())

	now := time.Now().UTC()
	future := now.Add(30 * time.Minute)
	past := now.Add(-30 * time.Minute)

	// 1. Duplicate SourceEventID -> deduplicated
	_ = p.Submit(context.Background(), RawSubmission{
		CaseID: "C1", AnalysisJobID: "J1", Source: "s1", SourceClass: "dynamic",
		SourceEventID: "dup-1", EventType: "open", EventCategory: "file",
		EventTimestamp: &now, TrustLevel: TrustGuestAgentReported,
	})
	_ = p.Submit(context.Background(), RawSubmission{
		CaseID: "C1", AnalysisJobID: "J1", Source: "s1", SourceClass: "dynamic",
		SourceEventID: "dup-1", EventType: "open", EventCategory: "file",
		EventTimestamp: &now, TrustLevel: TrustGuestAgentReported,
	})

	// 2. Legitimate repeated events without SourceEventID and identical timestamp+payload -> BOTH preserved
	for i := 0; i < 2; i++ {
		_ = p.Submit(context.Background(), RawSubmission{
			CaseID: "C1", AnalysisJobID: "J1", Source: "s1", SourceClass: "dynamic",
			EventType: "poll", EventCategory: "file",
			EventTimestamp: &now, TrustLevel: TrustGuestAgentReported,
		})
	}

	// 3. Clock drift & late arriving
	_ = p.Submit(context.Background(), RawSubmission{
		CaseID: "C1", AnalysisJobID: "J1", Source: "s1", SourceClass: "dynamic",
		SourceEventID: "drift-1", EventType: "skew", EventCategory: "file",
		EventTimestamp: &future, TrustLevel: TrustGuestAgentReported,
	})
	_ = p.Submit(context.Background(), RawSubmission{
		CaseID: "C1", AnalysisJobID: "J1", Source: "s1", SourceClass: "dynamic",
		SourceEventID: "late-1", EventType: "delayed", EventCategory: "file",
		EventTimestamp: &past, TrustLevel: TrustGuestAgentReported,
	})

	// 4. Invalid event (missing required CaseID) -> DLQ + raw event STILL preserved
	_ = p.Submit(context.Background(), RawSubmission{
		CaseID: "", AnalysisJobID: "J1", Source: "bad_src", SourceClass: "dynamic",
		SourceEventID: "bad-1", EventType: "bad", EventCategory: "file",
		TrustLevel: TrustUnverified,
	})

	if err := p.Flush(context.Background()); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	m := p.Metrics()
	if m.EventsDeduplicated != 1 || m.EventsRejected != 1 || m.EventsDelayed != 1 || m.DeadLetterCount != 1 {
		t.Fatalf("unexpected metrics: %+v", m)
	}
	if m.EventsPersisted != 5 { // 1 unique + 2 legitimate repeated + 1 drift + 1 late
		t.Fatalf("expected 5 persisted events, got %d", m.EventsPersisted)
	}

	dlqs, err := p.ListDeadLetters()
	if err != nil || len(dlqs) != 1 || dlqs[0].RawRecordID == "" {
		t.Fatalf("expected 1 DLQ with preserved RawRecordID, got %+v err=%v", dlqs, err)
	}
	// Verify raw event is still recoverable from RawStore even after normalization failed!
	if _, err := p.RawStore().Load(dlqs[0].RawRecordID, dlqs[0].Timestamp, ""); err != nil {
		t.Fatalf("expected raw event recoverable after normalization failure: %v", err)
	}
}

func TestCorruptedParquetIntegrityMismatchAndTempRecovery(t *testing.T) {
	cfg := setupLakeConfig(t)

	// Simulate interrupted temp file left before startup
	orphaned := filepath.Join(cfg.Storage.DataLakeDir, "parquet", ".tmp-interrupted")
	_ = os.MkdirAll(filepath.Dir(orphaned), 0o750)
	_ = os.WriteFile(orphaned, []byte("partial"), 0o640)

	p, err := NewPipeline(cfg)
	if err != nil {
		t.Fatalf("NewPipeline: %v", err)
	}
	defer p.Close(context.Background())

	if _, err := os.Stat(orphaned); !os.IsNotExist(err) {
		t.Fatal("expected orphaned .tmp-* file cleaned on startup")
	}

	now := time.Now().UTC()
	_ = p.Submit(context.Background(), RawSubmission{
		CaseID: "C-INT", AnalysisJobID: "J-INT", Source: "host", SourceClass: "host",
		SourceEventID: "e1", EventType: "start", EventCategory: "runtime",
		EventTimestamp: &now, TrustLevel: TrustHostObserved,
	})
	_ = p.Flush(context.Background())

	ds, _ := p.Catalog().ListDatasets(context.Background(), DatasetFilter{CaseID: "C-INT"})
	fullPath, _ := p.Catalog().safeDatasetPath(ds[0].RelativeFilePath)
	_ = os.Chmod(fullPath, 0o640)
	_ = os.WriteFile(fullPath, []byte("CORRUPT-BYTES"), 0o440)

	if err := p.Catalog().VerifyDatasetIntegrity(context.Background(), ds[0].DatasetID); err == nil {
		t.Fatal("expected integrity verification failure on corrupted Parquet file")
	}
}

func TestSchemaEvolutionAndRetentionAndBackpressure(t *testing.T) {
	v1, err := CanonicalSchemaSpec(CanonicalSchemaVersion)
	if err != nil {
		t.Fatalf("v1 spec: %v", err)
	}
	v2, err := CanonicalSchemaSpec(CanonicalSchemaVersionV2)
	if err != nil {
		t.Fatalf("v2 spec: %v", err)
	}
	if err := CheckSchemaEvolution(v1, v2); err != nil {
		t.Fatalf("expected backward-compatible v1->v2 evolution, got: %v", err)
	}
	// Breaking change: remove a field
	broken := v2
	broken.Fields = broken.Fields[1:]
	if err := CheckSchemaEvolution(v1, broken); err == nil {
		t.Fatal("expected breaking field removal rejected")
	}

	// Retention test with PreservationHold
	cfg := setupLakeConfig(t)
	p, err := NewPipeline(cfg)
	if err != nil {
		t.Fatalf("NewPipeline: %v", err)
	}
	now := time.Now().UTC()
	_ = p.Submit(context.Background(), RawSubmission{
		CaseID: "C-RET1", AnalysisJobID: "J1", Source: "h", SourceClass: "host",
		SourceEventID: "r1", EventType: "t", EventCategory: "cat",
		EventTimestamp: &now, TrustLevel: TrustHostObserved,
	})
	_ = p.Submit(context.Background(), RawSubmission{
		CaseID: "C-RET2", AnalysisJobID: "J2", Source: "h", SourceClass: "host",
		SourceEventID: "r2", EventType: "t", EventCategory: "cat",
		EventTimestamp: &now, TrustLevel: TrustHostObserved,
	})
	_ = p.Flush(context.Background())

	list, _ := p.Catalog().ListDatasets(context.Background(), DatasetFilter{})
	_ = p.Catalog().SetPreservationHold(list[0].DatasetID, true)
	audited, err := p.Catalog().ApplyRetention(context.Background(), now.AddDate(0, 0, 40), 30)
	if err != nil || len(audited) != 1 || audited[0].DatasetID != list[1].DatasetID {
		t.Fatalf("expected only non-held dataset expired, got audited=%+v err=%v", audited, err)
	}
	_ = p.Close(context.Background())

	// Concurrent ingestion + graceful shutdown
	cfg2 := setupLakeConfig(t)
	cfg2.DataLake.Workers = 4
	cfg2.DataLake.BatchSize = 8
	p2, err := NewPipeline(cfg2)
	if err != nil {
		t.Fatalf("NewPipeline p2: %v", err)
	}
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(gid int) {
			defer wg.Done()
			for i := 0; i < 10; i++ {
				_ = p2.Submit(context.Background(), RawSubmission{
					CaseID: "C-CONC", AnalysisJobID: "J-CONC", Source: "host", SourceClass: "host",
					EventType: "ping", EventCategory: "runtime",
					EventTimestamp: &now, TrustLevel: TrustHostObserved,
				})
			}
		}(g)
	}
	wg.Wait()
	if err := p2.Close(context.Background()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if p2.Metrics().EventsPersisted != 40 {
		t.Fatalf("expected 40 persisted events, got %d", p2.Metrics().EventsPersisted)
	}
}

func BenchmarkPipelineSubmitAndFlush(b *testing.B) {
	cfg := setupLakeConfig(b)
	cfg.DataLake.QueueCapacity = 1024
	cfg.DataLake.BatchSize = 128
	p, err := NewPipeline(cfg)
	if err != nil {
		b.Fatalf("NewPipeline: %v", err)
	}
	defer p.Close(context.Background())

	now := time.Now().UTC()
	sub := RawSubmission{
		CaseID: "CASE-BENCH", AnalysisJobID: "JOB-BENCH", Source: "bench", SourceClass: "host",
		EventType: "syscall", EventCategory: "process", EventTimestamp: &now, TrustLevel: TrustHostObserved,
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := p.Submit(context.Background(), sub); err != nil {
			b.Fatalf("Submit: %v", err)
		}
	}
	_ = p.Flush(context.Background())
}
