package analytics

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/datalake"
)

func setupAnalyticsEnv(t testing.TB) (config.Config, *datalake.Pipeline, *Service) {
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
	cfg.Storage.AnalyticsDir = filepath.Join(root, "analytics")

	lake, err := datalake.NewPipeline(cfg)
	if err != nil {
		t.Fatalf("datalake.NewPipeline: %v", err)
	}
	svc, err := NewService(cfg, lake.Catalog(), nil)
	if err != nil {
		t.Fatalf("analytics.NewService: %v", err)
	}
	return cfg, lake, svc
}

func TestSecurityValidationPathConfinementAndSQLi(t *testing.T) {
	cfg, lake, _ := setupAnalyticsEnv(t)
	defer lake.Close(context.Background())

	// Arbitrary SQL / unknown template rejected
	err := ValidateQueryRequest(cfg.Analytics, QueryRequest{Template: QueryTemplate("SELECT * FROM read_parquet('/etc/passwd')")})
	if !errors.Is(err, ErrInvalidQuery) {
		t.Fatalf("expected ErrInvalidQuery for arbitrary SQL template, got: %v", err)
	}

	// SQL injection in parameters rejected
	for _, bad := range []string{"CASE; DROP TABLE x;--", "CASE UNION SELECT 1", "../etc/passwd", "a\x00b"} {
		if err := ValidateQueryRequest(cfg.Analytics, QueryRequest{Template: TemplateBehavioralTimeline, CaseID: bad}); !errors.Is(err, ErrInvalidQuery) {
			t.Fatalf("expected ErrInvalidQuery for %q, got: %v", bad, err)
		}
	}

	// LimitRows out of bounds rejected
	err = ValidateQueryRequest(cfg.Analytics, QueryRequest{Template: TemplateBehavioralTimeline, LimitRows: cfg.Analytics.MaxResultRows + 1})
	if !errors.Is(err, ErrResourceExhausted) {
		t.Fatalf("expected ErrResourceExhausted, got: %v", err)
	}

	// Path confinement rejects traversal and symlinks
	approved := filepath.Join(cfg.Storage.DataLakeDir, "parquet")
	if _, err := ConfineDatasetPath(approved, filepath.Join(approved, "..", "secret.parquet")); !errors.Is(err, ErrPathViolation) {
		t.Fatalf("expected ErrPathViolation on traversal, got: %v", err)
	}
	target := filepath.Join(approved, "real.parquet")
	_ = os.WriteFile(target, []byte("PAR1"), 0o640)
	link := filepath.Join(approved, "link.parquet")
	_ = os.Symlink(target, link)
	if _, err := ConfineDatasetPath(approved, link); !errors.Is(err, ErrPathViolation) {
		t.Fatalf("expected ErrPathViolation on symlink, got: %v", err)
	}

	// Log injection sanitization
	if got := SanitizeLogField("case-1\nFAKE_LOG_ENTRY"); got != "case-1 FAKE_LOG_ENTRY" {
		t.Fatalf("unexpected sanitized log field: %q", got)
	}
}

func TestCrossSourceCorrelationIsolationFeaturesAndIdempotency(t *testing.T) {
	_, lake, svc := setupAnalyticsEnv(t)
	defer lake.Close(context.Background())

	now := time.Now().UTC().Truncate(time.Microsecond)
	subs := []datalake.RawSubmission{
		// Job 1: process + network + static finding for ART-1
		{
			CaseID: "CASE-A", AnalysisJobID: "JOB-1", ArtifactID: "ART-1",
			Source: "stage19_static", SourceClass: "static", SourceEventID: "s1",
			EventType: "static_artifact_analyzed", EventCategory: "static_analysis",
			EventTimestamp: &now, TrustLevel: datalake.TrustDerived, EvidenceReference: "ev-1",
		},
		{
			CaseID: "CASE-A", AnalysisJobID: "JOB-1", ArtifactID: "ART-1",
			Source: "guest_exec", SourceClass: "dynamic", SourceEventID: "d1",
			EventType: "exec", EventCategory: "process",
			EventTimestamp: &now, TrustLevel: datalake.TrustGuestAgentReported, EvidenceReference: "ev-2",
		},
		{
			CaseID: "CASE-A", AnalysisJobID: "JOB-1", ArtifactID: "ART-1",
			Source: "inetsim_dns", SourceClass: "network", SourceEventID: "n1",
			EventType: "dns_query", EventCategory: "network",
			EventTimestamp: &now, TrustLevel: datalake.TrustSimulated, EvidenceReference: "ev-3",
			Attributes: map[string]string{"object_ref": "c2.invalid"},
		},
		// Job 2: separate execution with ONLY process event -> must NOT correlate with Job 1's network event!
		{
			CaseID: "CASE-A", AnalysisJobID: "JOB-2", ArtifactID: "ART-2",
			Source: "guest_exec", SourceClass: "dynamic", SourceEventID: "d2",
			EventType: "exec", EventCategory: "process",
			EventTimestamp: nil, TrustLevel: datalake.TrustSuspectedTampered, // missing timestamp & tamper signal
		},
	}

	if err := lake.SubmitBatch(context.Background(), subs); err != nil {
		t.Fatalf("SubmitBatch: %v", err)
	}
	if err := lake.Flush(context.Background()); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	// Execute allowlisted queries
	qRes, err := svc.ExecuteQuery(context.Background(), QueryRequest{
		Template: TemplateCrossSourceCorrelations,
		CaseID:   "CASE-A",
	})
	if err != nil {
		t.Fatalf("ExecuteQuery correlations: %v", err)
	}
	if qRes.RowCount == 0 {
		t.Fatal("expected >= 1 correlation rows")
	}

	// Build derived features & verify idempotency
	m1, err := svc.BuildDerivedFeatures(context.Background(), "CASE-A", "", nil)
	if err != nil {
		t.Fatalf("BuildDerivedFeatures: %v", err)
	}
	if m1.FeatureCount != 10 || m1.CorrelationCount < 3 { // 5 features * 2 jobs = 10
		t.Fatalf("unexpected feature/correlation counts: features=%d corrs=%d", m1.FeatureCount, m1.CorrelationCount)
	}
	if m1.DataQuality.MissingTimestamps != 1 || m1.DataQuality.MissingProvenanceRefs != 1 {
		t.Fatalf("expected data quality issues surfaced, got %+v", m1.DataQuality)
	}

	m2, err := svc.BuildDerivedFeatures(context.Background(), "CASE-A", "", nil)
	if err != nil {
		t.Fatalf("BuildDerivedFeatures idempotent: %v", err)
	}
	if m2.DerivedDatasetID != m1.DerivedDatasetID || m2.OutputSHA256 != m1.OutputSHA256 {
		t.Fatalf("expected idempotent derived dataset %s, got %s", m1.DerivedDatasetID, m2.DerivedDatasetID)
	}
}

func TestQueryCancellation(t *testing.T) {
	_, lake, svc := setupAnalyticsEnv(t)
	defer lake.Close(context.Background())

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := svc.ExecuteQuery(ctx, QueryRequest{Template: TemplateBehavioralTimeline, CaseID: "CASE-C"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got: %v", err)
	}
	if svc.Metrics().CancelledOperations == 0 {
		t.Fatal("expected CancelledOperations metric incremented")
	}
}

func BenchmarkAnalyticsQueryAndFeatures(b *testing.B) {
	_, lake, svc := setupAnalyticsEnv(b)
	defer lake.Close(context.Background())

	now := time.Now().UTC()
	var batch []datalake.RawSubmission
	for i := 0; i < 500; i++ {
		batch = append(batch, datalake.RawSubmission{
			CaseID: "CASE-BENCH", AnalysisJobID: "JOB-BENCH", Source: "bench", SourceClass: "dynamic",
			EventType: "exec", EventCategory: "process", EventTimestamp: &now, TrustLevel: datalake.TrustHostObserved,
		})
	}
	_ = lake.SubmitBatch(context.Background(), batch)
	_ = lake.Flush(context.Background())

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := svc.ExecuteQuery(context.Background(), QueryRequest{
			Template: TemplateProcessActivity,
			CaseID:   "CASE-BENCH",
		}); err != nil {
			b.Fatalf("ExecuteQuery: %v", err)
		}
	}
}
