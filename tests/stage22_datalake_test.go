package mantis_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/analyst"
	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/datalake"
	"github.com/GAURAVVV30/Mantis/internal/detonation"
	"github.com/GAURAVVV30/Mantis/internal/health"
	"github.com/GAURAVVV30/Mantis/internal/kernelprofile"
	"github.com/GAURAVVV30/Mantis/internal/staticanalysis"
)

func TestStage19ToStage22DataLakeAndAnalystIntegration(t *testing.T) {
	ctx := context.Background()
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

	p, err := datalake.NewPipeline(cfg)
	if err != nil {
		t.Fatalf("datalake.NewPipeline: %v", err)
	}

	now := time.Now().UTC().Truncate(time.Microsecond)

	// Stage 19 static analysis submission
	staticSubs := datalake.FromStaticReport(staticanalysis.ArtifactReport{
		SchemaVersion:   staticanalysis.SchemaVersion,
		AnalyzerVersion: staticanalysis.AnalyzerVersion,
		CaseID:          "CASE-S22",
		JobID:           "JOB-S19",
		ArtifactID:      "ART-S22",
		Status:          "completed",
		AnalyzedAt:      now,
		Hashes:          staticanalysis.HashSet{SHA256: "deadbeef"},
		Identity:        staticanalysis.FileIdentity{DetectedFormat: "ELF"},
	}, "ev-static-1")

	// Stage 20 dynamic detonation timeline submission
	detSubs := datalake.FromDetonationTimeline([]detonation.TimelineEvent{
		{
			CaseID:         "CASE-S22",
			JobID:          "JOB-S20",
			ArtifactID:     "ART-S22",
			VMID:           "VM-20",
			EventID:        "det-1",
			Timestamp:      now,
			CollectionTime: now,
			EventSource:    "inetsim_dns",
			Category:       "network",
			Action:         "dns_query",
			Outcome:        "simulated",
			TrustLevel:     detonation.TrustSimulated,
			SensorVersion:  "inetsim-v1",
			EvidenceRef:    "ev-det-1",
		},
	})

	// Stage 21 kernel telemetry submission
	kernSubs := datalake.FromKernelTelemetry([]kernelprofile.KernelTelemetryEvent{
		{
			EventID:          "kern-1",
			CaseID:           "CASE-S22",
			JobID:            "JOB-S21",
			VMID:             "VM-21",
			ArtifactID:       "ART-S22",
			KernelProfileID:  "linux-6.1-lts-x86_64-kprobes-v1",
			Timestamp:        now,
			Source:           "module_notifier",
			TrustLevel:       kernelprofile.TrustGuestKernelObserved,
			SensorVersion:    "kagent-v1",
			Category:         "module_load_attempt",
			Action:           "finit_module",
			Outcome:          "loaded",
			EvidenceRef:      "ev-kern-1",
			CollectionStatus: "collected",
		},
	})

	var all []datalake.RawSubmission
	all = append(all, staticSubs...)
	all = append(all, detSubs...)
	all = append(all, kernSubs...)

	if err := p.SubmitBatch(ctx, all); err != nil {
		t.Fatalf("SubmitBatch: %v", err)
	}
	if err := p.Close(ctx); err != nil {
		t.Fatalf("Pipeline.Close: %v", err)
	}

	datasets, err := p.Catalog().ListDatasets(ctx, datalake.DatasetFilter{CaseID: "CASE-S22"})
	if err != nil || len(datasets) != 3 {
		t.Fatalf("expected 3 partitioned datasets (static, network, kernel), got %d err=%v", len(datasets), err)
	}
	for _, ds := range datasets {
		if err := p.Catalog().VerifyDatasetIntegrity(ctx, ds.DatasetID); err != nil {
			t.Fatalf("VerifyDatasetIntegrity(%s): %v", ds.DatasetID, err)
		}
	}

	// Stage 13 Analyst API readback & verification
	hm := health.NewManager("1.0.0-s22")
	srv, err := analyst.NewServer(cfg, analyst.BuildMetadata{Version: "1.0.0-s22", Commit: "dev", Platform: "linux/amd64"}, hm)
	if err != nil {
		t.Fatalf("analyst.NewServer: %v", err)
	}
	for _, tc := range []struct {
		path string
		want int
	}{
		{"/api/v1/datalake/metrics", http.StatusOK},
		{"/api/v1/datalake/datasets?case_id=CASE-S22", http.StatusOK},
		{"/api/v1/datalake/datasets/" + datasets[0].DatasetID, http.StatusOK},
		{"/api/v1/datalake/datasets/" + datasets[0].DatasetID + "/verify", http.StatusOK},
		{"/api/v1/datalake/dlq", http.StatusOK},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Fatalf("GET %s: expected %d, got %d (%s)", tc.path, tc.want, rec.Code, rec.Body.String())
		}
	}
}
