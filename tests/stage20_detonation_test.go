package mantis_test

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/analyst"
	"github.com/GAURAVVV30/Mantis/internal/cases"
	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/detonation"
	"github.com/GAURAVVV30/Mantis/internal/evidence"
	"github.com/GAURAVVV30/Mantis/internal/guestextract"
	"github.com/GAURAVVV30/Mantis/internal/health"
	"github.com/GAURAVVV30/Mantis/internal/interfaces"
	"github.com/GAURAVVV30/Mantis/internal/network"
	"github.com/GAURAVVV30/Mantis/internal/sample"
	"github.com/GAURAVVV30/Mantis/internal/sandbox"
	"github.com/GAURAVVV30/Mantis/internal/staticanalysis"
)

type stage20SandboxMock struct{}

func (m *stage20SandboxMock) Create(ctx context.Context, cfg interfaces.SandboxConfig) error {
	return nil
}
func (m *stage20SandboxMock) Start(ctx context.Context, id interfaces.ExecutionID) error { return nil }
func (m *stage20SandboxMock) Stop(ctx context.Context, id interfaces.ExecutionID) error  { return nil }
func (m *stage20SandboxMock) Destroy(ctx context.Context, id interfaces.ExecutionID) error {
	return nil
}
func (m *stage20SandboxMock) Configure(ctx context.Context, id interfaces.ExecutionID, assets sandbox.BootAssets) error {
	return nil
}
func (m *stage20SandboxMock) Inspect(ctx context.Context, id interfaces.ExecutionID) (sandbox.InstanceInfo, error) {
	return sandbox.InstanceInfo{}, nil
}
func (m *stage20SandboxMock) ForceStop(ctx context.Context, id interfaces.ExecutionID) error {
	return nil
}
func (m *stage20SandboxMock) CheckPrerequisites(ctx context.Context) sandbox.PrerequisiteReport {
	return sandbox.PrerequisiteReport{Ready: true}
}
func (m *stage20SandboxMock) Status(ctx context.Context) sandbox.RuntimeStatus {
	return sandbox.RuntimeStatus{}
}

type stage20NetworkMock struct{}

func (m *stage20NetworkMock) Provision(ctx context.Context, id interfaces.ExecutionID) error {
	return nil
}
func (m *stage20NetworkMock) VerifyIsolation(ctx context.Context, id interfaces.ExecutionID) error {
	return nil
}
func (m *stage20NetworkMock) Teardown(ctx context.Context, id interfaces.ExecutionID) error {
	return nil
}
func (m *stage20NetworkMock) Inspect(ctx context.Context, id interfaces.ExecutionID) (network.InstanceNetwork, error) {
	return network.InstanceNetwork{}, nil
}
func (m *stage20NetworkMock) VerifyReport(ctx context.Context, id interfaces.ExecutionID) (network.IsolationReport, error) {
	return network.IsolationReport{}, nil
}
func (m *stage20NetworkMock) CheckPrerequisites(ctx context.Context) network.PrerequisiteReport {
	return network.PrerequisiteReport{Ready: true}
}
func (m *stage20NetworkMock) Status(ctx context.Context) network.NetworkStatus {
	return network.NetworkStatus{}
}

func TestStage18ToStage20ControlledDetonationIntegration(t *testing.T) {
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

	// 1. Stage 18: extract harmless synthetic bundle inside isolated workspace
	wsRoot := filepath.Join(root, "guest-ws")
	extractJobID := "exec-s20-e2e"
	scriptData := []byte("#!/bin/sh\necho harmless-stage20\n")

	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	w, _ := zw.Create("run.sh")
	_, _ = w.Write(scriptData)
	_ = zw.Close()

	inputDir := filepath.Join(wsRoot, extractJobID, "input")
	_ = os.MkdirAll(inputDir, 0o750)
	archPath := filepath.Join(inputDir, "bundle.zip")
	_ = os.WriteFile(archPath, zipBuf.Bytes(), 0o400)
	archSum := sha256.Sum256(zipBuf.Bytes())
	archHex := hex.EncodeToString(archSum[:])

	guestSvc, err := guestextract.NewService(wsRoot, guestextract.ExtractionPolicy{
		AllowedFormats:         []string{"zip"},
		MaxCompressedBytes:     1 << 20,
		MaxTotalExtractedBytes: 1 << 20,
		MaxEntryBytes:          512 << 10,
		MaxEntries:             16,
		MaxDirectoryDepth:      8,
		MaxNestedDepth:         1,
		MaxNestedArchives:      2,
		Timeout:                10 * time.Second,
	})
	if err != nil {
		t.Fatalf("guestextract.NewService: %v", err)
	}
	extManifest, err := guestSvc.ProcessArtifact(ctx, guestextract.ProcessRequest{
		CaseID:         "CASE-S20-TEMP",
		JobID:          extractJobID,
		ArtifactID:     "ART-S20-ZIP",
		ArchivePath:    archPath,
		ExpectedSHA256: archHex,
		ExpectedSize:   int64(zipBuf.Len()),
	})
	if err != nil || extManifest.ExtractedCount != 1 {
		t.Fatalf("ProcessArtifact failed: %+v err=%v", extManifest, err)
	}

	// 2. Stage 19: static analysis of extracted artifact
	pipe := staticanalysis.NewPipeline(cfg.StaticAnalysis)
	batch, err := pipe.AnalyzeExtractionManifest(ctx, extManifest, filepath.Join(wsRoot, extractJobID, "extracted"))
	if err != nil || batch.ArtifactsTotal != 1 {
		t.Fatalf("AnalyzeExtractionManifest failed: %+v err=%v", batch, err)
	}

	// 3. Stage 2 & 3: register case and derived extracted artifact evidence
	caseMgr, err := cases.NewManager(cfg.Storage.CasesDir)
	if err != nil {
		t.Fatalf("cases.NewManager: %v", err)
	}
	scriptSum := sha256.Sum256(scriptData)
	scriptHex := hex.EncodeToString(scriptSum[:])
	caseRec, err := caseMgr.RegisterSample(ctx, cases.RegisterRequest{
		OriginalFilename: "bundle.zip",
		StoredSample: sample.StoredSample{
			SHA256:      archHex,
			SizeBytes:   int64(zipBuf.Len()),
			StoragePath: archPath,
			Identification: sample.Identification{
				DetectedType: "zip",
				DetectedMIME: "application/zip",
			},
		},
		IngestionSource: "stage20_e2e_test",
	})
	if err != nil {
		t.Fatalf("caseMgr.RegisterSample: %v", err)
	}

	evStore, err := evidence.NewStore(cfg.Storage.EvidenceDir, cfg.Storage.TempDir, cfg.Evidence.MaxEvidenceBytes, cfg.Evidence.RetentionDays, caseMgr)
	if err != nil {
		t.Fatalf("evidence.NewStore: %v", err)
	}
	acq, err := evStore.Acquire(ctx, evidence.AcquireRequest{
		CaseID:           caseRec.ID,
		Class:            evidence.ClassDerived,
		Type:             "extracted_artifact",
		OriginalFilename: "run.sh",
		AcquiredAt:       time.Now().UTC(),
		Provenance: evidence.Provenance{
			Source: "stage18:guestextract",
			Method: "extract",
			Actor:  "mantis",
		},
	}, bytes.NewReader(scriptData))
	if err != nil {
		t.Fatalf("evStore.Acquire: %v", err)
	}

	// 4. Stage 20: real UDSGuestLauncher over a temporary Unix socket + mock VM/net
	sockDir, err := os.MkdirTemp("/tmp", "mantis-s20-e2e-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	defer os.RemoveAll(sockDir)

	sockPath := filepath.Join(sockDir, "guest.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("net.Listen unix: %v", err)
	}
	defer ln.Close()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		line, err := br.ReadBytes('\n')
		if err != nil {
			return
		}
		var req detonation.GuestLaunchRequest
		if err := json.Unmarshal(line, &req); err != nil {
			return
		}
		resp := detonation.GuestLaunchResult{
			Started:  req.AuthToken == "s20-token",
			ExitCode: 0,
			Observations: []detonation.GuestObservation{
				{
					EventID:       "g-1",
					Timestamp:     time.Now().UTC(),
					Source:        "guest_exec_monitor",
					Category:      "process",
					ProcessID:     42,
					ObjectRef:     "/workspace/run.sh",
					Action:        "exec",
					Outcome:       "ok",
					TrustLevel:    detonation.TrustGuestObserved,
					SensorVersion: "guest-agent-v1",
				},
			},
		}
		b, _ := json.Marshal(resp)
		_, _ = conn.Write(append(b, '\n'))
	}()

	detCtrl, err := detonation.NewController(
		cfg,
		caseMgr,
		evStore,
		&stage20SandboxMock{},
		&stage20NetworkMock{},
		&detonation.UDSGuestLauncher{SocketPath: sockPath, AuthToken: "s20-token"},
	)
	if err != nil {
		t.Fatalf("detonation.NewController: %v", err)
	}

	job, err := detCtrl.RequestDetonation(ctx, detonation.DetonationRequest{
		Policy: detonation.ExecutionPolicy{
			PolicyVersion:             "stage20.v1",
			CaseID:                    string(caseRec.ID),
			ArtifactID:                "art-run-sh",
			OriginalArchiveID:         "arch-bundle-zip",
			EvidenceID:                string(acq.Record.ID),
			GuestImageID:              "mantis-guest-v1",
			AllowedMode:               detonation.ModeScriptSandbox,
			VCPUs:                     1,
			MemoryMB:                  256,
			DiskMB:                    512,
			MaxRuntime:                5 * time.Second,
			NetworkSimulationRequired: true,
			TelemetryRequired:         true,
			AbortOnTelemetryLoss:      true,
			AuthorizedBy:              "analyst-e2e",
		},
		RelativePath:   "run.sh",
		ExpectedSHA256: scriptHex,
		StaticContext: &detonation.StaticContext{
			StaticSchemaVersion: "mantis.stage19.static/v1",
			DetectedFormat:      "script",
			ExpectedSHA256:      scriptHex,
		},
	})
	if err != nil {
		t.Fatalf("RequestDetonation: %v", err)
	}
	if job.State != detonation.StateComplete || !job.CleanedUp || !job.IsolationVerified {
		t.Fatalf("unexpected Stage 20 job state: %+v", job)
	}
	for _, evID := range []string{job.TimelineEvidenceID, job.FindingsEvidenceID, job.ManifestEvidenceID} {
		if err := evStore.Verify(ctx, interfaces.EvidenceID(evID)); err != nil {
			t.Fatalf("Stage 3 Verify failed for %s: %v", evID, err)
		}
	}

	// 5. Stage 13 Analyst Server routes for Stage 20 detonation readback
	hm := health.NewManager("1.0.0-s20")
	srv, err := analyst.NewServer(cfg, analyst.BuildMetadata{Version: "1.0.0-s20", Commit: "dev", Platform: "linux/amd64"}, hm)
	if err != nil {
		t.Fatalf("analyst.NewServer: %v", err)
	}

	for _, tc := range []struct {
		method string
		path   string
		want   int
	}{
		{http.MethodGet, "/api/v1/detonation/" + job.JobID, http.StatusOK},
		{http.MethodGet, "/api/v1/detonation/" + job.JobID + "/timeline", http.StatusOK},
		{http.MethodGet, "/api/v1/detonation/" + job.JobID + "/manifest", http.StatusOK},
		{http.MethodGet, "/api/v1/detonation/nonexistent-job", http.StatusNotFound},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Fatalf("%s %s: expected status %d, got %d (%s)", tc.method, tc.path, tc.want, rec.Code, rec.Body.String())
		}
	}
}
