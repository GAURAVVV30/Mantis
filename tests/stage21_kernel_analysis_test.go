package mantis_test

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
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
	"github.com/GAURAVVV30/Mantis/internal/evidence"
	"github.com/GAURAVVV30/Mantis/internal/guestextract"
	"github.com/GAURAVVV30/Mantis/internal/health"
	"github.com/GAURAVVV30/Mantis/internal/interfaces"
	"github.com/GAURAVVV30/Mantis/internal/kernelprofile"
	"github.com/GAURAVVV30/Mantis/internal/network"
	"github.com/GAURAVVV30/Mantis/internal/sample"
	"github.com/GAURAVVV30/Mantis/internal/sandbox"
	"github.com/GAURAVVV30/Mantis/internal/staticanalysis"
)

type stage21SandboxMock struct {
	assets []sandbox.BootAssets
}

func (m *stage21SandboxMock) Create(ctx context.Context, cfg interfaces.SandboxConfig) error {
	return nil
}
func (m *stage21SandboxMock) Start(ctx context.Context, id interfaces.ExecutionID) error { return nil }
func (m *stage21SandboxMock) Stop(ctx context.Context, id interfaces.ExecutionID) error  { return nil }
func (m *stage21SandboxMock) Destroy(ctx context.Context, id interfaces.ExecutionID) error {
	return nil
}
func (m *stage21SandboxMock) Configure(ctx context.Context, id interfaces.ExecutionID, assets sandbox.BootAssets) error {
	m.assets = append(m.assets, assets)
	return nil
}
func (m *stage21SandboxMock) Inspect(ctx context.Context, id interfaces.ExecutionID) (sandbox.InstanceInfo, error) {
	return sandbox.InstanceInfo{}, nil
}
func (m *stage21SandboxMock) ForceStop(ctx context.Context, id interfaces.ExecutionID) error {
	return nil
}
func (m *stage21SandboxMock) CheckPrerequisites(ctx context.Context) sandbox.PrerequisiteReport {
	return sandbox.PrerequisiteReport{Ready: true}
}
func (m *stage21SandboxMock) Status(ctx context.Context) sandbox.RuntimeStatus {
	return sandbox.RuntimeStatus{}
}

type stage21NetworkMock struct{}

func (m *stage21NetworkMock) Provision(ctx context.Context, id interfaces.ExecutionID) error {
	return nil
}
func (m *stage21NetworkMock) VerifyIsolation(ctx context.Context, id interfaces.ExecutionID) error {
	return nil
}
func (m *stage21NetworkMock) Teardown(ctx context.Context, id interfaces.ExecutionID) error {
	return nil
}
func (m *stage21NetworkMock) Inspect(ctx context.Context, id interfaces.ExecutionID) (network.InstanceNetwork, error) {
	return network.InstanceNetwork{}, nil
}
func (m *stage21NetworkMock) VerifyReport(ctx context.Context, id interfaces.ExecutionID) (network.IsolationReport, error) {
	return network.IsolationReport{}, nil
}
func (m *stage21NetworkMock) CheckPrerequisites(ctx context.Context) network.PrerequisiteReport {
	return network.PrerequisiteReport{Ready: true}
}
func (m *stage21NetworkMock) Status(ctx context.Context) network.NetworkStatus {
	return network.NetworkStatus{}
}

func buildStage21TestKO(vermagic string) []byte {
	shstrtab := []byte("\x00.shstrtab\x00.modinfo\x00")
	modinfo := []byte("name=stage21_test_ko\x00license=GPL\x00vermagic=" + vermagic + "\x00")
	const ehdrSize, shdrSize = 64, 64
	shstrOff := uint64(ehdrSize)
	modinfoOff := shstrOff + uint64(len(shstrtab))
	shoff := modinfoOff + uint64(len(modinfo))

	buf := new(bytes.Buffer)
	var ehdr elf.Header64
	ehdr.Ident[0], ehdr.Ident[1], ehdr.Ident[2], ehdr.Ident[3] = 0x7f, 'E', 'L', 'F'
	ehdr.Ident[elf.EI_CLASS] = byte(elf.ELFCLASS64)
	ehdr.Ident[elf.EI_DATA] = byte(elf.ELFDATA2LSB)
	ehdr.Ident[elf.EI_VERSION] = byte(elf.EV_CURRENT)
	ehdr.Type = uint16(elf.ET_REL)
	ehdr.Machine = uint16(elf.EM_X86_64)
	ehdr.Version = uint32(elf.EV_CURRENT)
	ehdr.Shoff, ehdr.Ehsize, ehdr.Shentsize, ehdr.Shnum, ehdr.Shstrndx = shoff, ehdrSize, shdrSize, 3, 1
	_ = binary.Write(buf, binary.LittleEndian, &ehdr)
	buf.Write(shstrtab)
	buf.Write(modinfo)
	_ = binary.Write(buf, binary.LittleEndian, elf.Section64{})
	_ = binary.Write(buf, binary.LittleEndian, elf.Section64{Name: 1, Type: uint32(elf.SHT_STRTAB), Off: shstrOff, Size: uint64(len(shstrtab)), Addralign: 1})
	_ = binary.Write(buf, binary.LittleEndian, elf.Section64{Name: uint32(len("\x00.shstrtab\x00")), Type: uint32(elf.SHT_PROGBITS), Off: modinfoOff, Size: uint64(len(modinfo)), Addralign: 1})
	return buf.Bytes()
}

func TestStage18ToStage21KernelProfileIntegration(t *testing.T) {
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

	// 1. Stage 18: extract synthetic .ko from archive
	wsRoot := filepath.Join(root, "guest-ws")
	extJobID := "exec-s21-e2e"
	koBytes := buildStage21TestKO("6.1.90 SMP preempt mod_unload")
	koSum := sha256.Sum256(koBytes)
	koHex := hex.EncodeToString(koSum[:])

	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	w, _ := zw.Create("synthetic_mod.ko")
	_, _ = w.Write(koBytes)
	_ = zw.Close()

	inputDir := filepath.Join(wsRoot, extJobID, "input")
	_ = os.MkdirAll(inputDir, 0o750)
	archPath := filepath.Join(inputDir, "kmod.zip")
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
		CaseID:         "CASE-S21-TEMP",
		JobID:          extJobID,
		ArtifactID:     "ART-S21-ZIP",
		ArchivePath:    archPath,
		ExpectedSHA256: archHex,
		ExpectedSize:   int64(zipBuf.Len()),
	})
	if err != nil || extManifest.ExtractedCount != 1 {
		t.Fatalf("ProcessArtifact failed: %+v err=%v", extManifest, err)
	}

	// 2. Stage 19: static analysis detects KernelModuleCandidate cautiously
	pipe := staticanalysis.NewPipeline(cfg.StaticAnalysis)
	batch, err := pipe.AnalyzeExtractionManifest(ctx, extManifest, filepath.Join(wsRoot, extJobID, "extracted"))
	if err != nil || len(batch.Reports) != 1 {
		t.Fatalf("AnalyzeExtractionManifest failed: %+v err=%v", batch, err)
	}
	if batch.Reports[0].ELF == nil || !batch.Reports[0].ELF.KernelModuleCandidate {
		t.Fatalf("expected Stage 19 ELF.KernelModuleCandidate=true, got %+v", batch.Reports[0].ELF)
	}

	// 3. Stage 2 & 3: register case & extracted artifact evidence
	caseMgr, err := cases.NewManager(cfg.Storage.CasesDir)
	if err != nil {
		t.Fatalf("cases.NewManager: %v", err)
	}
	caseRec, err := caseMgr.RegisterSample(ctx, cases.RegisterRequest{
		OriginalFilename: "kmod.zip",
		StoredSample: sample.StoredSample{
			SHA256:      archHex,
			SizeBytes:   int64(zipBuf.Len()),
			StoragePath: archPath,
			Identification: sample.Identification{
				DetectedType: "zip",
				DetectedMIME: "application/zip",
			},
		},
		IngestionSource: "stage21_e2e_test",
	})
	if err != nil {
		t.Fatalf("RegisterSample: %v", err)
	}

	evStore, err := evidence.NewStore(cfg.Storage.EvidenceDir, cfg.Storage.TempDir, cfg.Evidence.MaxEvidenceBytes, cfg.Evidence.RetentionDays, caseMgr)
	if err != nil {
		t.Fatalf("evidence.NewStore: %v", err)
	}
	acq, err := evStore.Acquire(ctx, evidence.AcquireRequest{
		CaseID:           caseRec.ID,
		Class:            evidence.ClassDerived,
		Type:             "extracted_artifact",
		OriginalFilename: "synthetic_mod.ko",
		AcquiredAt:       time.Now().UTC(),
		Provenance: evidence.Provenance{
			Source: "stage18:guestextract",
			Method: "extract",
			Actor:  "mantis",
		},
	}, bytes.NewReader(koBytes))
	if err != nil {
		t.Fatalf("evStore.Acquire: %v", err)
	}

	// 4. Stage 21: UDSGuestKernelRunner + dedicated profile BootAssets check
	sockDir, err := os.MkdirTemp("/tmp", "mantis-s21-e2e-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	defer os.RemoveAll(sockDir)

	sockPath := filepath.Join(sockDir, "kernel.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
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
		var req kernelprofile.GuestKernelRequest
		if err := json.Unmarshal(line, &req); err != nil {
			return
		}
		resp := kernelprofile.GuestKernelResult{
			Started:             req.AuthToken == "s21-token",
			ExitCode:            0,
			KernelBuildReported: "fc-6.1.90-mantis-kprobes-v1",
			BaselineModules:     []string{"ext4"},
			RuntimeModules:      []string{"ext4", "stage21_test_ko"},
			Events: []kernelprofile.RawGuestKernelEvent{
				{
					EventID:       "ke-e2e-1",
					Timestamp:     time.Now().UTC(),
					Source:        "module_notifier",
					Category:      "module_load_attempt",
					ObjectRef:     "stage21_test_ko",
					Action:        "finit_module",
					Outcome:       "loaded",
					TrustLevel:    kernelprofile.TrustGuestKernelObserved,
					SensorVersion: "kagent-v1",
				},
			},
		}
		b, _ := json.Marshal(resp)
		_, _ = conn.Write(append(b, '\n'))
	}()

	sb := &stage21SandboxMock{}
	reg := kernelprofile.NewRegistry(cfg)
	kCtrl, err := kernelprofile.NewController(
		cfg, reg, caseMgr, evStore, sb, &stage21NetworkMock{},
		&kernelprofile.UDSGuestKernelRunner{SocketPath: sockPath, AuthToken: "s21-token"},
	)
	if err != nil {
		t.Fatalf("kernelprofile.NewController: %v", err)
	}

	job, err := kCtrl.RequestKernelAnalysis(ctx, kernelprofile.KernelAnalysisRequest{
		Policy: kernelprofile.KernelExecutionPolicy{
			PolicyVersion:             "mantis.stage21.policy/v1",
			CaseID:                    string(caseRec.ID),
			ArtifactID:                "art-synthetic-ko",
			EvidenceID:                string(acq.Record.ID),
			ProfileID:                 "linux-6.1-lts-x86_64-kprobes-v1",
			AllowedMode:               kernelprofile.ModeLoadModuleIsolated,
			VCPUs:                     1,
			MemoryMB:                  256,
			DiskMB:                    512,
			MaxRuntime:                5 * time.Second,
			NetworkSimulationRequired: true,
			RequireCompatibilityMatch: true,
			AuthorizedBy:              "analyst-e2e",
		},
		ArtifactBytes:   koBytes,
		RelativePath:    "synthetic_mod.ko",
		ExpectedSHA256:  koHex,
		StaticReportRef: batch.Reports[0].ArtifactID,
	})
	if err != nil {
		t.Fatalf("RequestKernelAnalysis: %v", err)
	}
	if job.State != kernelprofile.StateComplete || !job.CleanedUp || !job.IsolationVerified {
		t.Fatalf("unexpected Stage 21 job state: %+v", job)
	}
	if len(sb.assets) != 1 || sb.assets[0].KernelPath == "" {
		t.Fatalf("expected sandbox.Configure called with kernel BootAssets, got %+v", sb.assets)
	}
	for _, evID := range []string{job.TelemetryEvidenceID, job.FindingsEvidenceID, job.ManifestEvidenceID} {
		if err := evStore.Verify(ctx, interfaces.EvidenceID(evID)); err != nil {
			t.Fatalf("Stage 3 Verify failed for %s: %v", evID, err)
		}
	}

	// 5. Stage 13 Analyst Server routes for Stage 21
	hm := health.NewManager("1.0.0-s21")
	srv, err := analyst.NewServer(cfg, analyst.BuildMetadata{Version: "1.0.0-s21", Commit: "dev", Platform: "linux/amd64"}, hm)
	if err != nil {
		t.Fatalf("analyst.NewServer: %v", err)
	}
	for _, tc := range []struct {
		method string
		path   string
		want   int
	}{
		{http.MethodGet, "/api/v1/kernel/profiles", http.StatusOK},
		{http.MethodGet, "/api/v1/kernel/profiles/linux-6.1-lts-x86_64-kprobes-v1", http.StatusOK},
		{http.MethodGet, "/api/v1/kernel/profiles/nonexistent", http.StatusNotFound},
		{http.MethodGet, "/api/v1/kernel/analysis/" + job.JobID, http.StatusOK},
		{http.MethodGet, "/api/v1/kernel/analysis/" + job.JobID + "/telemetry", http.StatusOK},
		{http.MethodGet, "/api/v1/kernel/analysis/" + job.JobID + "/manifest", http.StatusOK},
		{http.MethodGet, "/api/v1/kernel/analysis/nonexistent", http.StatusNotFound},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Fatalf("%s %s: expected %d, got %d (%s)", tc.method, tc.path, tc.want, rec.Code, rec.Body.String())
		}
	}
}
