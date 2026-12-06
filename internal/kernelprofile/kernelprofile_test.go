package kernelprofile

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/cases"
	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/evidence"
	"github.com/GAURAVVV30/Mantis/internal/interfaces"
	"github.com/GAURAVVV30/Mantis/internal/network"
	"github.com/GAURAVVV30/Mantis/internal/sample"
	"github.com/GAURAVVV30/Mantis/internal/sandbox"
)

type mockSandbox struct {
	mu         sync.Mutex
	startErr   error
	stopErr    error
	destroyErr error
	configured []sandbox.BootAssets
	started    []interfaces.ExecutionID
	forceStop  []interfaces.ExecutionID
	destroyed  []interfaces.ExecutionID
}

func (m *mockSandbox) Create(ctx context.Context, cfg interfaces.SandboxConfig) error { return nil }
func (m *mockSandbox) Configure(ctx context.Context, id interfaces.ExecutionID, assets sandbox.BootAssets) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.configured = append(m.configured, assets)
	return nil
}
func (m *mockSandbox) Start(ctx context.Context, id interfaces.ExecutionID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.startErr != nil {
		return m.startErr
	}
	m.started = append(m.started, id)
	return nil
}
func (m *mockSandbox) Stop(ctx context.Context, id interfaces.ExecutionID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.stopErr
}
func (m *mockSandbox) ForceStop(ctx context.Context, id interfaces.ExecutionID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.forceStop = append(m.forceStop, id)
	return nil
}
func (m *mockSandbox) Destroy(ctx context.Context, id interfaces.ExecutionID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.destroyErr != nil {
		return m.destroyErr
	}
	m.destroyed = append(m.destroyed, id)
	return nil
}
func (m *mockSandbox) Inspect(ctx context.Context, id interfaces.ExecutionID) (sandbox.InstanceInfo, error) {
	return sandbox.InstanceInfo{}, nil
}
func (m *mockSandbox) CheckPrerequisites(ctx context.Context) sandbox.PrerequisiteReport {
	return sandbox.PrerequisiteReport{Ready: true}
}
func (m *mockSandbox) Status(ctx context.Context) sandbox.RuntimeStatus {
	return sandbox.RuntimeStatus{}
}

type mockNetwork struct {
	mu        sync.Mutex
	verifyErr error
	tornDown  []interfaces.ExecutionID
}

func (m *mockNetwork) Provision(ctx context.Context, id interfaces.ExecutionID) error { return nil }
func (m *mockNetwork) VerifyIsolation(ctx context.Context, id interfaces.ExecutionID) error {
	return m.verifyErr
}
func (m *mockNetwork) Teardown(ctx context.Context, id interfaces.ExecutionID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.tornDown = append(m.tornDown, id)
	return nil
}
func (m *mockNetwork) Inspect(ctx context.Context, id interfaces.ExecutionID) (network.InstanceNetwork, error) {
	return network.InstanceNetwork{}, nil
}
func (m *mockNetwork) VerifyReport(ctx context.Context, id interfaces.ExecutionID) (network.IsolationReport, error) {
	return network.IsolationReport{}, nil
}
func (m *mockNetwork) CheckPrerequisites(ctx context.Context) network.PrerequisiteReport {
	return network.PrerequisiteReport{Ready: true}
}
func (m *mockNetwork) Status(ctx context.Context) network.NetworkStatus {
	return network.NetworkStatus{}
}

type mockRunner struct {
	fn func(ctx context.Context, req GuestKernelRequest) (GuestKernelResult, error)
}

func (m *mockRunner) RunKernelAnalysis(ctx context.Context, req GuestKernelRequest) (GuestKernelResult, error) {
	return m.fn(ctx, req)
}

// buildSyntheticELFModule constructs a minimal valid 64-bit ET_REL ELF with .modinfo.
func buildSyntheticELFModule(machine elf.Machine, vermagic string) []byte {
	shstrtab := []byte("\x00.shstrtab\x00.modinfo\x00")
	modinfo := []byte("name=synthetic_mod\x00license=GPL\x00vermagic=" + vermagic + "\x00")

	const ehdrSize = 64
	const shdrSize = 64
	shstrOff := uint64(ehdrSize)
	modinfoOff := shstrOff + uint64(len(shstrtab))
	shoff := modinfoOff + uint64(len(modinfo))

	buf := new(bytes.Buffer)
	var ehdr elf.Header64
	ehdr.Ident[0] = 0x7f
	ehdr.Ident[1] = 'E'
	ehdr.Ident[2] = 'L'
	ehdr.Ident[3] = 'F'
	ehdr.Ident[elf.EI_CLASS] = byte(elf.ELFCLASS64)
	ehdr.Ident[elf.EI_DATA] = byte(elf.ELFDATA2LSB)
	ehdr.Ident[elf.EI_VERSION] = byte(elf.EV_CURRENT)
	ehdr.Type = uint16(elf.ET_REL)
	ehdr.Machine = uint16(machine)
	ehdr.Version = uint32(elf.EV_CURRENT)
	ehdr.Shoff = shoff
	ehdr.Ehsize = ehdrSize
	ehdr.Shentsize = shdrSize
	ehdr.Shnum = 3
	ehdr.Shstrndx = 1
	_ = binary.Write(buf, binary.LittleEndian, &ehdr)
	buf.Write(shstrtab)
	buf.Write(modinfo)

	// Section 0: SHT_NULL
	_ = binary.Write(buf, binary.LittleEndian, elf.Section64{})
	// Section 1: .shstrtab
	_ = binary.Write(buf, binary.LittleEndian, elf.Section64{
		Name:      1,
		Type:      uint32(elf.SHT_STRTAB),
		Off:       shstrOff,
		Size:      uint64(len(shstrtab)),
		Addralign: 1,
	})
	// Section 2: .modinfo
	_ = binary.Write(buf, binary.LittleEndian, elf.Section64{
		Name:      uint32(len("\x00.shstrtab\x00")),
		Type:      uint32(elf.SHT_PROGBITS),
		Off:       modinfoOff,
		Size:      uint64(len(modinfo)),
		Addralign: 1,
	})
	return buf.Bytes()
}

func setupKernelTestEnv(t *testing.T) (config.Config, *Registry, *cases.Manager, evidence.Repository, string, string, []byte, string) {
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

	reg := NewRegistry(cfg)
	caseMgr, err := cases.NewManager(cfg.Storage.CasesDir)
	if err != nil {
		t.Fatalf("cases.NewManager: %v", err)
	}

	modBytes := buildSyntheticELFModule(elf.EM_X86_64, "6.1.90 SMP preempt mod_unload")
	sum := sha256.Sum256(modBytes)
	sumHex := hex.EncodeToString(sum[:])

	rec, err := caseMgr.RegisterSample(context.Background(), cases.RegisterRequest{
		OriginalFilename: "synthetic.ko",
		StoredSample: sample.StoredSample{
			SHA256:      sumHex,
			SizeBytes:   int64(len(modBytes)),
			StoragePath: filepath.Join(cfg.Storage.SamplesDir, sumHex),
			Identification: sample.Identification{
				DetectedType: "elf",
				DetectedMIME: "application/x-object",
			},
		},
		IngestionSource: "stage21_test",
	})
	if err != nil {
		t.Fatalf("RegisterSample: %v", err)
	}

	evRepo, err := evidence.NewStore(cfg.Storage.EvidenceDir, cfg.Storage.TempDir, cfg.Evidence.MaxEvidenceBytes, cfg.Evidence.RetentionDays, caseMgr)
	if err != nil {
		t.Fatalf("evidence.NewStore: %v", err)
	}
	acq, err := evRepo.Acquire(context.Background(), evidence.AcquireRequest{
		CaseID:           rec.ID,
		Class:            evidence.ClassDerived,
		Type:             "extracted_artifact",
		OriginalFilename: "synthetic.ko",
		AcquiredAt:       time.Now().UTC(),
		Provenance: evidence.Provenance{
			Source: "stage18:guestextract",
			Method: "extract",
			Actor:  "mantis",
		},
	}, bytes.NewReader(modBytes))
	if err != nil {
		t.Fatalf("evRepo.Acquire: %v", err)
	}
	return cfg, reg, caseMgr, evRepo, string(rec.ID), string(acq.Record.ID), modBytes, sumHex
}

func validKernelPolicy(caseID, artifactID, evidenceID, profileID string) KernelExecutionPolicy {
	return KernelExecutionPolicy{
		PolicyVersion:             "mantis.stage21.policy/v1",
		CaseID:                    caseID,
		ArtifactID:                artifactID,
		EvidenceID:                evidenceID,
		ProfileID:                 profileID,
		AllowedMode:               ModeLoadModuleIsolated,
		VCPUs:                     1,
		MemoryMB:                  256,
		DiskMB:                    512,
		MaxRuntime:                5 * time.Second,
		NetworkSimulationRequired: true,
		RequireCompatibilityMatch: true,
		AuthorizedBy:              "analyst-bob",
	}
}

func TestRegistryImmutabilityAndPolicyBounds(t *testing.T) {
	cfg, reg, _, _, caseID, evID, _, _ := setupKernelTestEnv(t)
	profiles := reg.ListProfiles()
	if len(profiles) < 2 {
		t.Fatalf("expected >= 2 default kernel profiles, got %d", len(profiles))
	}
	prof, err := reg.GetProfile("linux-6.1-lts-x86_64-kprobes-v1")
	if err != nil || prof.ConfigHash == "" {
		t.Fatalf("GetProfile failed: %+v err=%v", prof, err)
	}

	// Duplicate registration must fail
	if err := reg.Register(prof); !errors.Is(err, ErrInvalidProfile) {
		t.Fatalf("expected ErrInvalidProfile on duplicate register, got %v", err)
	}

	// AI authorization must be rejected
	pol := validKernelPolicy(caseID, "art-1", evID, prof.ProfileID)
	pol.AuthorizedBy = "ai:autonomous-agent"
	if err := ValidatePolicy(cfg, prof, pol); err == nil {
		t.Fatal("expected AI authorization to be rejected")
	}

	// Out-of-bounds memory rejected
	pol.AuthorizedBy = "analyst-bob"
	pol.MemoryMB = prof.MaxMemoryMB + 512
	if err := ValidatePolicy(cfg, prof, pol); err == nil {
		t.Fatal("expected out-of-bounds memory to be rejected")
	}
}

func TestCompatibilityArchAndVermagicMismatch(t *testing.T) {
	_, reg, _, _, _, _, _, _ := setupKernelTestEnv(t)
	prof, _ := reg.GetProfile("linux-6.1-lts-x86_64-kprobes-v1")

	// Matching x86_64 + 6.1.90
	goodMod := buildSyntheticELFModule(elf.EM_X86_64, "6.1.90 SMP preempt mod_unload")
	rep := InspectCompatibilityReader(context.Background(), bytes.NewReader(goodMod), prof)
	if !rep.Compatible || rep.ArtifactClass != ClassKernelModule || rep.Architecture != "x86_64" {
		t.Fatalf("expected compatible x86_64 LKM, got %+v", rep)
	}

	// Unsupported architecture (aarch64)
	armMod := buildSyntheticELFModule(elf.EM_AARCH64, "6.1.90 SMP mod_unload")
	armRep := InspectCompatibilityReader(context.Background(), bytes.NewReader(armMod), prof)
	if armRep.Compatible || len(armRep.MismatchReasons) == 0 {
		t.Fatalf("expected architecture mismatch, got %+v", armRep)
	}

	// Unsupported kernel version (5.15.0)
	oldMod := buildSyntheticELFModule(elf.EM_X86_64, "5.15.0-generic SMP mod_unload")
	oldRep := InspectCompatibilityReader(context.Background(), bytes.NewReader(oldMod), prof)
	if oldRep.Compatible || len(oldRep.MismatchReasons) == 0 {
		t.Fatalf("expected vermagic mismatch, got %+v", oldRep)
	}
}

func TestInstrumentationCapabilityDetection(t *testing.T) {
	_, reg, _, _, _, _, _, _ := setupKernelTestEnv(t)
	prof, _ := reg.GetProfile("linux-6.1-lts-x86_64-kprobes-v1")

	// eBPF unavailable in 6.1 profile -> documented in UnsupportedTelemetry
	rep, err := EvaluateCapabilities(prof, []string{"tracepoints", "module_notifier"}, nil)
	if err != nil {
		t.Fatalf("expected tracepoints+module_notifier available, got: %v", err)
	}
	if rep.EBPFAvailable || len(rep.UnsupportedTelemetry) == 0 {
		t.Fatalf("expected ebpf unavailable documented, got %+v", rep)
	}

	// Requiring unavailable eBPF fails closed
	if _, err := EvaluateCapabilities(prof, []string{"ebpf_tracepoints"}, nil); !errors.Is(err, ErrInstrumentationUnavailable) {
		t.Fatalf("expected ErrInstrumentationUnavailable, got %v", err)
	}
}

func TestControllerSuccessPanicTamperIsolationAndReconcile(t *testing.T) {
	cfg, reg, caseMgr, evRepo, caseID, evID, modBytes, modHex := setupKernelTestEnv(t)

	// 1. Fail-closed on isolation verification failure
	sb := &mockSandbox{}
	netFail := &mockNetwork{verifyErr: errors.New("netns leak")}
	ctrlFail, _ := NewController(cfg, reg, caseMgr, evRepo, sb, netFail, &mockRunner{fn: func(ctx context.Context, req GuestKernelRequest) (GuestKernelResult, error) {
		t.Fatal("runner must not run when isolation fails")
		return GuestKernelResult{}, nil
	}})
	_, err := ctrlFail.RequestKernelAnalysis(context.Background(), KernelAnalysisRequest{
		Policy:         validKernelPolicy(caseID, "art-iso", evID, "linux-6.1-lts-x86_64-kprobes-v1"),
		ArtifactBytes:  modBytes,
		RelativePath:   "synthetic.ko",
		ExpectedSHA256: modHex,
	})
	if !errors.Is(err, ErrIsolationUnverified) {
		t.Fatalf("expected ErrIsolationUnverified, got %v", err)
	}

	// 2. Kernel panic + guest agent disconnect + unexpected module + tampering -> StatePartial + Stage 3 verify
	netOK := &mockNetwork{}
	ctrl, _ := NewController(cfg, reg, caseMgr, evRepo, sb, netOK, &mockRunner{fn: func(ctx context.Context, req GuestKernelRequest) (GuestKernelResult, error) {
		return GuestKernelResult{
			Started:             true,
			KernelPanic:         true,
			AgentDisconnected:   true,
			DroppedEvents:       3,
			TamperingIndicators: []string{"kprobe_unhooked"},
			KernelBuildReported: "fc-6.1.90-mantis-kprobes-v1",
			BaselineModules:     []string{"ext4"},
			RuntimeModules:      []string{"ext4", "synthetic_mod"},
			Events: []RawGuestKernelEvent{
				{
					EventID:       "ke-1",
					Timestamp:     time.Now().UTC(),
					Source:        "module_notifier",
					Category:      "module_load_attempt",
					ObjectRef:     "synthetic_mod",
					Action:        "insmod",
					Outcome:       "loaded",
					TrustLevel:    TrustHostObserved, // guest spoof attempt; must be downgraded!
					SensorVersion: "kagent-v1",
				},
			},
		}, nil
	}})

	job, err := ctrl.RequestKernelAnalysis(context.Background(), KernelAnalysisRequest{
		Policy:         validKernelPolicy(caseID, "art-panic", evID, "linux-6.1-lts-x86_64-kprobes-v1"),
		ArtifactBytes:  modBytes,
		RelativePath:   "synthetic.ko",
		ExpectedSHA256: modHex,
	})
	if err != nil {
		t.Fatalf("RequestKernelAnalysis panic fixture: %v", err)
	}
	if job.State != StatePartial || !job.CleanedUp {
		t.Fatalf("expected StatePartial with CleanedUp=true, got state=%s cleaned=%v", job.State, job.CleanedUp)
	}
	if job.Failure.Classification != CrashSampleInducedSuspect || !job.Failure.KernelPanicDetected {
		t.Fatalf("expected CrashSampleInducedSuspect, got %+v", job.Failure)
	}
	if !job.Integrity.IntegrityCompromised || len(job.Integrity.UnexpectedModuleChanges) != 1 {
		t.Fatalf("expected IntegrityCompromised and 1 module change, got %+v", job.Integrity)
	}
	for _, derivedID := range []string{job.TelemetryEvidenceID, job.FindingsEvidenceID, job.ManifestEvidenceID} {
		if err := evRepo.Verify(context.Background(), interfaces.EvidenceID(derivedID)); err != nil {
			t.Fatalf("Stage 3 Verify failed for %s: %v", derivedID, err)
		}
	}

	tl, err := ctrl.RetrieveKernelTelemetry(context.Background(), job.JobID)
	if err != nil {
		t.Fatalf("RetrieveKernelTelemetry: %v", err)
	}
	// Verify guest spoofed TrustHostObserved was downgraded to TrustSuspectedTampered
	for _, ev := range tl {
		if ev.EventID == "ke-1" && ev.TrustLevel != TrustSuspectedTampered {
			t.Fatalf("expected guest event downgraded to TrustSuspectedTampered, got %s", ev.TrustLevel)
		}
	}

	// Duplicate request returns existing job idempotently
	dup, err := ctrl.RequestKernelAnalysis(context.Background(), KernelAnalysisRequest{
		Policy:         validKernelPolicy(caseID, "art-panic", evID, "linux-6.1-lts-x86_64-kprobes-v1"),
		ArtifactBytes:  modBytes,
		RelativePath:   "synthetic.ko",
		ExpectedSHA256: modHex,
	})
	if err != nil || dup.JobID != job.JobID {
		t.Fatalf("expected idempotent job %s, got %+v err=%v", job.JobID, dup, err)
	}
}

func TestUDSGuestKernelRunnerRejectsSymlinkAndWorks(t *testing.T) {
	sockDir, err := os.MkdirTemp("/tmp", "mantis-kuds-")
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
		var req GuestKernelRequest
		if err := json.Unmarshal(line, &req); err != nil {
			return
		}
		resp := GuestKernelResult{Started: req.AuthToken == "k-secret", ExitCode: 0}
		b, _ := json.Marshal(resp)
		_, _ = conn.Write(append(b, '\n'))
	}()

	linkPath := filepath.Join(sockDir, "kernel-link.sock")
	_ = os.Symlink(sockPath, linkPath)
	if _, err := (&UDSGuestKernelRunner{SocketPath: linkPath, AuthToken: "k-secret"}).RunKernelAnalysis(context.Background(), GuestKernelRequest{JobID: "kj1"}); err == nil {
		t.Fatal("expected symlink socket to be rejected")
	}

	res, err := (&UDSGuestKernelRunner{SocketPath: sockPath, AuthToken: "k-secret"}).RunKernelAnalysis(context.Background(), GuestKernelRequest{JobID: "kj1"})
	if err != nil || !res.Started {
		t.Fatalf("expected UDSGuestKernelRunner success, got res=%+v err=%v", res, err)
	}
}
