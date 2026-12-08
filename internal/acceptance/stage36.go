package acceptance

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/evidencegraph"
	"github.com/GAURAVVV30/Mantis/internal/sandbox"
	"github.com/GAURAVVV30/Mantis/internal/telemetry"
)

// ReadinessState enumerates strict Stage 36 check outcomes (unknown is never available).
type ReadinessState string

const (
	ReadyAvailable   ReadinessState = "available"
	ReadyUnavailable ReadinessState = "unavailable"
	ReadyBlocked     ReadinessState = "blocked"
	ReadyNotChecked  ReadinessState = "not_checked"
	ReadyInvalid     ReadinessState = "invalid"
	ReadyError       ReadinessState = "error"
)

// RunScopedApproval binds operator authorization to a single case, run, action, digest, and expiry.
type RunScopedApproval struct {
	ApprovalID   string    `json:"approval_id"`
	Operator     string    `json:"operator"`
	CaseID       string    `json:"case_id"`
	RunID        string    `json:"run_id"`
	Action       string    `json:"action"`
	TargetDigest string    `json:"target_digest,omitempty"`
	IssuedAt     time.Time `json:"issued_at"`
	ExpiresAt    time.Time `json:"expires_at"`
	Revoked      bool      `json:"revoked"`
	Granted      bool      `json:"granted"`
}

// ValidateRunApproval enforces strict scoped, non-expired, non-revoked operator approval.
func ValidateRunApproval(a RunScopedApproval, caseID, runID, action, targetDigest string, now time.Time) error {
	if !a.Granted || strings.TrimSpace(a.ApprovalID) == "" || strings.TrimSpace(a.Operator) == "" {
		return fmt.Errorf("APPROVAL_REQUIRED: no granted operator approval for %q", action)
	}
	if a.Revoked {
		return fmt.Errorf("APPROVAL_REVOKED: %q was revoked", a.ApprovalID)
	}
	if a.CaseID != caseID {
		return fmt.Errorf("APPROVAL_SCOPE_MISMATCH: approval case %q != %q", a.CaseID, caseID)
	}
	if a.RunID != runID {
		return fmt.Errorf("APPROVAL_SCOPE_MISMATCH: approval run %q != %q", a.RunID, runID)
	}
	if a.Action != action {
		return fmt.Errorf("APPROVAL_SCOPE_MISMATCH: approval action %q != %q", a.Action, action)
	}
	if a.TargetDigest != "" && !strings.EqualFold(a.TargetDigest, targetDigest) {
		return fmt.Errorf("APPROVAL_DIGEST_MISMATCH: expected %s got %s", a.TargetDigest, targetDigest)
	}
	if !a.ExpiresAt.IsZero() && now.After(a.ExpiresAt) {
		return fmt.Errorf("APPROVAL_EXPIRED: %q expired at %s", a.ApprovalID, a.ExpiresAt.Format(time.RFC3339))
	}
	return nil
}

// ProvisionPlanItem describes a single mutating/privileged step without executing it.
type ProvisionPlanItem struct {
	Action          string `json:"action"`
	ExactTarget     string `json:"exact_target"`
	RequiresRoot    bool   `json:"requires_root"`
	WhyPrivilege    string `json:"why_privilege_needed"`
	SecurityImpact  string `json:"security_impact"`
	ExpectedChanges string `json:"expected_changes"`
	Rollback        string `json:"rollback_procedure"`
	ApprovalID      string `json:"approval_id"`
	Reversible      bool   `json:"reversible"`
}

// Stage36Readiness captures passive host/runtime readiness without modifying host state.
type Stage36Readiness struct {
	ExecutionEnvironment string                    `json:"execution_environment"`
	HostOS               string                    `json:"host_os"`
	Arch                 string                    `json:"arch"`
	Checks               map[string]ReadinessState `json:"checks"`
	Details              map[string]string         `json:"details"`
}

// AssessStage36Readiness passively inspects host, KVM, Firecracker, Jailer, assets, and INetSim.
func AssessStage36Readiness(ctx context.Context, cfg config.Config) Stage36Readiness {
	r := Stage36Readiness{
		ExecutionEnvironment: detectExecutionEnvironment(),
		HostOS:               runtime.GOOS,
		Arch:                 runtime.GOARCH,
		Checks:               make(map[string]ReadinessState),
		Details:              make(map[string]string),
	}
	sb := sandbox.AssessHostReadiness(ctx, cfg.Sandbox, cfg.Storage.RuntimeDir, "")
	fcPath, fcErr := exec.LookPath("firecracker")
	jlPath, jlErr := exec.LookPath("jailer")
	inPath, inErr := exec.LookPath("inetsim")

	r.Checks["linux_host"] = ReadyAvailable
	if runtime.GOOS != "linux" {
		r.Checks["linux_host"] = ReadyUnavailable
	}
	if sb.CPUVirtualized {
		r.Checks["cpu_virtualization"] = ReadyAvailable
	} else {
		r.Checks["cpu_virtualization"] = ReadyUnavailable
	}
	if sb.KVMPresent && sb.KVMWritable {
		r.Checks["kvm"] = ReadyAvailable
		r.Details["kvm"] = "/dev/kvm read/write"
	} else if sb.KVMPresent {
		r.Checks["kvm"] = ReadyBlocked
		r.Details["kvm"] = "/dev/kvm permission denied"
	} else {
		r.Checks["kvm"] = ReadyUnavailable
	}
	if fcErr == nil {
		r.Checks["firecracker"] = ReadyAvailable
		r.Details["firecracker"] = fcPath
	} else {
		r.Checks["firecracker"] = ReadyUnavailable
	}
	if jlErr == nil {
		r.Checks["jailer"] = ReadyAvailable
		r.Details["jailer"] = jlPath
	} else {
		r.Checks["jailer"] = ReadyUnavailable
	}
	if _, err := os.Stat(cfg.Sandbox.KernelPath); err == nil && cfg.Sandbox.KernelPath != "" {
		r.Checks["guest_kernel"] = ReadyAvailable
	} else {
		r.Checks["guest_kernel"] = ReadyUnavailable
	}
	if _, err := os.Stat(cfg.Sandbox.RootfsPath); err == nil && cfg.Sandbox.RootfsPath != "" {
		r.Checks["guest_rootfs"] = ReadyAvailable
	} else {
		r.Checks["guest_rootfs"] = ReadyUnavailable
	}
	if inErr == nil {
		r.Checks["inetsim"] = ReadyAvailable
		r.Details["inetsim"] = inPath
	} else {
		r.Checks["inetsim"] = ReadyUnavailable
	}
	r.Checks["network_isolation"] = ReadyBlocked
	if cfg.Network.IsolationRequired && jlErr == nil {
		r.Checks["network_isolation"] = ReadyNotChecked
	}
	return r
}

// BuildStage36Plan emits a dry-run provisioning plan without performing any host mutations.
func BuildStage36Plan() []ProvisionPlanItem {
	return []ProvisionPlanItem{
		{
			Action:          "install_firecracker_and_jailer",
			ExactTarget:     "/usr/local/bin/firecracker, /usr/local/bin/jailer",
			RequiresRoot:    true,
			WhyPrivilege:    "Installing system binaries into /usr/local/bin requires root ownership (0755)",
			SecurityImpact:  "Mandatory microVM hypervisor & chroot/seccomp/cgroup jailer; no Docker fallback",
			ExpectedChanges: "Places SHA-256 verified official Firecracker/Jailer executables on host",
			Rollback:        "Remove Stage 36-owned binaries from /usr/local/bin",
			ApprovalID:      "stage36-install-firecracker",
			Reversible:      true,
		},
		{
			Action:          "provision_benign_guest_assets",
			ExactTarget:     "/var/lib/mantis/guest/{vmlinux,rootfs.ext4}",
			RequiresRoot:    true,
			WhyPrivilege:    "Writing immutable 0400 guest kernel/rootfs into system runtime directory",
			SecurityImpact:  "Read-only benign guest workload image; zero host credentials or host mounts",
			ExpectedChanges: "Stores SHA-256 verified guest kernel and rootfs images",
			Rollback:        "Delete /var/lib/mantis/guest/{vmlinux,rootfs.ext4}",
			ApprovalID:      "stage36-provision-guest",
			Reversible:      true,
		},
		{
			Action:          "configure_isolated_netns_inetsim",
			ExactTarget:     "mantis-s36-netns + inetsim",
			RequiresRoot:    true,
			WhyPrivilege:    "Creating isolated Linux network namespace requires CAP_NET_ADMIN",
			SecurityImpact:  "Fail-closed sandbox egress; preserves existing host firewall",
			ExpectedChanges: "Creates ephemeral netns and binds INetSim only inside sandbox netns",
			Rollback:        "ip netns delete mantis-s36-netns",
			ApprovalID:      "stage36-network-isolation",
			Reversible:      true,
		},
	}
}

// Stage36Report is the structured, auditable Stage 36 acceptance output.
type Stage36Report struct {
	SchemaVersion          string           `json:"schema_version"`
	Stage                  int              `json:"stage"`
	CaseID                 string           `json:"case_id"`
	RunID                  string           `json:"run_id"`
	ExecutionEnvironment   string           `json:"execution_environment"`
	ValidationMode         ValidationMode   `json:"validation_mode"`
	StartedAt              time.Time        `json:"started_at"`
	EndedAt                time.Time        `json:"ended_at"`
	HostReadiness          Stage36Readiness `json:"host_readiness"`
	FirecrackerReadiness   ReadinessState   `json:"firecracker_readiness"`
	JailerReadiness        ReadinessState   `json:"jailer_readiness"`
	KVMReadiness           ReadinessState   `json:"kvm_readiness"`
	ArtifactVerification   Status           `json:"artifact_verification"`
	ConfigDigest           string           `json:"config_digest,omitempty"`
	ApprovalReferences     []string         `json:"approval_references,omitempty"`
	IsolationValidation    Status           `json:"isolation_validation"`
	GuestBoot              Status           `json:"guest_boot"`
	GuestHealth            Status           `json:"guest_health"`
	TelemetryValidation    Status           `json:"telemetry_validation"`
	EvidenceGraphIngestion Status           `json:"evidence_graph_ingestion"`
	CleanupStatus          Status           `json:"cleanup_status"`
	NetworkIsolationStatus Status           `json:"network_isolation_status"`
	INetSimStatus          ReadinessState   `json:"inetsim_status"`
	Blockers               []string         `json:"blockers"`
	Warnings               []string         `json:"warnings,omitempty"`
	FailedChecks           []string         `json:"failed_checks,omitempty"`
	OverallStatus          Status           `json:"overall_status"`
	LiveValidated          bool             `json:"live_validated"`
}

// EvaluateStage36 executes Stage 36 offline/mocked or live acceptance without fabricating live_validated.
func EvaluateStage36(ctx context.Context, cfg config.Config, caseID, runID string, mode RAGValidationMode) Stage36Report {
	if caseID == "" {
		caseID = "CASE-S36-ACCEPT"
	}
	if runID == "" {
		runID = "RUN-S36-ACCEPT"
	}
	if mode == "" {
		mode = RAGModeOffline
	}
	started := time.Now().UTC()
	rd := AssessStage36Readiness(ctx, cfg)

	rep := Stage36Report{
		SchemaVersion:          "mantis.stage36.acceptance/v1",
		Stage:                  36,
		CaseID:                 caseID,
		RunID:                  runID,
		ExecutionEnvironment:   rd.ExecutionEnvironment,
		ValidationMode:         ModeOffline,
		StartedAt:              started,
		HostReadiness:          rd,
		FirecrackerReadiness:   rd.Checks["firecracker"],
		JailerReadiness:        rd.Checks["jailer"],
		KVMReadiness:           rd.Checks["kvm"],
		ArtifactVerification:   StatusNotRun,
		IsolationValidation:    StatusBlocked,
		GuestBoot:              StatusBlocked,
		GuestHealth:            StatusBlocked,
		TelemetryValidation:    StatusNotRun,
		EvidenceGraphIngestion: StatusNotRun,
		CleanupStatus:          StatusNotRun,
		NetworkIsolationStatus: StatusBlocked,
		INetSimStatus:          rd.Checks["inetsim"],
		Blockers:               []string{},
		OverallStatus:          StatusDegraded,
		LiveValidated:          false,
	}

	if mode == RAGModeLive {
		rep.ValidationMode = ModeUnavailable
		if rd.Checks["firecracker"] != ReadyAvailable {
			rep.Blockers = append(rep.Blockers, "firecracker binary unavailable")
		}
		if rd.Checks["jailer"] != ReadyAvailable {
			rep.Blockers = append(rep.Blockers, "jailer binary unavailable")
		}
		if rd.Checks["guest_kernel"] != ReadyAvailable || rd.Checks["guest_rootfs"] != ReadyAvailable {
			rep.Blockers = append(rep.Blockers, "guest kernel/rootfs assets unavailable")
		}
		if rd.Checks["inetsim"] != ReadyAvailable {
			rep.Warnings = append(rep.Warnings, "inetsim unavailable; offline deception only")
		}
		rep.OverallStatus = StatusBlocked
		rep.EndedAt = time.Now().UTC()
		return rep
	}

	// Offline/mocked benign microVM acceptance lifecycle (never sets live_validated=true)
	rep.ValidationMode = ModeOffline
	cfgDigest, err := runStage36OfflineLifecycle(ctx, caseID, runID)
	if err != nil {
		rep.FailedChecks = append(rep.FailedChecks, err.Error())
		rep.OverallStatus = StatusFail
		rep.EndedAt = time.Now().UTC()
		return rep
	}
	rep.ConfigDigest = cfgDigest
	rep.ApprovalReferences = []string{"offline-synthetic-approval-" + runID}
	rep.ArtifactVerification = StatusPass
	rep.TelemetryValidation = StatusPass
	rep.EvidenceGraphIngestion = StatusPass
	rep.CleanupStatus = StatusPass
	rep.Warnings = append(rep.Warnings, "Offline/mocked runtime lifecycle validated; live Firecracker boot requires host provisioning")
	if rd.Checks["firecracker"] != ReadyAvailable {
		rep.Blockers = append(rep.Blockers, "firecracker binary unavailable on host")
	}
	if rd.Checks["jailer"] != ReadyAvailable {
		rep.Blockers = append(rep.Blockers, "jailer binary unavailable on host")
	}
	rep.OverallStatus = StatusDegraded
	rep.EndedAt = time.Now().UTC()
	return rep
}

const StatusNotRun Status = "NOT_RUN"

func runStage36OfflineLifecycle(ctx context.Context, caseID, runID string) (string, error) {
	tmpRoot, err := os.MkdirTemp("", "mantis-stage36-"+runID+"-*")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmpRoot)

	// 1. Create synthetic kernel + rootfs and stage immutably (0400 content-addressed)
	srcDir := filepath.Join(tmpRoot, "src")
	stageDir := filepath.Join(tmpRoot, "staged")
	_ = os.MkdirAll(srcDir, 0o750)

	kBytes := []byte("SYNTHETIC_STAGE36_KERNEL")
	rBytes := []byte("SYNTHETIC_STAGE36_ROOTFS")
	kPath := filepath.Join(srcDir, "vmlinux")
	rPath := filepath.Join(srcDir, "rootfs.ext4")
	_ = os.WriteFile(kPath, kBytes, 0o400)
	_ = os.WriteFile(rPath, rBytes, 0o400)

	kSum := sha256.Sum256(kBytes)
	rSum := sha256.Sum256(rBytes)
	kStaged, err := sandbox.StageImmutableArtifact(kPath, hex.EncodeToString(kSum[:]), stageDir, 1024*1024)
	if err != nil {
		return "", err
	}
	rStaged, err := sandbox.StageImmutableArtifact(rPath, hex.EncodeToString(rSum[:]), stageDir, 1024*1024)
	if err != nil {
		return "", err
	}

	// 2. Scoped approval check
	now := time.Now().UTC()
	appr := RunScopedApproval{
		ApprovalID: "appr-" + runID, Operator: "offline-harness",
		CaseID: caseID, RunID: runID, Action: "stage36_benign_vm",
		TargetDigest: kStaged.SHA256, IssuedAt: now, ExpiresAt: now.Add(time.Hour), Granted: true,
	}
	if err := ValidateRunApproval(appr, caseID, runID, "stage36_benign_vm", kStaged.SHA256, now); err != nil {
		return "", err
	}

	// 3. Build deterministic MicroVMConfig
	vmCfg, err := sandbox.BuildMicroVMConfig(sandbox.MicroVMConfig{
		VMID: "vm-" + runID, CaseID: caseID, RunID: runID,
		VCPUs: 1, MemoryMB: 256,
		KernelDigest: kStaged.SHA256, RootfsDigest: rStaged.SHA256,
		NetworkMode: sandbox.NetModeOffline, TelemetryChannel: "vsock:synthetic",
		ApprovalRef: appr.ApprovalID,
	})
	if err != nil {
		return "", err
	}

	// 4. Benign guest telemetry -> Stage 34 EvidenceGraph
	g, err := evidencegraph.NewGraph(caseID, runID)
	if err != nil {
		return "", err
	}
	ing := telemetry.NewTelemetryIngestor(caseID, runID, vmCfg.VMID, 50)
	hp := map[string]string{"status": "boot_ok", "agent_version": "synthetic-1.0", "config_digest": vmCfg.ConfigDigest}
	raw, _ := json.Marshal(telemetry.GuestTelemetryEnvelope{
		EventID: "s36-health-1", CaseID: caseID, AnalysisRunID: runID, VMID: vmCfg.VMID,
		GuestIdentity: "benign-guest", SourceComponent: "guest-agent",
		EventType: telemetry.CatAgentHealth, SequenceNumber: 1,
		PayloadDigest: telemetry.ComputePayloadDigest(hp), Payload: hp,
	})
	if _, err := ing.IngestRaw(ctx, raw, g); err != nil {
		return "", err
	}
	if err := g.ValidateIntegrity(); err != nil {
		return "", err
	}

	// 5. Run-scoped ownership marker + cleanup verification
	runDir := filepath.Join(tmpRoot, "run-"+runID)
	_ = os.MkdirAll(runDir, 0o700)
	_ = os.WriteFile(filepath.Join(runDir, ".mantis-run-owner.json"), []byte(`{"run_id":"`+runID+`"}`), 0o600)
	if err := CleanupStage36Run(tmpRoot, runID); err != nil {
		return "", err
	}
	if _, err := os.Stat(runDir); !os.IsNotExist(err) {
		return "", fmt.Errorf("cleanup failed: %s still exists", runDir)
	}
	return vmCfg.ConfigDigest, nil
}

// CleanupStage36Run removes ONLY a run directory carrying an explicit ownership marker matching runID.
func CleanupStage36Run(runtimeRoot, runID string) error {
	if strings.TrimSpace(runID) == "" || strings.Contains(runID, "..") || strings.ContainsAny(runID, "/\\") {
		return fmt.Errorf("UNSAFE_RUN_ID: %q", runID)
	}
	runDir := filepath.Join(filepath.Clean(runtimeRoot), "run-"+runID)
	markerPath := filepath.Join(runDir, ".mantis-run-owner.json")
	raw, err := os.ReadFile(markerPath)
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("OWNERSHIP_MARKER_MISSING: refusing to delete %q", runDir)
		}
		return err
	}
	var marker struct {
		RunID string `json:"run_id"`
	}
	if err := json.Unmarshal(raw, &marker); err != nil || marker.RunID != runID {
		return fmt.Errorf("OWNERSHIP_MISMATCH: marker run_id %q != %q", marker.RunID, runID)
	}
	return os.RemoveAll(runDir)
}

// SaveStage36Report atomically persists a Stage36Report scoped by runID.
func SaveStage36Report(dir string, rep Stage36Report) error {
	if strings.TrimSpace(rep.RunID) == "" || strings.Contains(rep.RunID, "..") || strings.ContainsAny(rep.RunID, "/\\") {
		return fmt.Errorf("UNSAFE_RUN_ID: %q", rep.RunID)
	}
	if err := os.MkdirAll(filepath.Clean(dir), 0o750); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return err
	}
	target := filepath.Join(filepath.Clean(dir), rep.RunID+".stage36.json")
	return os.WriteFile(target, raw, 0o600)
}

// LoadStage36Report loads a persisted Stage36Report by runID.
func LoadStage36Report(dir, runID string) (Stage36Report, error) {
	if strings.TrimSpace(runID) == "" || strings.Contains(runID, "..") || strings.ContainsAny(runID, "/\\") {
		return Stage36Report{}, fmt.Errorf("UNSAFE_RUN_ID: %q", runID)
	}
	raw, err := os.ReadFile(filepath.Join(filepath.Clean(dir), runID+".stage36.json"))
	if err != nil {
		return Stage36Report{}, err
	}
	var rep Stage36Report
	if err := json.Unmarshal(raw, &rep); err != nil {
		return Stage36Report{}, err
	}
	return rep, nil
}

// FormatStage36Human renders a concise human-readable summary of Stage36Report.
func FormatStage36Human(rep Stage36Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "MANTIS Stage %d Acceptance (%s)\n", rep.Stage, rep.SchemaVersion)
	fmt.Fprintf(&b, "Case: %s | Run: %s | Env: %s | Mode: %s | Status: %s | LiveValidated: %v\n",
		rep.CaseID, rep.RunID, rep.ExecutionEnvironment, rep.ValidationMode, rep.OverallStatus, rep.LiveValidated)
	fmt.Fprintf(&b, "Readiness: fc=%s jailer=%s kvm=%s inetsim=%s\n",
		rep.FirecrackerReadiness, rep.JailerReadiness, rep.KVMReadiness, rep.INetSimStatus)
	fmt.Fprintf(&b, "Pipeline: artifacts=%s telemetry=%s graph=%s cleanup=%s\n",
		rep.ArtifactVerification, rep.TelemetryValidation, rep.EvidenceGraphIngestion, rep.CleanupStatus)
	if len(rep.Blockers) > 0 {
		fmt.Fprintf(&b, "Blockers: %s\n", strings.Join(rep.Blockers, "; "))
	}
	return b.String()
}
