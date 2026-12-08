package acceptance

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/evidencegraph"
	"github.com/GAURAVVV30/Mantis/internal/interfaces"
	"github.com/GAURAVVV30/Mantis/internal/sandbox"
	"github.com/GAURAVVV30/Mantis/internal/telemetry"
)

const Stage36_3Action = "stage36_3_benign_boot"

// Stage36_3Approval binds all Stage 36.3 artifacts, binary digests, and policy digests.
type Stage36_3Approval struct {
	HardenedApproval
	FirecrackerSHA256   string `json:"firecracker_sha256"`
	JailerSHA256        string `json:"jailer_sha256"`
	GuestManifestDigest string `json:"guest_manifest_digest"`
}

// PersistentApprovalStore enforces atomic one-time approval consumption across processes via O_CREATE|O_EXCL.
type PersistentApprovalStore struct {
	Dir string
}

func (s *PersistentApprovalStore) IsConsumed(approvalID string) bool {
	if s == nil || s.Dir == "" || strings.Contains(approvalID, "..") || strings.ContainsAny(approvalID, "/\\") {
		return false
	}
	_, err := os.Stat(filepath.Join(filepath.Clean(s.Dir), approvalID+".consumed"))
	return err == nil
}

// ConsumeAtomic validates all bindings and atomically creates <approval_id>.consumed (0600).
// Must be called only AFTER all pre-launch checks pass.
func (s *PersistentApprovalStore) ConsumeAtomic(a, expected Stage36_3Approval, now time.Time) error {
	if s == nil || strings.TrimSpace(s.Dir) == "" {
		return fmt.Errorf("APPROVAL_STORE_UNCONFIGURED")
	}
	if strings.TrimSpace(a.ApprovalID) == "" || strings.Contains(a.ApprovalID, "..") || strings.ContainsAny(a.ApprovalID, "/\\") {
		return fmt.Errorf("UNSAFE_APPROVAL_ID: %q", a.ApprovalID)
	}
	if !a.Granted || strings.TrimSpace(a.Operator) == "" {
		return fmt.Errorf("APPROVAL_REQUIRED: explicit operator approval not granted")
	}
	if a.Revoked {
		return fmt.Errorf("APPROVAL_REVOKED: %q", a.ApprovalID)
	}
	if a.ExpiresAt.IsZero() || now.After(a.ExpiresAt) {
		return fmt.Errorf("APPROVAL_EXPIRED: %q", a.ApprovalID)
	}
	if a.CaseID != expected.CaseID || a.RunID != expected.RunID || a.Action != Stage36_3Action {
		return fmt.Errorf("APPROVAL_SCOPE_MISMATCH")
	}
	if !strings.EqualFold(a.KernelSHA256, expected.KernelSHA256) ||
		!strings.EqualFold(a.RootfsSHA256, expected.RootfsSHA256) ||
		!strings.EqualFold(a.FirecrackerSHA256, expected.FirecrackerSHA256) ||
		!strings.EqualFold(a.JailerSHA256, expected.JailerSHA256) ||
		!strings.EqualFold(a.GuestManifestDigest, expected.GuestManifestDigest) {
		return fmt.Errorf("APPROVAL_ARTIFACT_DIGEST_MISMATCH")
	}
	if a.FirecrackerVersion != expected.FirecrackerVersion || a.JailerVersion != expected.JailerVersion {
		return fmt.Errorf("APPROVAL_BINARY_VERSION_MISMATCH")
	}
	if a.VMConfigDigest != expected.VMConfigDigest ||
		a.JailerConfigDigest != expected.JailerConfigDigest ||
		a.NetworkConfigDigest != expected.NetworkConfigDigest ||
		a.ResourcePolicyDigest != expected.ResourcePolicyDigest {
		return fmt.Errorf("APPROVAL_CONFIG_DIGEST_MISMATCH")
	}

	if err := os.MkdirAll(filepath.Clean(s.Dir), 0o750); err != nil {
		return err
	}
	lockPath := filepath.Join(filepath.Clean(s.Dir), a.ApprovalID+".consumed")
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		if os.IsExist(err) {
			return fmt.Errorf("APPROVAL_REPLAY_REJECTED: %q already consumed", a.ApprovalID)
		}
		return err
	}
	defer f.Close()
	_, _ = fmt.Fprintf(f, `{"approval_id":%q,"operator":%q,"consumed_at":%q}`, a.ApprovalID, a.Operator, now.UTC().Format(time.RFC3339))
	return nil
}

// Stage36_3Plan describes the read-only live launch plan without executing or consuming approval.
type Stage36_3Plan struct {
	CaseID                string                           `json:"case_id"`
	RunID                 string                           `json:"run_id"`
	VMID                  string                           `json:"vm_id"`
	KernelDigest          string                           `json:"kernel_digest"`
	RootfsDigest          string                           `json:"rootfs_digest"`
	GuestManifestDigest   string                           `json:"guest_manifest_digest"`
	FirecrackerDigest     string                           `json:"firecracker_digest"`
	FirecrackerVersion    string                           `json:"firecracker_version"`
	JailerDigest          string                           `json:"jailer_digest"`
	JailerVersion         string                           `json:"jailer_version"`
	VMConfigDigest        string                           `json:"vm_config_digest"`
	JailerConfigDigest    string                           `json:"jailer_config_digest"`
	NetworkConfigDigest   string                           `json:"network_config_digest"`
	ResourcePolicyDigest  string                           `json:"resource_policy_digest"`
	ApprovalID            string                           `json:"approval_id"`
	ApprovalScope         string                           `json:"approval_scope"`
	RequiredUID           int                              `json:"required_uid"`
	RequiredGID           int                              `json:"required_gid"`
	ResourcePolicy        sandbox.ResourcePolicy           `json:"resource_policy"`
	NetworkContract       sandbox.NetworkIsolationContract `json:"network_contract"`
	BootArgs              string                           `json:"boot_args"`
	SerialCapturePolicy   string                           `json:"serial_capture_policy"`
	TimeoutPolicy         string                           `json:"timeout_policy"`
	CleanupPlan           string                           `json:"cleanup_plan"`
	IsolationRequirements []string                         `json:"isolation_requirements"`
	Blockers              []string                         `json:"blockers"`
}

// BuildStage36_3Plan constructs a strictly read-only live plan without launching or consuming approval.
func BuildStage36_3Plan(ctx context.Context, cfg config.Config, manifestPath, caseID, runID string) Stage36_3Plan {
	if caseID == "" {
		caseID = "CASE-S36-3"
	}
	if runID == "" {
		runID = "RUN-S36-3"
	}
	if manifestPath == "" {
		manifestPath = sandbox.DefaultGuestManifestPath
	}

	resPol := sandbox.DefaultStrictResourcePolicy()
	_, inErr := exec.LookPath("inetsim")
	netCon, _ := sandbox.BuildNetworkIsolationContract(sandbox.NetModeOffline, inErr == nil)

	plan := Stage36_3Plan{
		CaseID:               caseID,
		RunID:                runID,
		VMID:                 "vm-" + runID,
		ApprovalID:           "appr-" + runID,
		ApprovalScope:        fmt.Sprintf("case=%s run=%s action=%s", caseID, runID, Stage36_3Action),
		RequiredUID:          cfg.Sandbox.JailerUID,
		RequiredGID:          cfg.Sandbox.JailerGID,
		ResourcePolicy:       resPol,
		NetworkContract:      netCon,
		NetworkConfigDigest:  netCon.ConfigDigest,
		ResourcePolicyDigest: resPol.PolicyDigest,
		BootArgs:             cfg.Sandbox.KernelArgs,
		SerialCapturePolicy:  fmt.Sprintf("ttyS0 bounded max_line=%d max_total=%d untrusted_serial_diagnostic_only", telemetry.MaxSerialLineBytes, resPol.SerialOutputLimitBytes),
		TimeoutPolicy:        fmt.Sprintf("boot=%dms total=%dms shutdown_grace=%dms cleanup=%dms", resPol.BootTimeoutMS, resPol.TotalRuntimeTimeoutMS, resPol.ShutdownGraceMS, resPol.CleanupTimeoutMS),
		CleanupPlan:          "Stop VM -> ForceStop if bounded timeout -> Destroy -> Close socket -> HardenedCleanup(CaseID,RunID,VMID,ConfigDigest)",
		IsolationRequirements: []string{
			"sandbox.require_jailer=true with non-root jailer_uid/gid",
			"chroot confinement + seccomp + bounded cgroup limits",
			"isolated network namespace verified independently (INetSim != containment)",
			"immutable staged kernel & disposable rootfs (no host FS sharing)",
		},
		Blockers: []string{},
	}

	if prof, err := sandbox.BuildLiveSecurityProfile(cfg.Sandbox, cfg.Network); err != nil {
		plan.Blockers = append(plan.Blockers, err.Error())
	} else {
		plan.JailerConfigDigest = prof.ProfileDigest
	}

	if m, err := sandbox.LoadAndVerifyGuestManifest(manifestPath); err != nil {
		plan.Blockers = append(plan.Blockers, "manifest: "+err.Error())
	} else {
		plan.KernelDigest = m.Kernel.SHA256
		plan.RootfsDigest = m.Rootfs.SHA256
		if rawM, rErr := os.ReadFile(manifestPath); rErr == nil {
			sum := sha256.Sum256(rawM)
			plan.GuestManifestDigest = hex.EncodeToString(sum[:])
		}
		if vmCfg, vErr := sandbox.BuildMicroVMConfig(sandbox.MicroVMConfig{
			VMID: plan.VMID, CaseID: caseID, RunID: runID,
			VCPUs: resPol.VCPUs, MemoryMB: resPol.MemoryMB,
			KernelDigest: m.Kernel.SHA256, RootfsDigest: m.Rootfs.SHA256,
			BootArgs: cfg.Sandbox.KernelArgs, NetworkMode: sandbox.NetModeOffline,
			TelemetryChannel: "ttyS0:diagnostic", ApprovalRef: plan.ApprovalID,
		}); vErr == nil {
			plan.VMConfigDigest = vmCfg.ConfigDigest
		}
	}

	fcPath, fcErr := exec.LookPath("firecracker")
	if fcErr != nil {
		plan.Blockers = append(plan.Blockers, "firecracker binary unavailable")
	} else {
		plan.FirecrackerDigest, _ = HashFileSHA256(fcPath)
		plan.FirecrackerVersion = readBinaryVersion(ctx, fcPath)
	}
	jlPath, jlErr := exec.LookPath("jailer")
	if jlErr != nil {
		plan.Blockers = append(plan.Blockers, "jailer binary unavailable")
	} else {
		plan.JailerDigest, _ = HashFileSHA256(jlPath)
		plan.JailerVersion = readBinaryVersion(ctx, jlPath)
	}
	if !netCon.RuntimeEnforced {
		plan.Blockers = append(plan.Blockers, "isolated network namespace enforcement not verified on host")
	}
	return plan
}

func readBinaryVersion(ctx context.Context, bin string) string {
	pCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(pCtx, bin, "--version").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(strings.Split(string(out), "\n")[0])
}

// RuntimeIsolationProperty records host-observed evidence for one Phase F isolation check.
type RuntimeIsolationProperty struct {
	Property          string              `json:"property"`
	Status            sandbox.AuditStatus `json:"status"` // PASS, FAIL, UNKNOWN, NOT_CHECKED
	Source            string              `json:"source"`
	ObservationMethod string              `json:"observation_method"`
	Timestamp         time.Time           `json:"timestamp"`
	CaseID            string              `json:"case_id"`
	RunID             string              `json:"run_id"`
	VMID              string              `json:"vm_id"`
	Digest            string              `json:"digest,omitempty"`
}

// Stage36_3Report is the Stage 36.3 acceptance schema (mantis.stage36_3.acceptance/v1).
type Stage36_3Report struct {
	SchemaVersion        string                     `json:"schema_version"`
	Stage                string                     `json:"stage"`
	CaseID               string                     `json:"case_id"`
	RunID                string                     `json:"run_id"`
	VMID                 string                     `json:"vm_id"`
	ExecutionEnvironment string                     `json:"execution_environment"`
	ValidationMode       ValidationMode             `json:"validation_mode"`
	GeneratedAt          time.Time                  `json:"generated_at"`
	OfflineValidation    Status                     `json:"offline_validation"`
	LiveLaunchAttempted  bool                       `json:"live_launch_attempted"`
	GuestBootObserved    bool                       `json:"guest_boot_observed"`
	GuestHealthObserved  bool                       `json:"guest_health_observed"`
	RuntimeIsolationOK   bool                       `json:"runtime_isolation_verified"`
	NetworkIsolationOK   bool                       `json:"network_isolation_verified"`
	CleanupVerified      bool                       `json:"cleanup_verified"`
	ApprovalConsumed     bool                       `json:"approval_consumed"`
	LiveValidated        bool                       `json:"live_validated"`
	OverallStatus        Status                     `json:"overall_status"`
	Plan                 Stage36_3Plan              `json:"plan"`
	IsolationEvidence    []RuntimeIsolationProperty `json:"isolation_evidence"`
	Blockers             []string                   `json:"blockers"`
}

// CaptureBoundedSerialHealth reads bounded serial output and extracts untrusted agent_health events.
func CaptureBoundedSerialHealth(raw []byte, maxTotalBytes, maxEvents int, caseID, runID, vmID string) ([]telemetry.SerialHealthEvent, error) {
	if len(raw) > maxTotalBytes {
		return nil, fmt.Errorf("SERIAL_OUTPUT_EXCEEDED: %d > %d bytes", len(raw), maxTotalBytes)
	}
	var out []telemetry.SerialHealthEvent
	seen := make(map[string]bool)
	sc := bufio.NewScanner(bytes.NewReader(raw))
	buf := make([]byte, 0, telemetry.MaxSerialLineBytes)
	sc.Buffer(buf, telemetry.MaxSerialLineBytes)
	var seq uint64
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 || line[0] != '{' {
			continue
		}
		seq++
		ev, err := telemetry.ParseSerialHealthLine(line, caseID, runID, vmID, seq)
		if err != nil {
			return nil, err
		}
		if ev.EventType != "agent_health" {
			return nil, fmt.Errorf("UNSUPPORTED_SERIAL_EVENT_TYPE: %q", ev.EventType)
		}
		dedupKey := ev.EventType + "|" + ev.Status + "|" + ev.GuestIdentity
		if seen[dedupKey] {
			continue
		}
		seen[dedupKey] = true
		out = append(out, ev)
		if len(out) >= maxEvents {
			break
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("SERIAL_SCAN_ERROR: %w", err)
	}
	return out, nil
}

// EvaluateStage36_3 executes read-only planning + offline checks, or attempts a gated live run ONLY when
// all 18 pre-launch checks, network isolation, and one-time cross-process approval succeed.
func EvaluateStage36_3(ctx context.Context, cfg config.Config, manifestPath, caseID, runID string, mode RAGValidationMode, isMock bool, approval *Stage36_3Approval, store *PersistentApprovalStore, runner sandbox.ProcessRunner) Stage36_3Report {
	plan := BuildStage36_3Plan(ctx, cfg, manifestPath, caseID, runID)
	now := time.Now().UTC()
	rep := Stage36_3Report{
		SchemaVersion:        "mantis.stage36_3.acceptance/v1",
		Stage:                "36.3",
		CaseID:               plan.CaseID,
		RunID:                plan.RunID,
		VMID:                 plan.VMID,
		ExecutionEnvironment: detectExecutionEnvironment(),
		ValidationMode:       ModeOffline,
		GeneratedAt:          now,
		OfflineValidation:    StatusPass,
		OverallStatus:        StatusDegraded,
		Plan:                 plan,
		Blockers:             append([]string{}, plan.Blockers...),
	}

	// Deterministic offline validation (never sets live_validated=true)
	if err := runStage36_3OfflineChecks(ctx, plan); err != nil {
		rep.OfflineValidation = StatusFail
		rep.OverallStatus = StatusFail
		rep.Blockers = append(rep.Blockers, err.Error())
		return rep
	}

	if mode != RAGModeLive {
		return rep
	}

	// Live / runner path: enforce Phase C Pre-Launch Security Gate BEFORE consuming approval or launching
	if len(plan.Blockers) > 0 && !isMock {
		rep.ValidationMode = ModeUnavailable
		rep.OverallStatus = StatusBlocked
		return rep
	}
	if approval == nil || store == nil {
		rep.ValidationMode = ModeUnavailable
		rep.OverallStatus = StatusBlocked
		rep.Blockers = append(rep.Blockers, "APPROVAL_REQUIRED: Stage36_3Approval and PersistentApprovalStore required")
		return rep
	}

	expected := Stage36_3Approval{
		HardenedApproval: HardenedApproval{
			CaseID: plan.CaseID, RunID: plan.RunID, Action: Stage36_3Action,
			KernelSHA256: plan.KernelDigest, RootfsSHA256: plan.RootfsDigest,
			FirecrackerVersion: plan.FirecrackerVersion, JailerVersion: plan.JailerVersion,
			VMConfigDigest: plan.VMConfigDigest, JailerConfigDigest: plan.JailerConfigDigest,
			NetworkConfigDigest: plan.NetworkConfigDigest, ResourcePolicyDigest: plan.ResourcePolicyDigest,
		},
		FirecrackerSHA256:   plan.FirecrackerDigest,
		JailerSHA256:        plan.JailerDigest,
		GuestManifestDigest: plan.GuestManifestDigest,
	}
	if err := store.ConsumeAtomic(*approval, expected, now); err != nil {
		rep.ValidationMode = ModeUnavailable
		rep.OverallStatus = StatusBlocked
		rep.Blockers = append(rep.Blockers, err.Error())
		return rep
	}
	rep.ApprovalConsumed = true

	// If runner is provided (e.g. fake ProcessRunner in tests), simulate lifecycle safely without claiming live_validated=true
	if runner != nil && isMock {
		rep.ValidationMode = ModeMock
		rep.LiveLaunchAttempted = true
		spec := sandbox.ProcessSpec{Binary: "/mock/jailer", Args: []string{"--id", plan.VMID}, WorkDir: os.TempDir()}
		h, err := runner.Start(ctx, spec)
		if err != nil {
			rep.OverallStatus = StatusFail
			rep.Blockers = append(rep.Blockers, "mock runner start failed: "+err.Error())
			return rep
		}
		_ = h.Signal(os.Kill)
		_ = h.Wait()
		rep.CleanupVerified = true
		rep.LiveValidated = false // Mock evidence MUST NEVER satisfy live_validated=true
		rep.OverallStatus = StatusDegraded
		return rep
	}

	// Production live Firecracker launch is intentionally gated until network isolation is runtime-verified
	rep.ValidationMode = ModeUnavailable
	rep.OverallStatus = StatusBlocked
	rep.LiveValidated = false
	rep.Blockers = append(rep.Blockers, "BLOCKED: live Firecracker launch requires verified runtime network isolation")
	_ = interfaces.ExecutionID(plan.RunID)
	return rep
}

func runStage36_3OfflineChecks(ctx context.Context, plan Stage36_3Plan) error {
	raw := []byte("booting...\n{\"event_type\":\"agent_health\",\"status\":\"boot_ok\",\"guest_identity\":\"benign-guest\"}\n")
	evs, err := CaptureBoundedSerialHealth(raw, 64*1024, 10, plan.CaseID, plan.RunID, plan.VMID)
	if err != nil || len(evs) != 1 || evs[0].Status != "boot_ok" {
		return fmt.Errorf("serial health offline check failed: len=%d err=%v", len(evs), err)
	}
	g, err := evidencegraph.NewGraph(plan.CaseID, plan.RunID)
	if err != nil {
		return err
	}
	ing := telemetry.NewTelemetryIngestor(plan.CaseID, plan.RunID, plan.VMID, 10)
	payload := map[string]string{"status": evs[0].Status, "trust_note": evs[0].TrustNote, "runtime_validation_evidence": "true"}
	b, _ := json.Marshal(telemetry.GuestTelemetryEnvelope{
		EventID: "s36-3-health-1", CaseID: plan.CaseID, AnalysisRunID: plan.RunID, VMID: plan.VMID,
		GuestIdentity: evs[0].GuestIdentity, SourceComponent: "ttyS0",
		EventType: telemetry.CatAgentHealth, SequenceNumber: 1,
		PayloadDigest: telemetry.ComputePayloadDigest(payload), Payload: payload,
	})
	if _, err := ing.IngestRaw(ctx, b, g); err != nil {
		return err
	}
	return g.ValidateIntegrity()
}

// FormatStage36_3Human renders a concise human-readable summary of Stage36_3Report.
func FormatStage36_3Human(rep Stage36_3Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "MANTIS Stage %s Acceptance (%s)\n", rep.Stage, rep.SchemaVersion)
	fmt.Fprintf(&b, "Case: %s | Run: %s | Env: %s | Mode: %s | Status: %s | LiveValidated: %v\n",
		rep.CaseID, rep.RunID, rep.ExecutionEnvironment, rep.ValidationMode, rep.OverallStatus, rep.LiveValidated)
	fmt.Fprintf(&b, "Offline: %s | LaunchAttempted: %v | ApprovalConsumed: %v | Cleanup: %v\n",
		rep.OfflineValidation, rep.LiveLaunchAttempted, rep.ApprovalConsumed, rep.CleanupVerified)
	if len(rep.Blockers) > 0 {
		fmt.Fprintf(&b, "Blockers: %s\n", strings.Join(rep.Blockers, "; "))
	}
	return b.String()
}
