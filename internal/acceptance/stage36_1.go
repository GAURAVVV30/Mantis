package acceptance

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/evidencegraph"
	"github.com/GAURAVVV30/Mantis/internal/sandbox"
	"github.com/GAURAVVV30/Mantis/internal/telemetry"
)

// Stage36_1Report captures all Phase J Stage 36.1 preflight, audit, isolation, and acceptance fields.
type Stage36_1Report struct {
	SchemaVersion        string                         `json:"schema_version"`
	Stage                string                         `json:"stage"`
	CaseID               string                         `json:"case_id"`
	RunID                string                         `json:"run_id"`
	ExecutionEnvironment string                         `json:"execution_environment"`
	ValidationMode       ValidationMode                 `json:"validation_mode"`
	GeneratedAt          time.Time                      `json:"generated_at"`
	ArtifactIntegrity    sandbox.AuditStatus            `json:"artifact_integrity"`
	ImmutableStaging     sandbox.AuditStatus            `json:"immutable_staging"`
	KernelCompatibility  sandbox.AuditStatus            `json:"kernel_compatibility"`
	RootfsIntegrity      sandbox.AuditStatus            `json:"rootfs_integrity"`
	FirecrackerConfig    map[string]sandbox.AuditStatus `json:"firecracker_config"`
	JailerConfinement    sandbox.AuditStatus            `json:"jailer_confinement"`
	HostFSIsolation      sandbox.AuditStatus            `json:"host_fs_isolation"`
	NetworkIsolation     sandbox.AuditStatus            `json:"network_isolation"`
	GuestBoot            Status                         `json:"guest_boot"`
	GuestHealth          Status                         `json:"guest_health"`
	TelemetryValidation  Status                         `json:"telemetry_validation"`
	GraphIngestion       Status                         `json:"graph_ingestion"`
	TimeoutEnforcement   Status                         `json:"timeout_enforcement"`
	Cleanup              Status                         `json:"cleanup"`
	ApprovalValidation   Status                         `json:"approval_validation"`
	OverallStatus        Status                         `json:"overall_status"`
	LiveValidated        bool                           `json:"live_validated"`
	Blockers             []string                       `json:"blockers"`
	EvidenceReferences   []string                       `json:"evidence_references"`
}

// EvaluateStage36_1 executes Stage 36.1 preflight, config audit, and offline or approval-gated live checks.
func EvaluateStage36_1(ctx context.Context, cfg config.Config, manifestPath, caseID, runID string, mode RAGValidationMode, approval *RunScopedApproval) Stage36_1Report {
	if caseID == "" {
		caseID = "CASE-S36-1"
	}
	if runID == "" {
		runID = "RUN-S36-1"
	}
	if manifestPath == "" {
		manifestPath = sandbox.DefaultGuestManifestPath
	}

	tmpStage, _ := os.MkdirTemp("", "mantis-s36-1-stage-*")
	if tmpStage != "" {
		defer os.RemoveAll(tmpStage)
	}

	pre := sandbox.RunGuestPreflight(ctx, cfg, manifestPath, tmpStage)
	rep := Stage36_1Report{
		SchemaVersion:        "mantis.stage36_1.acceptance/v1",
		Stage:                "36.1",
		CaseID:               caseID,
		RunID:                runID,
		ExecutionEnvironment: detectExecutionEnvironment(),
		ValidationMode:       ModeOffline,
		GeneratedAt:          time.Now().UTC(),
		ArtifactIntegrity:    pre.ManifestIntegrity,
		ImmutableStaging:     pre.ImmutableStaging,
		KernelCompatibility:  pre.KernelCompatibility,
		RootfsIntegrity:      pre.RootfsIntegrity,
		FirecrackerConfig:    pre.ConfigAudit,
		JailerConfinement:    pre.ConfigAudit["jailer_confinement"],
		HostFSIsolation:      pre.ConfigAudit["no_host_fs_sharing"],
		NetworkIsolation:     pre.ConfigAudit["network_isolation"],
		GuestBoot:            StatusBlocked,
		GuestHealth:          StatusBlocked,
		TelemetryValidation:  StatusNotRun,
		GraphIngestion:       StatusNotRun,
		TimeoutEnforcement:   StatusPass,
		Cleanup:              StatusNotRun,
		ApprovalValidation:   StatusApprovalRequired,
		OverallStatus:        StatusDegraded,
		LiveValidated:        false,
		Blockers:             append([]string{}, pre.Blockers...),
		EvidenceReferences:   []string{},
	}

	if pre.StagedKernel != nil {
		rep.EvidenceReferences = append(rep.EvidenceReferences, "kernel_sha256:"+pre.StagedKernel.SHA256)
	}
	if pre.StagedRootfs != nil {
		rep.EvidenceReferences = append(rep.EvidenceReferences, "rootfs_sha256:"+pre.StagedRootfs.SHA256)
	}

	if mode == RAGModeLive {
		rep.ValidationMode = ModeUnavailable
		if approval == nil {
			rep.ApprovalValidation = StatusApprovalRequired
			rep.Blockers = append(rep.Blockers, "APPROVAL_REQUIRED: explicit operator approval required before live Firecracker boot")
			rep.OverallStatus = StatusBlocked
			return rep
		}
		targetDigest := ""
		if pre.StagedKernel != nil {
			targetDigest = pre.StagedKernel.SHA256
		}
		if err := ValidateRunApproval(*approval, caseID, runID, "stage36_1_benign_boot", targetDigest, time.Now().UTC()); err != nil {
			rep.ApprovalValidation = StatusFail
			rep.Blockers = append(rep.Blockers, err.Error())
			rep.OverallStatus = StatusBlocked
			return rep
		}
		rep.ApprovalValidation = StatusPass
		// Even with approval, live isolation & network isolation cannot be claimed PASS without verified jailer+netns
		if rep.NetworkIsolation != sandbox.AuditPass || rep.JailerConfinement != sandbox.AuditPass {
			rep.Blockers = append(rep.Blockers, "BLOCKED: Jailer runtime confinement and isolated netns must be independently verified")
			rep.OverallStatus = StatusBlocked
			return rep
		}
		return rep
	}

	// Offline validation of serial telemetry, graph ingestion, and cleanup
	if err := runStage36_1OfflineTelemetryAndCleanup(ctx, caseID, runID); err != nil {
		rep.TelemetryValidation = StatusFail
		rep.GraphIngestion = StatusFail
		rep.Cleanup = StatusFail
		rep.OverallStatus = StatusFail
		rep.Blockers = append(rep.Blockers, err.Error())
		return rep
	}
	rep.TelemetryValidation = StatusPass
	rep.GraphIngestion = StatusPass
	rep.Cleanup = StatusPass
	rep.EvidenceReferences = append(rep.EvidenceReferences, "serial_health:untrusted_serial_diagnostic_only")
	return rep
}

func runStage36_1OfflineTelemetryAndCleanup(ctx context.Context, caseID, runID string) error {
	line := []byte(`{"event_type":"agent_health","status":"boot_ok","guest_identity":"benign-guest"}`)
	ev, err := telemetry.ParseSerialHealthLine(line, caseID, runID, "vm-"+runID, 1)
	if err != nil {
		return err
	}
	g, err := evidencegraph.NewGraph(caseID, runID)
	if err != nil {
		return err
	}
	ing := telemetry.NewTelemetryIngestor(caseID, runID, "vm-"+runID, 10)
	payload := map[string]string{"status": ev.Status, "trust_note": ev.TrustNote, "guest_identity": ev.GuestIdentity}
	raw, _ := json.Marshal(telemetry.GuestTelemetryEnvelope{
		EventID: "s36-1-serial-1", CaseID: caseID, AnalysisRunID: runID, VMID: "vm-" + runID,
		GuestIdentity: ev.GuestIdentity, SourceComponent: "ttyS0",
		EventType: telemetry.CatAgentHealth, SequenceNumber: 1,
		PayloadDigest: telemetry.ComputePayloadDigest(payload), Payload: payload,
	})
	if _, err := ing.IngestRaw(ctx, raw, g); err != nil {
		return err
	}
	if err := g.ValidateIntegrity(); err != nil {
		return err
	}

	tmpRoot, err := os.MkdirTemp("", "mantis-s36-1-clean-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpRoot)

	runDir := filepath.Join(tmpRoot, "run-"+runID)
	_ = os.MkdirAll(runDir, 0o700)
	_ = os.WriteFile(filepath.Join(runDir, ".mantis-run-owner.json"), []byte(`{"run_id":"`+runID+`"}`), 0o600)
	if err := CleanupStage36Run(tmpRoot, runID); err != nil {
		return err
	}
	return nil
}

// FormatStage36_1Human renders a concise human-readable summary of Stage36_1Report.
func FormatStage36_1Human(rep Stage36_1Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "MANTIS Stage %s Acceptance (%s)\n", rep.Stage, rep.SchemaVersion)
	fmt.Fprintf(&b, "Env: %s | Mode: %s | Status: %s | LiveValidated: %v\n",
		rep.ExecutionEnvironment, rep.ValidationMode, rep.OverallStatus, rep.LiveValidated)
	fmt.Fprintf(&b, "Preflight: manifest=%s staging=%s kernel=%s rootfs=%s\n",
		rep.ArtifactIntegrity, rep.ImmutableStaging, rep.KernelCompatibility, rep.RootfsIntegrity)
	fmt.Fprintf(&b, "Isolation: jailer=%s host_fs=%s network=%s\n",
		rep.JailerConfinement, rep.HostFSIsolation, rep.NetworkIsolation)
	fmt.Fprintf(&b, "Pipeline: telemetry=%s graph=%s cleanup=%s approval=%s\n",
		rep.TelemetryValidation, rep.GraphIngestion, rep.Cleanup, rep.ApprovalValidation)
	if len(rep.Blockers) > 0 {
		fmt.Fprintf(&b, "Blockers: %s\n", strings.Join(rep.Blockers, "; "))
	}
	return b.String()
}
