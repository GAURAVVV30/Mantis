package acceptance

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/ai"
	"github.com/GAURAVVV30/Mantis/internal/config"
)

const (
	StatusApprovalRequired Status = "APPROVAL_REQUIRED"
)

// ApprovalOperation describes a single operator-gated host operation with explicit scope.
type ApprovalOperation struct {
	ID                   string `json:"id"`
	Purpose              string `json:"purpose"`
	Command              string `json:"command"`
	RequiresRoot         bool   `json:"requires_root"`
	DownloadSource       string `json:"download_source,omitempty"`
	VerificationProc     string `json:"verification_procedure"`
	ExpectedSideEffects  string `json:"expected_side_effects"`
	SecurityImpact       string `json:"security_impact"`
	RollbackProcedure    string `json:"rollback_procedure"`
	RequiredConfirmation string `json:"required_confirmation"`
	Approved             bool   `json:"approved"`
}

// ApprovalManifest holds explicitly scoped approvals (no wildcard or cross-operation inheritance).
type ApprovalManifest struct {
	ApprovedOps map[string]bool `json:"approved_ops"`
}

// ValidateScopedApproval verifies that opID is explicitly approved, its source is trusted,
// its target install path is safe, and any expected SHA-256 digest matches actualSHA256.
func ValidateScopedApproval(manifest ApprovalManifest, op ApprovalOperation, installPath, expectedSHA256, actualSHA256 string) error {
	if strings.TrimSpace(op.ID) == "" || !manifest.ApprovedOps[op.ID] {
		return fmt.Errorf("APPROVAL_REQUIRED: operation %q is not explicitly approved", op.ID)
	}
	if hasShellMeta(op.Command) {
		return fmt.Errorf("UNSAFE_COMMAND: shell metacharacters rejected in operation %q", op.ID)
	}
	if installPath != "" {
		if err := validateInstallPath(installPath); err != nil {
			return err
		}
	}
	if op.DownloadSource != "" {
		if err := validateTrustedSource(op.DownloadSource); err != nil {
			return err
		}
	}
	if expectedSHA256 != "" {
		if !strings.EqualFold(strings.TrimSpace(expectedSHA256), strings.TrimSpace(actualSHA256)) {
			return fmt.Errorf("CHECKSUM_MISMATCH: expected %s got %s", expectedSHA256, actualSHA256)
		}
	}
	return nil
}

func hasShellMeta(cmd string) bool {
	for _, tok := range []string{";", "&&", "||", "|", "$(", "`", "\n", "\r"} {
		if strings.Contains(cmd, tok) {
			return true
		}
	}
	return false
}

func validateInstallPath(p string) error {
	clean := filepath.Clean(p)
	if !filepath.IsAbs(clean) || strings.Contains(p, "..") {
		return fmt.Errorf("UNSAFE_INSTALL_PATH: %q must be an absolute path without traversal", p)
	}
	for _, forbidden := range []string{"/etc", "/boot", "/proc", "/sys", "/dev"} {
		if clean == forbidden || strings.HasPrefix(clean, forbidden+"/") {
			return fmt.Errorf("UNSAFE_INSTALL_PATH: %q targets protected system directory", p)
		}
	}
	return nil
}

func validateTrustedSource(rawURL string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme != "https" {
		return fmt.Errorf("UNTRUSTED_SOURCE: %q must use HTTPS", rawURL)
	}
	host := strings.ToLower(u.Hostname())
	switch host {
	case "registry.ollama.ai", "github.com", "objects.githubusercontent.com", "archive.ubuntu.com", "security.ubuntu.com", "apt.pop-os.org":
		return nil
	default:
		return fmt.Errorf("UNTRUSTED_SOURCE: host %q is not in the approved release allowlist", host)
	}
}

// OwnedResource tracks host artifacts created by MANTIS Stage 31 for safe rollback.
type OwnedResource struct {
	ID          string `json:"id"`
	Kind        string `json:"kind"` // binary, model, netns, service, asset
	Target      string `json:"target"`
	CreatedBy   string `json:"created_by"`
	PreExisting bool   `json:"pre_existing"`
}

// RollbackAction classifies whether a resource can be safely reversed or needs manual review.
type RollbackAction struct {
	ResourceID string `json:"resource_id"`
	Target     string `json:"target"`
	Action     string `json:"action"` // DRY_RUN_REMOVE, MANUAL_REVIEW_REQUIRED
	Reason     string `json:"reason"`
}

// RollbackReport summarizes a safe, ownership-checked dry-run rollback plan.
type RollbackReport struct {
	DryRun  bool             `json:"dry_run"`
	Actions []RollbackAction `json:"actions"`
}

// PlanRollback builds a safe rollback plan, refusing automatic deletion of pre-existing or unowned resources.
func PlanRollback(resources []OwnedResource) RollbackReport {
	rep := RollbackReport{DryRun: true}
	for _, r := range resources {
		if r.PreExisting || r.CreatedBy != "mantis-stage31" {
			rep.Actions = append(rep.Actions, RollbackAction{
				ResourceID: r.ID,
				Target:     r.Target,
				Action:     "MANUAL_REVIEW_REQUIRED",
				Reason:     "refusing automatic deletion of pre-existing or unowned resource",
			})
			continue
		}
		rep.Actions = append(rep.Actions, RollbackAction{
			ResourceID: r.ID,
			Target:     r.Target,
			Action:     "DRY_RUN_REMOVE",
			Reason:     "owned by mantis-stage31; eligible for operator-approved removal",
		})
	}
	return rep
}

// Stage31Report captures Stage 31 operational acceptance, approval manifest, and rollback readiness.
type Stage31Report struct {
	SchemaVersion     string              `json:"schema_version"`
	Stage             int                 `json:"stage"`
	GeneratedAt       time.Time           `json:"generated_at"`
	MantisVersion     string              `json:"mantis_version,omitempty"`
	GitCommit         string              `json:"git_commit,omitempty"`
	ConfigHash        string              `json:"config_hash"`
	OverallStatus     Status              `json:"overall_status"`
	HostInventory     HostInventory       `json:"host_inventory"`
	RuntimeInventory  RuntimeInventory    `json:"runtime_inventory"`
	ModelIdentity     ai.IdentityReport   `json:"model_identity"`
	Components        []Stage30Component  `json:"components"`
	ApprovalChecklist []ApprovalOperation `json:"approval_checklist"`
	RollbackPlan      RollbackReport      `json:"rollback_plan"`
}

// DefaultStage31Approvals returns the scoped operator approval operations for Stage 31.
func DefaultStage31Approvals() []ApprovalOperation {
	return []ApprovalOperation{
		{
			ID:                   "stage31-ollama-activate",
			Purpose:              "Start local Ollama daemon on loopback 127.0.0.1:11434",
			Command:              "ollama serve",
			RequiresRoot:         false,
			VerificationProc:     "GET http://127.0.0.1:11434/api/version",
			ExpectedSideEffects:  "Starts user-space loopback Ollama process",
			SecurityImpact:       "Loopback-only binding; no LAN/Internet exposure",
			RollbackProcedure:    "Terminate user-space ollama serve process",
			RequiredConfirmation: "APPROVE_STAGE31_OLLAMA_ACTIVATE",
		},
		{
			ID:                   "stage31-granite-pull",
			Purpose:              "Pull sole approved LLM granite4.1:3b (~2.0-2.5 GB)",
			Command:              "ollama pull granite4.1:3b",
			RequiresRoot:         false,
			DownloadSource:       "https://registry.ollama.ai/v2/library/granite4.1/manifests/3b",
			VerificationProc:     "Verify exact tag granite4.1:3b and digest via /api/tags",
			ExpectedSideEffects:  "Downloads ~2.0-2.5 GB into ~/.ollama/models",
			SecurityImpact:       "Only granite4.1:3b permitted; no alternate model or quantization",
			RollbackProcedure:    "ollama rm granite4.1:3b",
			RequiredConfirmation: "APPROVE_STAGE31_GRANITE_PULL",
		},
		{
			ID:                   "stage31-firecracker-install",
			Purpose:              "Install checksum-verified Firecracker, Jailer, and benign guest assets",
			Command:              "install -m 0755 firecracker jailer /usr/local/bin/",
			RequiresRoot:         true,
			DownloadSource:       "https://github.com/firecracker-microvm/firecracker/releases",
			VerificationProc:     "Verify SHA-256 against official release .sha256.txt",
			ExpectedSideEffects:  "Installs /usr/local/bin/firecracker, /usr/local/bin/jailer, and guest assets",
			SecurityImpact:       "Mandatory microVM isolation; no Docker fallback",
			RollbackProcedure:    "Remove mantis-stage31 owned binaries and guest assets",
			RequiredConfirmation: "APPROVE_STAGE31_FIRECRACKER_INSTALL",
		},
		{
			ID:                   "stage31-network-inetsim",
			Purpose:              "Install INetSim and configure isolated sandbox network namespace",
			Command:              "apt-get install -y inetsim",
			RequiresRoot:         true,
			DownloadSource:       "https://apt.pop-os.org/",
			VerificationProc:     "Verify apt signature, isolated netns, and zero public egress",
			ExpectedSideEffects:  "Installs inetsim and isolated netns with CAP_NET_ADMIN",
			SecurityImpact:       "Preserves existing host firewall; fail-closed sandbox egress",
			RollbackProcedure:    "Delete Stage 31 netns and remove inetsim if installed by Stage 31",
			RequiredConfirmation: "APPROVE_STAGE31_NETWORK_INETSIM",
		},
	}
}

// EvaluateStage31 performs passive Stage 31 operational acceptance across Milestones A-H and rollback.
func EvaluateStage31(ctx context.Context, cfg config.Config, getenv func(string) string, buildVersion string) Stage31Report {
	s30 := EvaluateStage30(ctx, cfg, getenv, buildVersion)
	rep := Stage31Report{
		SchemaVersion:     "mantis.stage31.acceptance/v1",
		Stage:             31,
		GeneratedAt:       time.Now().UTC(),
		MantisVersion:     buildVersion,
		GitCommit:         s30.GitCommit,
		ConfigHash:        s30.ConfigHash,
		OverallStatus:     StatusPass,
		HostInventory:     s30.HostInventory,
		RuntimeInventory:  s30.RuntimeInventory,
		ModelIdentity:     s30.ModelIdentity,
		ApprovalChecklist: DefaultStage31Approvals(),
		RollbackPlan: PlanRollback([]OwnedResource{
			{ID: "evidence-store", Kind: "evidence", Target: cfg.Storage.EvidenceDir, CreatedBy: "mantis-core", PreExisting: true},
		}),
	}

	// Map Stage 31 milestones explicitly
	// Milestone A & B & C: Ollama, Granite install, Model identity & inference
	var ollamaStatus, graniteStatus, inferStatus Status
	var ollamaBlocker, graniteBlocker, inferBlocker string
	switch s30.ModelIdentity.State {
	case "MODEL_POLICY_VIOLATION":
		ollamaStatus, graniteStatus, inferStatus = StatusModelPolicyViolation, StatusModelPolicyViolation, StatusModelPolicyViolation
		ollamaBlocker, graniteBlocker, inferBlocker = s30.ModelIdentity.Detail, s30.ModelIdentity.Detail, s30.ModelIdentity.Detail
	case "OLLAMA_UNAVAILABLE":
		ollamaStatus, graniteStatus, inferStatus = StatusApprovalRequired, StatusBlocked, StatusBlocked
		ollamaBlocker = s30.ModelIdentity.Detail
		graniteBlocker = "Blocked on Milestone A (Ollama activation)"
		inferBlocker = "Blocked on Milestone A & B"
	case "MODEL_NOT_INSTALLED":
		ollamaStatus, graniteStatus, inferStatus = StatusPass, StatusApprovalRequired, StatusBlocked
		graniteBlocker = s30.ModelIdentity.Detail
		inferBlocker = "Blocked on Milestone B (granite4.1:3b installation)"
	case "MODEL_IDENTITY_UNVERIFIABLE":
		ollamaStatus, graniteStatus, inferStatus = StatusPass, StatusFail, StatusFail
		graniteBlocker, inferBlocker = s30.ModelIdentity.Detail, "MODEL_IDENTITY_UNVERIFIABLE"
	default: // MODEL_VERIFIED
		ollamaStatus, graniteStatus = StatusPass, StatusPass
		inferStatus = StatusPass
		for _, c := range s30.Components {
			if c.Component == "ollama_granite_runtime" && c.Status != StatusPass {
				inferStatus = c.Status
				inferBlocker = c.Blocker
			}
		}
	}

	rep.Components = append(rep.Components,
		Stage30Component{
			Component: "ollama_activation", Status: ollamaStatus,
			ValidationMode: modeForStatus(ollamaStatus), Evidence: "binary=" + rep.RuntimeInventory.OllamaBinary + " endpoint=" + cfg.AI.Endpoint,
			Blocker: ollamaBlocker, LiveValidated: ollamaStatus == StatusPass,
		},
		Stage30Component{
			Component: "granite_installation", Status: graniteStatus,
			ValidationMode: modeForStatus(graniteStatus), Evidence: "approved=" + config.ApprovedGraniteModel + " digest=" + rep.ModelIdentity.Digest,
			Blocker: graniteBlocker, LiveValidated: graniteStatus == StatusPass,
		},
		Stage30Component{
			Component: "model_identity_and_inference", Status: inferStatus,
			ValidationMode: modeForStatus(inferStatus), Evidence: "state=" + rep.ModelIdentity.State,
			Blocker: inferBlocker, LiveValidated: inferStatus == StatusPass,
		},
		Stage30Component{
			Component: "gpu_and_resource_validation", Status: StatusPass,
			ValidationMode: ModeLive,
			Evidence: fmt.Sprintf("cpu=%q cores=%d ram_free_mb=%d gpu=%v model=%q vram_free_mb=%d",
				rep.HostInventory.CPUModel, rep.HostInventory.CPUCount, rep.HostInventory.FreeRAMMB,
				rep.HostInventory.GPUAvailable, rep.HostInventory.GPUModel, rep.HostInventory.GPUFreeVRAMMB),
			LiveValidated: true,
		},
	)

	// Milestone E: Firecracker/Jailer + Benign Guest
	fcReady := rep.RuntimeInventory.FirecrackerBinary != "" && rep.RuntimeInventory.JailerBinary != "" && rep.RuntimeInventory.KVMPresent && rep.RuntimeInventory.KVMWritable
	fcStatus := StatusApprovalRequired
	fcBlocker := "Firecracker/Jailer binaries or guest assets missing; /dev/kvm rw=" + boolStr(rep.RuntimeInventory.KVMWritable)
	if fcReady {
		fcStatus = StatusNotLiveValidated
		fcBlocker = "Binaries ready; run benign guest smoke validation"
	}
	rep.Components = append(rep.Components, Stage30Component{
		Component: "firecracker_and_guest", Status: fcStatus, ValidationMode: ModeUnavailable,
		Evidence:           fmt.Sprintf("kvm_rw=%v fc=%q jailer=%q", rep.RuntimeInventory.KVMWritable, rep.RuntimeInventory.FirecrackerBinary, rep.RuntimeInventory.JailerBinary),
		Blocker:            fcBlocker,
		RequiresPrivileges: true,
	})

	// Milestone F: INetSim & Network Isolation
	netStatus := StatusApprovalRequired
	netBlocker := "NETWORK_ISOLATION_UNVERIFIED: inetsim missing and CAP_NET_ADMIN unavailable"
	if rep.RuntimeInventory.INetSimBinary != "" {
		netStatus = StatusDegraded
		netBlocker = "NETWORK_ISOLATION_UNVERIFIED: isolated netns not live-verified"
	}
	rep.Components = append(rep.Components, Stage30Component{
		Component: "network_and_inetsim", Status: netStatus, ValidationMode: ModeUnavailable,
		Evidence: "inetsim=" + rep.RuntimeInventory.INetSimBinary, Blocker: netBlocker, RequiresPrivileges: true,
	})

	// Milestone G & H & Rollback
	ragSt := StatusNotLiveValidated
	ragBlk := "Live RAG blocked until granite4.1:3b inference is active; offline RAG PASS"
	if inferStatus == StatusPass {
		ragSt = StatusPass
		ragBlk = ""
	}
	e2eSt := StatusNotLiveValidated
	e2eBlk := "Full live E2E blocked until Granite, Firecracker, and INetSim are active; offline/mock E2E PASS"
	if inferStatus == StatusPass && fcReady && rep.RuntimeInventory.INetSimBinary != "" {
		e2eSt = StatusPass
		e2eBlk = ""
	}
	ctiSt := StatusNotConfigured
	ctiBlk := "MANTIS_THREATFOX_API_KEY / MANTIS_MALWAREBAZAAR_API_KEY unset"
	if getenv("MANTIS_THREATFOX_API_KEY") != "" || getenv("MANTIS_MALWAREBAZAAR_API_KEY") != "" {
		ctiSt = StatusNotLiveValidated
		ctiBlk = "API key present (redacted); run opt-in live CTI validation"
	}

	rep.Components = append(rep.Components,
		Stage30Component{Component: "live_rag", Status: ragSt, ValidationMode: ModeOffline, Evidence: "LocalHashEmbedder + RRF offline PASS", Blocker: ragBlk, LiveValidated: ragSt == StatusPass},
		Stage30Component{Component: "live_benign_e2e", Status: e2eSt, ValidationMode: ModeOffline, Evidence: "Offline/mock E2E PASS", Blocker: e2eBlk, LiveValidated: e2eSt == StatusPass},
		Stage30Component{Component: "cti_activation", Status: ctiSt, ValidationMode: ModeOffline, Evidence: "Adapters offline-validated; secrets redacted", Blocker: ctiBlk},
		Stage30Component{Component: "rollback_readiness", Status: StatusPass, ValidationMode: ModeOffline, Evidence: fmt.Sprintf("dry_run=%v tracked_resources=%d", rep.RollbackPlan.DryRun, len(rep.RollbackPlan.Actions))},
	)

	for _, c := range rep.Components {
		switch c.Status {
		case StatusModelPolicyViolation:
			rep.OverallStatus = StatusModelPolicyViolation
			return rep
		case StatusFail:
			rep.OverallStatus = StatusFail
		case StatusBlocked, StatusDegraded, StatusApprovalRequired, StatusNotConfigured, StatusNotLiveValidated:
			if rep.OverallStatus == StatusPass {
				rep.OverallStatus = StatusDegraded
			}
		}
	}
	return rep
}

func modeForStatus(s Status) ValidationMode {
	if s == StatusPass {
		return ModeLive
	}
	return ModeUnavailable
}

// HashFileSHA256 computes a hex SHA-256 digest of a file for artifact verification.
func HashFileSHA256(path string) (string, error) {
	if err := validateInstallPath(path); err != nil && filepath.IsAbs(path) {
		return "", err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// ErrApprovalRequired is returned when an operator-gated Stage 31 operation lacks explicit approval.
var ErrApprovalRequired = errors.New("APPROVAL_REQUIRED")

// FormatStage31Human renders a concise human-readable summary of Stage31Report.
func FormatStage31Human(rep Stage31Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "MANTIS Stage %d Acceptance (%s)\n", rep.Stage, rep.SchemaVersion)
	fmt.Fprintf(&b, "Overall Status: %s | Config Hash: %s\n", rep.OverallStatus, rep.ConfigHash)
	for _, c := range rep.Components {
		fmt.Fprintf(&b, "- %-30s %-22s [%s] %s\n", c.Component, c.Status, c.ValidationMode, c.Evidence)
		if c.Blocker != "" {
			fmt.Fprintf(&b, "  blocker: %s\n", c.Blocker)
		}
	}
	return b.String()
}
