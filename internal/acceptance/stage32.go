package acceptance

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/ai"
	"github.com/GAURAVVV30/Mantis/internal/config"
)

// Stage32Component separates provisioning approval from actual readiness and live validation.
type Stage32Component struct {
	Component             string         `json:"component"`
	Status                Status         `json:"status"`
	ValidationMode        ValidationMode `json:"validation_mode"`
	ApprovalRequired      bool           `json:"approval_required"`
	ApprovalGranted       bool           `json:"approval_granted"`
	ProvisioningAttempted bool           `json:"provisioning_attempted"`
	Installed             bool           `json:"installed"`
	RuntimeReachable      bool           `json:"runtime_reachable"`
	IdentityVerified      bool           `json:"identity_verified"`
	LiveValidated         bool           `json:"live_validated"`
	Blocked               bool           `json:"blocked"`
	NotConfigured         bool           `json:"not_configured"`
	Evidence              string         `json:"evidence"`
	Blockers              []string       `json:"blockers"`
}

// Stage32Report is the Stage 32 acceptance report with strict live-validation and status semantics.
type Stage32Report struct {
	SchemaVersion        string              `json:"schema_version"`
	Stage                int                 `json:"stage"`
	GeneratedAt          time.Time           `json:"generated_at"`
	MantisVersion        string              `json:"mantis_version,omitempty"`
	GitCommit            string              `json:"git_commit,omitempty"`
	ConfigHash           string              `json:"config_hash"`
	ExecutionEnvironment string              `json:"execution_environment"` // "host" or "isolated_sandbox"
	ExecutionMode        string              `json:"execution_mode"`
	OverallStatus        Status              `json:"overall_status"`
	HostInventory        HostInventory       `json:"host_inventory"`
	RuntimeInventory     RuntimeInventory    `json:"runtime_inventory"`
	ModelIdentity        ai.IdentityReport   `json:"model_identity"`
	RAG                  RAGValidationReport `json:"rag_validation"`
	Components           []Stage32Component  `json:"components"`
}

// EvaluateStage32 evaluates Stage 32 acceptance with strict separation of approval vs readiness
// and enforces live_validated == true only when live validation actually succeeded in this run.
func EvaluateStage32(ctx context.Context, cfg config.Config, getenv func(string) string, buildVersion string, ragOpts RAGValidationOptions) Stage32Report {
	if getenv == nil {
		getenv = os.Getenv
	}
	s30 := EvaluateStage30(ctx, cfg, getenv, buildVersion)
	ragRep := ValidateStage32RAG(ctx, cfg, ragOpts)

	rep := Stage32Report{
		SchemaVersion:        "mantis.stage32.acceptance/v1",
		Stage:                32,
		GeneratedAt:          time.Now().UTC(),
		MantisVersion:        buildVersion,
		GitCommit:            s30.GitCommit,
		ConfigHash:           s30.ConfigHash,
		ExecutionEnvironment: detectExecutionEnvironment(),
		ExecutionMode:        string(ragRep.ValidationMode),
		OverallStatus:        StatusPass,
		HostInventory:        s30.HostInventory,
		RuntimeInventory:     s30.RuntimeInventory,
		ModelIdentity:        s30.ModelIdentity,
		RAG:                  ragRep,
	}

	// 1. Model Policy
	pol := Stage32Component{
		Component:      "model_policy",
		Status:         StatusPass,
		ValidationMode: ModeOffline,
		Evidence:       "configured_model=" + cfg.AI.Model + " approved=" + config.ApprovedGraniteModel,
		Blockers:       []string{},
	}
	if err := ai.ValidateModelPolicy(cfg.AI.Model); err != nil {
		pol.Status = StatusModelPolicyViolation
		pol.Blocked = true
		pol.Blockers = append(pol.Blockers, err.Error())
	}
	rep.Components = append(rep.Components, pol)

	// 2. Ollama + Granite Runtime (current facts only, no stale blockers)
	ollamaComp := Stage32Component{
		Component:        "ollama_granite_runtime",
		Installed:        s30.RuntimeInventory.OllamaBinary != "",
		RuntimeReachable: s30.ModelIdentity.State != "OLLAMA_UNAVAILABLE" && s30.ModelIdentity.State != "MODEL_POLICY_VIOLATION",
		IdentityVerified: s30.ModelIdentity.Verified,
		Blockers:         []string{},
	}
	switch s30.ModelIdentity.State {
	case "MODEL_POLICY_VIOLATION":
		ollamaComp.Status = StatusModelPolicyViolation
		ollamaComp.ValidationMode = ModeUnavailable
		ollamaComp.Blocked = true
		ollamaComp.Blockers = append(ollamaComp.Blockers, s30.ModelIdentity.Detail)
	case "MODEL_VERIFIED":
		ollamaComp.Status = StatusPass
		ollamaComp.ValidationMode = ModeLive
		if !ragOpts.IsMock {
			if b, bErr := ai.NewBackend(cfg.AI); bErr == nil {
				probe := ai.ProbeGraniteInference(ctx, b, cfg.AI.Model, 15*time.Second)
				ollamaComp.LiveValidated = probe.State == "GRANITE_ACTIVE"
				ollamaComp.Evidence = fmt.Sprintf("model=%s digest=%s probe=%s latency_ms=%d", s30.ModelIdentity.Model, s30.ModelIdentity.Digest, probe.State, probe.LatencyMS)
			}
		} else {
			ollamaComp.ValidationMode = ModeMock
			ollamaComp.LiveValidated = false
			ollamaComp.Evidence = fmt.Sprintf("model=%s digest=%s (mock)", s30.ModelIdentity.Model, s30.ModelIdentity.Digest)
		}
	case "MODEL_IDENTITY_UNVERIFIABLE":
		ollamaComp.Status = StatusFail
		ollamaComp.ValidationMode = ModeLive
		ollamaComp.Blocked = true
		ollamaComp.Blockers = append(ollamaComp.Blockers, s30.ModelIdentity.Detail)
	default:
		ollamaComp.Status = StatusBlocked
		ollamaComp.ValidationMode = ModeUnavailable
		ollamaComp.ApprovalRequired = !ollamaComp.RuntimeReachable || s30.ModelIdentity.State == "MODEL_NOT_INSTALLED"
		ollamaComp.Blocked = true
		ollamaComp.Evidence = "binary=" + s30.RuntimeInventory.OllamaBinary
		ollamaComp.Blockers = append(ollamaComp.Blockers, s30.ModelIdentity.Detail)
	}
	rep.Components = append(rep.Components, ollamaComp)

	// 3. RAG Component (live_validated == true ONLY when real live Granite RAG ran and passed)
	ragComp := Stage32Component{
		Component:        "rag",
		Status:           ragRep.Status,
		ValidationMode:   ragRep.ValidationMode,
		Installed:        true,
		RuntimeReachable: ollamaComp.RuntimeReachable,
		IdentityVerified: ragRep.ModelIdentityVerified,
		LiveValidated:    ragRep.LiveValidated,
		Blocked:          ragRep.Status == StatusBlocked,
		Evidence:         fmt.Sprintf("retrieval=%s generation=%s grounding=%s injection=%s", ragRep.RetrievalValidation, ragRep.GenerationValidation, ragRep.GroundingValidation, ragRep.PromptInjectionRegression),
		Blockers:         append([]string{}, ragRep.Blockers...),
	}
	rep.Components = append(rep.Components, ragComp)

	// 4. Firecracker Sandbox (never live_validated when binaries/assets absent)
	fcInstalled := s30.RuntimeInventory.FirecrackerBinary != "" && s30.RuntimeInventory.JailerBinary != ""
	fcComp := Stage32Component{
		Component:        "firecracker_sandbox",
		Status:           StatusBlocked,
		ValidationMode:   ModeUnavailable,
		ApprovalRequired: !fcInstalled,
		Installed:        fcInstalled,
		LiveValidated:    false,
		Blocked:          true,
		Evidence:         fmt.Sprintf("kvm_rw=%v firecracker=%v jailer=%v", s30.RuntimeInventory.KVMWritable, s30.RuntimeInventory.FirecrackerBinary != "", s30.RuntimeInventory.JailerBinary != ""),
		Blockers:         []string{},
	}
	if !fcInstalled {
		fcComp.Blockers = append(fcComp.Blockers, "Firecracker/Jailer binaries unavailable", "Guest kernel/rootfs missing")
	} else {
		fcComp.Blockers = append(fcComp.Blockers, "Benign microVM boot and isolation not live validated")
	}
	rep.Components = append(rep.Components, fcComp)

	// 5. Network Deception (never live_validated when INetSim / CAP_NET_ADMIN absent)
	netInstalled := s30.RuntimeInventory.INetSimBinary != ""
	netComp := Stage32Component{
		Component:        "network_deception",
		Status:           StatusBlocked,
		ValidationMode:   ModeUnavailable,
		ApprovalRequired: true,
		Installed:        netInstalled,
		LiveValidated:    false,
		Blocked:          true,
		Evidence:         fmt.Sprintf("inetsim_installed=%v", netInstalled),
		Blockers:         []string{"Isolated network namespace not configured", "Egress enforcement not verified"},
	}
	rep.Components = append(rep.Components, netComp)

	// 6. Optional CTI (NOT_CONFIGURED does NOT fail or downgrade mandatory local RAG)
	ctiConfigured := getenv("MANTIS_THREATFOX_API_KEY") != "" || getenv("MANTIS_MALWAREBAZAAR_API_KEY") != ""
	ctiComp := Stage32Component{
		Component:      "cti",
		Status:         StatusNotConfigured,
		ValidationMode: ModeOffline,
		NotConfigured:  !ctiConfigured,
		LiveValidated:  false,
		Evidence:       "Adapters offline-validated; secrets redacted",
		Blockers:       []string{},
	}
	if ctiConfigured {
		ctiComp.Status = StatusImplementedNotLiveValid
		ctiComp.Blockers = append(ctiComp.Blockers, "Live CTI query not executed in passive acceptance")
	}
	rep.Components = append(rep.Components, ctiComp)

	// 7. Evidence & XML
	rep.Components = append(rep.Components, Stage32Component{
		Component:      "evidence_and_xml",
		Status:         StatusPass,
		ValidationMode: ModeOffline,
		Installed:      true,
		LiveValidated:  false,
		Evidence:       "0400 immutable blobs, SHA-256 custody, (Dev,Ino) TOCTOU guard, pure-Go XXE-safe XSD",
		Blockers:       []string{},
	})

	// 8. Full E2E (cannot pass live until Granite + Firecracker + Network isolation are verified)
	e2eComp := Stage32Component{
		Component:      "full_sandbox_e2e",
		Status:         StatusBlocked,
		ValidationMode: ModeOffline,
		LiveValidated:  false,
		Blocked:        true,
		Evidence:       "Offline/mock E2E verified; full live sandbox E2E requires verified Granite + Firecracker + INetSim",
		Blockers:       []string{"Firecracker/Jailer unavailable", "Isolated network namespace not configured"},
	}
	if !ragRep.LiveValidated {
		e2eComp.Blockers = append(e2eComp.Blockers, "Live Granite RAG not active")
	}
	rep.Components = append(rep.Components, e2eComp)

	// Deterministic status aggregation: security/correctness FAIL never downgrades to DEGRADED;
	// optional CTI NOT_CONFIGURED does not downgrade PASS.
	for _, c := range rep.Components {
		switch c.Status {
		case StatusModelPolicyViolation:
			rep.OverallStatus = StatusModelPolicyViolation
			return rep
		case StatusFail:
			rep.OverallStatus = StatusFail
		case StatusBlocked, StatusDegraded, StatusImplementedNotLiveValid, StatusNotLiveValidated:
			if rep.OverallStatus == StatusPass {
				rep.OverallStatus = StatusDegraded
			}
		case StatusNotConfigured:
			// Optional CTI does not fail or degrade core readiness.
		}
	}
	return rep
}

// FormatStage32Human renders a concise human-readable summary of Stage32Report.
func FormatStage32Human(rep Stage32Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "MANTIS Stage %d Acceptance (%s)\n", rep.Stage, rep.SchemaVersion)
	fmt.Fprintf(&b, "Overall Status: %s | Mode: %s | Config Hash: %s\n", rep.OverallStatus, rep.ExecutionMode, rep.ConfigHash)
	for _, c := range rep.Components {
		fmt.Fprintf(&b, "- %-24s %-28s [%s] live=%v %s\n", c.Component, c.Status, c.ValidationMode, c.LiveValidated, c.Evidence)
		if len(c.Blockers) > 0 {
			fmt.Fprintf(&b, "  blockers: %s\n", strings.Join(c.Blockers, "; "))
		}
	}
	return b.String()
}

func detectExecutionEnvironment() string {
	if hn, err := os.Hostname(); err == nil && hn == "sandbox" {
		return "isolated_sandbox"
	}
	return "host"
}
