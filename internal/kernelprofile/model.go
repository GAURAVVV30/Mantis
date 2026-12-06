package kernelprofile

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/config"
)

const (
	// SchemaVersion identifies Stage 21 kernel malware analysis jobs, telemetry, and manifests.
	SchemaVersion = "mantis.stage21.kernel/v1"
)

// State represents the Stage 21 kernel analysis lifecycle.
type State string

const (
	StateQueued                    State = "QUEUED"
	StateProfileValidation         State = "PROFILE_VALIDATION"
	StateCompatibilityCheck        State = "COMPATIBILITY_CHECK"
	StateVMPreparation             State = "VM_PREPARATION"
	StateInstrumentationValidation State = "INSTRUMENTATION_VALIDATION"
	StateExecution                 State = "EXECUTION"
	StateTelemetryCollection       State = "TELEMETRY_COLLECTION"
	StateTermination               State = "TERMINATION"
	StateDisposal                  State = "DISPOSAL"
	StateComplete                  State = "COMPLETE"
	StatePartial                   State = "PARTIAL"
	StateFailed                    State = "FAILED"
	StateAborted                   State = "ABORTED"
	StateCleanupPending            State = "CLEANUP_PENDING"
)

// ValidTransition enforces legal Stage 21 state transitions.
func ValidTransition(from, to State) bool {
	if from == to {
		return false
	}
	switch from {
	case StateQueued:
		return to == StateProfileValidation || to == StateAborted || to == StateFailed
	case StateProfileValidation:
		return to == StateCompatibilityCheck || to == StateAborted || to == StateFailed
	case StateCompatibilityCheck:
		return to == StateVMPreparation || to == StateAborted || to == StateFailed
	case StateVMPreparation:
		return to == StateInstrumentationValidation || to == StateTermination || to == StateDisposal || to == StateAborted || to == StateFailed
	case StateInstrumentationValidation:
		return to == StateExecution || to == StateTermination || to == StateDisposal || to == StateAborted || to == StateFailed
	case StateExecution:
		return to == StateTelemetryCollection || to == StateTermination || to == StateDisposal || to == StateAborted || to == StateFailed
	case StateTelemetryCollection:
		return to == StateTermination || to == StateDisposal || to == StateAborted || to == StateFailed
	case StateTermination:
		return to == StateDisposal || to == StateCleanupPending || to == StateFailed
	case StateDisposal:
		return to == StateComplete || to == StatePartial || to == StateAborted || to == StateFailed || to == StateCleanupPending
	case StateCleanupPending:
		return to == StateFailed || to == StateAborted
	default:
		return false
	}
}

// ArtifactClass classifies potential kernel-targeting artifacts based on structural inspection.
type ArtifactClass string

const (
	ClassKernelModule           ArtifactClass = "linux_kernel_module"
	ClassELFKernelObject        ArtifactClass = "elf_kernel_object"
	ClassKernelDriver           ArtifactClass = "kernel_driver"
	ClassKernelExploit          ArtifactClass = "kernel_exploit_artifact"
	ClassUserspaceKernelExploit ArtifactClass = "userspace_kernel_exploit"
	ClassUnknownKernel          ArtifactClass = "unknown_kernel_artifact"
)

// KernelExecutionMode enumerates constrained guest execution modes for kernel-targeted analysis.
type KernelExecutionMode string

const (
	ModeObserveOnly         KernelExecutionMode = "observe_only"
	ModeLoadModuleIsolated  KernelExecutionMode = "load_module_isolated"
	ModeExecExploitIsolated KernelExecutionMode = "exec_exploit_isolated"
	ModeDriverProbeIsolated KernelExecutionMode = "driver_probe_isolated"
)

// TrustLevel encodes the guest-compromise-aware telemetry trust model.
type TrustLevel string

const (
	TrustHostObserved        TrustLevel = "host_observed"
	TrustGuestKernelObserved TrustLevel = "guest_kernel_observed"
	TrustGuestAgentReported  TrustLevel = "guest_agent_reported"
	TrustSimulated           TrustLevel = "simulated"
	TrustDerived             TrustLevel = "derived"
	TrustUnverified          TrustLevel = "unverified"
	TrustSuspectedTampered   TrustLevel = "suspected_tampered"
)

// TrustDescriptor documents the semantics and tamperability of a TrustLevel.
type TrustDescriptor struct {
	Level           TrustLevel `json:"level"`
	Authoritative   bool       `json:"authoritative"`
	GuestTamperable bool       `json:"guest_tamperable"`
	Meaning         string     `json:"meaning"`
}

// TrustModelCatalog returns the explicit Stage 21 telemetry trust classifications.
func TrustModelCatalog() []TrustDescriptor {
	return []TrustDescriptor{
		{
			Level:           TrustHostObserved,
			Authoritative:   true,
			GuestTamperable: false,
			Meaning:         "Observed directly by the host hypervisor, Firecracker process supervisor, or host network boundary.",
		},
		{
			Level:           TrustGuestKernelObserved,
			Authoritative:   false,
			GuestTamperable: true,
			Meaning:         "Collected from in-guest kernel instrumentation (eBPF/tracepoints/audit); potentially compromised if guest kernel is subverted.",
		},
		{
			Level:           TrustGuestAgentReported,
			Authoritative:   false,
			GuestTamperable: true,
			Meaning:         "Reported by user-space guest monitoring agent; untrusted and cannot prove containment or integrity.",
		},
		{
			Level:           TrustSimulated,
			Authoritative:   true,
			GuestTamperable: false,
			Meaning:         "Generated by host-controlled INetSim or isolated network boundary simulation.",
		},
		{
			Level:           TrustDerived,
			Authoritative:   false,
			GuestTamperable: false,
			Meaning:         "Normalized or correlated on the host from raw observations; inherits source trust limitations.",
		},
		{
			Level:           TrustUnverified,
			Authoritative:   false,
			GuestTamperable: true,
			Meaning:         "Claimed without independent host corroboration or recorded during degraded instrumentation.",
		},
		{
			Level:           TrustSuspectedTampered,
			Authoritative:   false,
			GuestTamperable: true,
			Meaning:         "Telemetry showing gaps, sensor termination, clock anomalies, or integrity discrepancies.",
		},
	}
}

// KernelProfile defines an immutable, versioned guest Linux kernel analysis profile.
type KernelProfile struct {
	ProfileID                string                `json:"profile_id"`
	ProfileVersion           string                `json:"profile_version"`
	Name                     string                `json:"name"`
	Description              string                `json:"description"`
	KernelVersion            string                `json:"kernel_version"`
	KernelBuildID            string                `json:"kernel_build_id"`
	KernelConfigRef          string                `json:"kernel_config_ref"`
	KernelSourceProvenance   string                `json:"kernel_source_provenance"`
	KernelPath               string                `json:"kernel_path"`
	KernelSHA256             string                `json:"kernel_sha256"`
	GuestImageID             string                `json:"guest_image_id"`
	GuestImageSHA256         string                `json:"guest_image_sha256"`
	RootfsPath               string                `json:"rootfs_path"`
	KernelArgs               string                `json:"kernel_args"`
	Architecture             string                `json:"architecture"`
	AvailableInstrumentation []string              `json:"available_instrumentation"`
	SecurityMitigations      []string              `json:"security_mitigations"`
	SupportedArtifactClasses []ArtifactClass       `json:"supported_artifact_classes"`
	AllowedModes             []KernelExecutionMode `json:"allowed_modes"`
	MinVCPUs                 int                   `json:"min_vcpus"`
	MaxVCPUs                 int                   `json:"max_vcpus"`
	MinMemoryMB              int                   `json:"min_memory_mb"`
	MaxMemoryMB              int                   `json:"max_memory_mb"`
	DiskMB                   int                   `json:"disk_mb"`
	DefaultTimeout           time.Duration         `json:"default_timeout"`
	MaxTimeout               time.Duration         `json:"max_timeout"`
	NetworkSimulationPolicy  string                `json:"network_simulation_policy"`
	TelemetryPolicy          string                `json:"telemetry_policy"`
	CompatibilityConstraints string                `json:"compatibility_constraints"`
	KnownLimitations         []string              `json:"known_limitations"`
	ConfigHash               string                `json:"config_hash"`
}

// KernelExecutionPolicy defines explicit, non-AI-authorized policy bounds for kernel analysis.
type KernelExecutionPolicy struct {
	PolicyVersion             string              `json:"policy_version"`
	CaseID                    string              `json:"case_id"`
	ArtifactID                string              `json:"artifact_id"`
	EvidenceID                string              `json:"evidence_id"`
	OriginalArchiveID         string              `json:"original_archive_id,omitempty"`
	ProfileID                 string              `json:"profile_id"`
	GuestKernelID             string              `json:"guest_kernel_id"`
	AllowedMode               KernelExecutionMode `json:"allowed_mode"`
	VCPUs                     int                 `json:"vcpus"`
	MemoryMB                  int                 `json:"memory_mb"`
	DiskMB                    int                 `json:"disk_mb"`
	MaxRuntime                time.Duration       `json:"max_runtime"`
	RequiredInstrumentation   []string            `json:"required_instrumentation,omitempty"`
	NetworkSimulationRequired bool                `json:"network_simulation_required"`
	AbortOnTelemetryLoss      bool                `json:"abort_on_telemetry_loss"`
	RequireCompatibilityMatch bool                `json:"require_compatibility_match"`
	AuthorizedBy              string              `json:"authorized_by"`
}

// ValidatePolicy enforces orchestrator-side bounds against global config and the selected KernelProfile.
func ValidatePolicy(cfg config.Config, prof KernelProfile, p KernelExecutionPolicy) error {
	if strings.TrimSpace(p.PolicyVersion) == "" {
		return errors.New("policy_version must not be empty")
	}
	if hasUnsafeID(p.CaseID) || hasUnsafeID(p.ArtifactID) || hasUnsafeID(p.EvidenceID) {
		return errors.New("policy case_id, artifact_id, and evidence_id must be valid identifiers")
	}
	if p.ProfileID != prof.ProfileID {
		return fmt.Errorf("policy profile_id %q does not match selected profile %q", p.ProfileID, prof.ProfileID)
	}
	if strings.TrimSpace(p.GuestKernelID) != "" && p.GuestKernelID != prof.KernelBuildID {
		return fmt.Errorf("policy guest_kernel_id %q does not match profile kernel_build_id %q", p.GuestKernelID, prof.KernelBuildID)
	}
	auth := strings.TrimSpace(p.AuthorizedBy)
	if auth == "" || strings.HasPrefix(strings.ToLower(auth), "ai:") || strings.EqualFold(auth, "ai") {
		return errors.New("authorized_by must be a non-empty human/operator identifier (AI cannot authorize kernel execution)")
	}
	modeOK := false
	for _, m := range prof.AllowedModes {
		if m == p.AllowedMode {
			modeOK = true
			break
		}
	}
	if !modeOK {
		return fmt.Errorf("allowed_mode %q is not permitted by profile %q", p.AllowedMode, prof.ProfileID)
	}
	if p.VCPUs < prof.MinVCPUs || p.VCPUs > prof.MaxVCPUs || p.VCPUs > cfg.Sandbox.MaxVCPUs {
		return fmt.Errorf("vcpus %d out of profile/sandbox bounds", p.VCPUs)
	}
	if p.MemoryMB < prof.MinMemoryMB || p.MemoryMB > prof.MaxMemoryMB || p.MemoryMB > cfg.Sandbox.MaxMemoryMB {
		return fmt.Errorf("memory_mb %d out of profile/sandbox bounds", p.MemoryMB)
	}
	if p.DiskMB <= 0 || p.DiskMB > prof.DiskMB || p.DiskMB > cfg.Sandbox.MaxDiskMB {
		return fmt.Errorf("disk_mb %d out of profile/sandbox bounds", p.DiskMB)
	}
	if p.MaxRuntime <= 0 || p.MaxRuntime > prof.MaxTimeout || p.MaxRuntime > cfg.Kernel.MaxTimeout {
		return fmt.Errorf("max_runtime %s out of profile/kernel bounds", p.MaxRuntime)
	}
	if cfg.Kernel.RequireVerifiedIsolation && !p.NetworkSimulationRequired {
		return errors.New("network_simulation_required must be true when kernel.require_verified_isolation is enabled")
	}
	return nil
}

// KernelTelemetryEvent is a normalized Stage 21 kernel-oriented behavioral event.
type KernelTelemetryEvent struct {
	EventID          string     `json:"event_id"`
	CaseID           string     `json:"case_id"`
	JobID            string     `json:"job_id"`
	VMID             string     `json:"vm_id"`
	ArtifactID       string     `json:"artifact_id"`
	KernelProfileID  string     `json:"kernel_profile_id"`
	Timestamp        time.Time  `json:"timestamp"`
	Source           string     `json:"source"`
	TrustLevel       TrustLevel `json:"trust_level"`
	SensorVersion    string     `json:"sensor_version"`
	Category         string     `json:"category"`
	ObjectRef        string     `json:"object_ref,omitempty"`
	Action           string     `json:"action"`
	Outcome          string     `json:"outcome"`
	EvidenceRef      string     `json:"evidence_ref,omitempty"`
	CollectionStatus string     `json:"collection_status"`
}

// KernelIntegrityObservation distinguishes baseline, runtime, integrity alerts, and unverified guest claims.
type KernelIntegrityObservation struct {
	ObservationID string     `json:"observation_id"`
	Kind          string     `json:"kind"` // baseline, runtime, integrity_alert, unverified_guest_claim
	Component     string     `json:"component"`
	Detail        string     `json:"detail"`
	Source        string     `json:"source"`
	TrustLevel    TrustLevel `json:"trust_level"`
	Timestamp     time.Time  `json:"timestamp"`
}

// IntegritySummary summarizes guest kernel integrity state without treating guest silence as proof of integrity.
type IntegritySummary struct {
	KernelBuildObserved     string                       `json:"kernel_build_observed,omitempty"`
	BaselineModules         []string                     `json:"baseline_modules,omitempty"`
	RuntimeModules          []string                     `json:"runtime_modules,omitempty"`
	UnexpectedModuleChanges []string                     `json:"unexpected_module_changes,omitempty"`
	AgentHealthy            bool                         `json:"agent_healthy"`
	IntegrityCompromised    bool                         `json:"integrity_compromised"`
	VerificationDisclaimer  string                       `json:"verification_disclaimer"`
	Observations            []KernelIntegrityObservation `json:"observations,omitempty"`
}

// CrashClassification distinguishes sample-induced failures from infrastructure failures.
type CrashClassification string

const (
	CrashNone                  CrashClassification = "none"
	CrashSampleInducedSuspect  CrashClassification = "sample_induced_suspected"
	CrashInfrastructureFailure CrashClassification = "infrastructure_failure"
	CrashTimeout               CrashClassification = "execution_timeout"
	CrashHostTermination       CrashClassification = "host_termination"
	CrashUndetermined          CrashClassification = "undetermined"
)

// FailureReport records crash, panic, reboot, or agent-disconnect evidence.
type FailureReport struct {
	Classification           CrashClassification `json:"classification"`
	Reason                   string              `json:"reason,omitempty"`
	KernelPanicDetected      bool                `json:"kernel_panic_detected,omitempty"`
	UnexpectedReboot         bool                `json:"unexpected_reboot,omitempty"`
	AgentDisconnected        bool                `json:"agent_disconnected,omitempty"`
	CrashEvidenceRecoverable bool                `json:"crash_evidence_recoverable"`
	SupportingEvidence       []string            `json:"supporting_evidence,omitempty"`
}

// KernelFinding captures an evidence-grounded kernel observation without claiming unverified intent.
type KernelFinding struct {
	FindingID               string     `json:"finding_id"`
	Category                string     `json:"category"`
	ObservedEvidence        []string   `json:"observed_evidence"`
	Source                  string     `json:"source"`
	TrustLevel              TrustLevel `json:"trust_level"`
	Timestamp               time.Time  `json:"timestamp"`
	Confidence              string     `json:"confidence"`
	Interpretation          string     `json:"interpretation"`
	AlternativeExplanations []string   `json:"alternative_explanations,omitempty"`
	Limitations             []string   `json:"limitations,omitempty"`
	Provenance              string     `json:"provenance"`
}

// KernelAnalysisJob persists the full Stage 21 kernel analysis lifecycle and immutable profile snapshot.
type KernelAnalysisJob struct {
	SchemaVersion       string                `json:"schema_version"`
	JobID               string                `json:"job_id"`
	CaseID              string                `json:"case_id"`
	ArtifactID          string                `json:"artifact_id"`
	EvidenceID          string                `json:"evidence_id"`
	OriginalArchiveID   string                `json:"original_archive_id,omitempty"`
	StaticReportRef     string                `json:"static_report_ref,omitempty"`
	ExpectedSHA256      string                `json:"expected_sha256"`
	VMID                string                `json:"vm_id,omitempty"`
	NetworkID           string                `json:"network_id,omitempty"`
	IsolationVerified   bool                  `json:"isolation_verified"`
	State               State                 `json:"state"`
	ProfileSnapshot     KernelProfile         `json:"profile_snapshot"`
	ProfileConfigHash   string                `json:"profile_config_hash"`
	Policy              KernelExecutionPolicy `json:"policy"`
	Compatibility       CompatibilityReport   `json:"compatibility"`
	Instrumentation     CapabilityReport      `json:"instrumentation"`
	Integrity           IntegritySummary      `json:"integrity"`
	Failure             FailureReport         `json:"failure"`
	TelemetryEvidenceID string                `json:"telemetry_evidence_id,omitempty"`
	FindingsEvidenceID  string                `json:"findings_evidence_id,omitempty"`
	ManifestEvidenceID  string                `json:"manifest_evidence_id,omitempty"`
	CleanedUp           bool                  `json:"cleaned_up"`
	CleanupError        string                `json:"cleanup_error,omitempty"`
	Error               string                `json:"error,omitempty"`
	CreatedAt           time.Time             `json:"created_at"`
	StartedAt           *time.Time            `json:"started_at,omitempty"`
	FinishedAt          *time.Time            `json:"finished_at,omitempty"`
	UpdatedAt           time.Time             `json:"updated_at"`
}

// KernelAnalysisManifest summarizes a Stage 21 kernel analysis and links derived evidence.
type KernelAnalysisManifest struct {
	SchemaVersion       string              `json:"schema_version"`
	JobID               string              `json:"job_id"`
	CaseID              string              `json:"case_id"`
	ArtifactID          string              `json:"artifact_id"`
	EvidenceID          string              `json:"evidence_id"`
	StaticReportRef     string              `json:"static_report_ref,omitempty"`
	ProfileID           string              `json:"profile_id"`
	ProfileConfigHash   string              `json:"profile_config_hash"`
	KernelVersion       string              `json:"kernel_version"`
	KernelBuildID       string              `json:"kernel_build_id"`
	GuestImageSHA256    string              `json:"guest_image_sha256"`
	VMID                string              `json:"vm_id"`
	NetworkID           string              `json:"network_id"`
	IsolationVerified   bool                `json:"isolation_verified"`
	State               State               `json:"state"`
	Compatibility       CompatibilityReport `json:"compatibility"`
	Instrumentation     CapabilityReport    `json:"instrumentation"`
	Integrity           IntegritySummary    `json:"integrity"`
	Failure             FailureReport       `json:"failure"`
	TelemetryCount      int                 `json:"telemetry_count"`
	FindingsCount       int                 `json:"findings_count"`
	Findings            []KernelFinding     `json:"findings,omitempty"`
	TelemetryEvidenceID string              `json:"telemetry_evidence_id,omitempty"`
	FindingsEvidenceID  string              `json:"findings_evidence_id,omitempty"`
	CreatedAt           time.Time           `json:"created_at"`
}

var (
	ErrInvalidProfile             = errors.New("invalid or unknown kernel analysis profile")
	ErrIncompatibleArtifact       = errors.New("artifact is incompatible with selected kernel profile")
	ErrInvalidPolicy              = errors.New("invalid kernel execution policy")
	ErrIsolationUnverified        = errors.New("required network isolation could not be verified")
	ErrInstrumentationUnavailable = errors.New("required kernel instrumentation capability unavailable")
	ErrUnapprovedArtifact         = errors.New("artifact is not eligible for kernel analysis")
)

func hasUnsafeID(id string) bool {
	if id == "" || len(id) > 128 || strings.Contains(id, "..") {
		return true
	}
	for _, r := range id {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == ':' || r == '-'
		if !ok {
			return true
		}
	}
	return false
}
