package detonation

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/config"
)

const (
	// SchemaVersion identifies Stage 20 detonation jobs, timelines, and manifests.
	SchemaVersion = "mantis.stage20.detonation/v1"
)

// State represents the Stage 20 controlled detonation lifecycle.
type State string

const (
	StateQueued               State = "QUEUED"
	StatePolicyValidation     State = "POLICY_VALIDATION"
	StateVMPreparation        State = "VM_PREPARATION"
	StateArtifactVerification State = "ARTIFACT_VERIFICATION"
	StateExecutionReady       State = "EXECUTION_READY"
	StateRunning              State = "RUNNING"
	StateCollecting           State = "COLLECTING"
	StateTerminating          State = "TERMINATING"
	StateDisposing            State = "DISPOSING"
	StateComplete             State = "COMPLETE"
	StateAborted              State = "ABORTED"
	StateFailed               State = "FAILED"
	StateCleanupPending       State = "CLEANUP_PENDING"
)

// ValidTransition enforces legal Stage 20 detonation state transitions.
func ValidTransition(from, to State) bool {
	if from == to {
		return false
	}
	switch from {
	case StateQueued:
		return to == StatePolicyValidation || to == StateAborted || to == StateFailed
	case StatePolicyValidation:
		return to == StateVMPreparation || to == StateAborted || to == StateFailed
	case StateVMPreparation:
		return to == StateArtifactVerification || to == StateTerminating || to == StateDisposing || to == StateFailed || to == StateAborted
	case StateArtifactVerification:
		return to == StateExecutionReady || to == StateTerminating || to == StateDisposing || to == StateFailed || to == StateAborted
	case StateExecutionReady:
		return to == StateRunning || to == StateTerminating || to == StateDisposing || to == StateFailed || to == StateAborted
	case StateRunning:
		return to == StateCollecting || to == StateTerminating || to == StateDisposing || to == StateFailed || to == StateAborted
	case StateCollecting:
		return to == StateTerminating || to == StateDisposing || to == StateFailed || to == StateAborted
	case StateTerminating:
		return to == StateDisposing || to == StateCleanupPending || to == StateFailed
	case StateDisposing:
		return to == StateComplete || to == StateAborted || to == StateFailed || to == StateCleanupPending
	case StateCleanupPending:
		return to == StateFailed || to == StateAborted
	default:
		return false
	}
}

// ExecutionMode enumerates constrained guest execution modes (never arbitrary shell strings).
type ExecutionMode string

const (
	ModeObserveOnly   ExecutionMode = "observe_only"
	ModeExecELF       ExecutionMode = "exec_elf"
	ModeExecPEWine    ExecutionMode = "exec_pe_wine"
	ModeScriptSandbox ExecutionMode = "script_sandbox"
)

// TrustLevel distinguishes host-observed facts from untrusted guest and simulated telemetry.
type TrustLevel string

const (
	TrustHostObserved        TrustLevel = "host_observed"
	TrustGuestObserved       TrustLevel = "guest_observed"
	TrustApplicationReported TrustLevel = "application_reported"
	TrustSimulated           TrustLevel = "simulated"
	TrustDerived             TrustLevel = "derived"
)

// FindingStatus distinguishes attempted, observed, simulated, and inferred behaviors.
type FindingStatus string

const (
	StatusAttempted FindingStatus = "attempted"
	StatusObserved  FindingStatus = "observed"
	StatusSimulated FindingStatus = "simulated"
	StatusInferred  FindingStatus = "inferred"
)

// ExecutionPolicy is the explicit, versioned, orchestrator-enforced detonation policy.
type ExecutionPolicy struct {
	PolicyVersion             string        `json:"policy_version"`
	CaseID                    string        `json:"case_id"`
	ArtifactID                string        `json:"artifact_id"`
	OriginalArchiveID         string        `json:"original_archive_id,omitempty"`
	EvidenceID                string        `json:"evidence_id"`
	GuestImageID              string        `json:"guest_image_id"`
	AllowedMode               ExecutionMode `json:"allowed_mode"`
	VCPUs                     int           `json:"vcpus"`
	MemoryMB                  int           `json:"memory_mb"`
	DiskMB                    int           `json:"disk_mb"`
	MaxRuntime                time.Duration `json:"max_runtime"`
	NetworkSimulationRequired bool          `json:"network_simulation_required"`
	TelemetryRequired         bool          `json:"telemetry_required"`
	AbortOnTelemetryLoss      bool          `json:"abort_on_telemetry_loss"`
	AuthorizedBy              string        `json:"authorized_by"`
}

// ValidatePolicy enforces orchestrator-side bounds and rejects unapproved modes or resource requests.
func ValidatePolicy(cfg config.Config, p ExecutionPolicy) error {
	if strings.TrimSpace(p.PolicyVersion) == "" {
		return errors.New("policy_version must not be empty")
	}
	if hasUnsafeID(p.CaseID) || hasUnsafeID(p.ArtifactID) || hasUnsafeID(p.EvidenceID) {
		return errors.New("policy case_id, artifact_id, and evidence_id must be valid identifiers")
	}
	if strings.TrimSpace(p.AuthorizedBy) == "" {
		return errors.New("authorized_by must not be empty")
	}
	switch p.AllowedMode {
	case ModeObserveOnly, ModeExecELF, ModeExecPEWine, ModeScriptSandbox:
	default:
		return fmt.Errorf("unsupported allowed_mode %q", p.AllowedMode)
	}
	if p.VCPUs <= 0 || p.VCPUs > cfg.Sandbox.MaxVCPUs {
		return fmt.Errorf("policy vcpus %d out of bounds [1,%d]", p.VCPUs, cfg.Sandbox.MaxVCPUs)
	}
	if p.MemoryMB <= 0 || p.MemoryMB > cfg.Sandbox.MaxMemoryMB {
		return fmt.Errorf("policy memory_mb %d out of bounds [1,%d]", p.MemoryMB, cfg.Sandbox.MaxMemoryMB)
	}
	if p.DiskMB <= 0 || p.DiskMB > cfg.Sandbox.MaxDiskMB {
		return fmt.Errorf("policy disk_mb %d out of bounds [1,%d]", p.DiskMB, cfg.Sandbox.MaxDiskMB)
	}
	if p.MaxRuntime <= 0 || p.MaxRuntime > cfg.Detonation.MaxTimeout {
		return fmt.Errorf("policy max_runtime %s out of bounds (0,%s]", p.MaxRuntime, cfg.Detonation.MaxTimeout)
	}
	if cfg.Detonation.RequireVerifiedIsolation && !p.NetworkSimulationRequired {
		return errors.New("network_simulation_required must be true when require_verified_isolation is enabled")
	}
	return nil
}

// StaticContext carries non-authoritative Stage 19 static analysis context into detonation.
type StaticContext struct {
	StaticSchemaVersion string              `json:"static_schema_version,omitempty"`
	DetectedFormat      string              `json:"detected_format,omitempty"`
	ExpectedSHA256      string              `json:"expected_sha256,omitempty"`
	APIFamilyHypotheses map[string][]string `json:"api_family_hypotheses,omitempty"`
	StaticIndicators    map[string][]string `json:"static_indicators,omitempty"`
}

// TimelineEvent is a normalized behavioral observation with explicit source trust and provenance.
type TimelineEvent struct {
	CaseID            string     `json:"case_id"`
	JobID             string     `json:"job_id"`
	ArtifactID        string     `json:"artifact_id"`
	VMID              string     `json:"vm_id"`
	EventID           string     `json:"event_id"`
	Timestamp         time.Time  `json:"timestamp"`
	CollectionTime    time.Time  `json:"collection_timestamp"`
	EventSource       string     `json:"event_source"`
	Category          string     `json:"category"`
	ProcessID         int        `json:"process_id,omitempty"`
	ParentProcessID   int        `json:"parent_process_id,omitempty"`
	ObjectRef         string     `json:"object_ref,omitempty"`
	Action            string     `json:"action"`
	Outcome           string     `json:"outcome"`
	EvidenceRef       string     `json:"evidence_ref,omitempty"`
	TrustLevel        TrustLevel `json:"trust_level"`
	SensorVersion     string     `json:"sensor_version"`
	AmbiguousOrdering bool       `json:"ambiguous_ordering,omitempty"`
}

// TelemetryTrustSummary tracks sensor integrity, drops, and visibility gaps.
type TelemetryTrustSummary struct {
	TotalEvents          int      `json:"total_events"`
	HostObservedCount    int      `json:"host_observed_count"`
	GuestObservedCount   int      `json:"guest_observed_count"`
	SimulatedCount       int      `json:"simulated_count"`
	DroppedEvents        int64    `json:"dropped_events"`
	GuestDisconnected    bool     `json:"guest_disconnected,omitempty"`
	TamperingIndicators  []string `json:"tampering_indicators,omitempty"`
	VisibilityDisclaimer string   `json:"visibility_disclaimer"`
}

// BehavioralFinding captures a normalized runtime observation without asserting a malware verdict.
type BehavioralFinding struct {
	FindingID               string        `json:"finding_id"`
	Category                string        `json:"category"`
	Status                  FindingStatus `json:"status"`
	EvidenceRefs            []string      `json:"evidence_refs"`
	Source                  string        `json:"source"`
	Interval                string        `json:"interval"`
	Confidence              string        `json:"confidence"`
	Interpretation          string        `json:"interpretation"`
	AlternativeExplanations []string      `json:"alternative_explanations,omitempty"`
	Limitations             []string      `json:"limitations,omitempty"`
}

// DetonationJob persists the full Stage 20 detonation lifecycle and provenance chain.
type DetonationJob struct {
	SchemaVersion      string                `json:"schema_version"`
	JobID              string                `json:"job_id"`
	CaseID             string                `json:"case_id"`
	ArtifactID         string                `json:"artifact_id"`
	OriginalArchiveID  string                `json:"original_archive_id,omitempty"`
	EvidenceID         string                `json:"evidence_id"`
	ExpectedSHA256     string                `json:"expected_sha256"`
	VMID               string                `json:"vm_id,omitempty"`
	NetworkID          string                `json:"network_id,omitempty"`
	IsolationVerified  bool                  `json:"isolation_verified"`
	State              State                 `json:"state"`
	Policy             ExecutionPolicy       `json:"policy"`
	StaticContext      *StaticContext        `json:"static_context,omitempty"`
	TelemetryTrust     TelemetryTrustSummary `json:"telemetry_trust"`
	TimelineEvidenceID string                `json:"timeline_evidence_id,omitempty"`
	FindingsEvidenceID string                `json:"findings_evidence_id,omitempty"`
	ManifestEvidenceID string                `json:"manifest_evidence_id,omitempty"`
	ShutdownReason     string                `json:"shutdown_reason,omitempty"`
	CleanupError       string                `json:"cleanup_error,omitempty"`
	Error              string                `json:"error,omitempty"`
	CleanedUp          bool                  `json:"cleaned_up"`
	CreatedAt          time.Time             `json:"created_at"`
	StartedAt          *time.Time            `json:"started_at,omitempty"`
	FinishedAt         *time.Time            `json:"finished_at,omitempty"`
	UpdatedAt          time.Time             `json:"updated_at"`
}

// DetonationManifest summarizes the completed detonation and links all Stage 20 derived artifacts.
type DetonationManifest struct {
	SchemaVersion      string                `json:"schema_version"`
	JobID              string                `json:"job_id"`
	CaseID             string                `json:"case_id"`
	ArtifactID         string                `json:"artifact_id"`
	OriginalArchiveID  string                `json:"original_archive_id,omitempty"`
	EvidenceID         string                `json:"evidence_id"`
	VMID               string                `json:"vm_id"`
	NetworkID          string                `json:"network_id"`
	IsolationVerified  bool                  `json:"isolation_verified"`
	State              State                 `json:"state"`
	PolicyVersion      string                `json:"policy_version"`
	GuestImageID       string                `json:"guest_image_id"`
	TelemetryTrust     TelemetryTrustSummary `json:"telemetry_trust"`
	TimelineCount      int                   `json:"timeline_count"`
	FindingsCount      int                   `json:"findings_count"`
	Findings           []BehavioralFinding   `json:"findings,omitempty"`
	TimelineEvidenceID string                `json:"timeline_evidence_id,omitempty"`
	FindingsEvidenceID string                `json:"findings_evidence_id,omitempty"`
	CreatedAt          time.Time             `json:"created_at"`
}

var (
	ErrInvalidPolicy       = errors.New("invalid detonation execution policy")
	ErrUnapprovedArtifact  = errors.New("artifact is not eligible for detonation")
	ErrIsolationUnverified = errors.New("required network isolation could not be verified")
	ErrDetonationFailed    = errors.New("detonation failed")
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
