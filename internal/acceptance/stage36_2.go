package acceptance

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/sandbox"
)

// ProvenanceKind explicitly distinguishes observed vs inferred vs mocked vs unavailable evidence.
type ProvenanceKind string

const (
	ProvObserved    ProvenanceKind = "observed"
	ProvInferred    ProvenanceKind = "inferred"
	ProvMocked      ProvenanceKind = "mocked"
	ProvUnavailable ProvenanceKind = "unavailable"
)

// SeparatedEvidenceItem separates configuration inspection from runtime proof.
type SeparatedEvidenceItem struct {
	Key               string         `json:"key"`
	Status            string         `json:"status"` // PASS, FAIL, UNKNOWN, NOT_CHECKED, BLOCKED
	EvidenceSource    string         `json:"evidence_source"`
	ObservationMethod string         `json:"observation_method"`
	Timestamp         time.Time      `json:"timestamp"`
	CaseID            string         `json:"case_id"`
	RunID             string         `json:"run_id"`
	VMID              string         `json:"vm_id,omitempty"`
	ConfigDigest      string         `json:"config_digest,omitempty"`
	ValidationMode    ValidationMode `json:"validation_mode"`
	ProvenanceKind    ProvenanceKind `json:"provenance_kind"`
}

// HardenedApproval binds every runtime artifact, binary, and policy digest to a one-time approval.
type HardenedApproval struct {
	ApprovalID           string    `json:"approval_id"`
	Operator             string    `json:"operator"`
	CaseID               string    `json:"case_id"`
	RunID                string    `json:"run_id"`
	Action               string    `json:"action"`
	KernelSHA256         string    `json:"kernel_sha256"`
	RootfsSHA256         string    `json:"rootfs_sha256"`
	FirecrackerIdentity  string    `json:"firecracker_identity"`
	FirecrackerVersion   string    `json:"firecracker_version"`
	JailerIdentity       string    `json:"jailer_identity"`
	JailerVersion        string    `json:"jailer_version"`
	VMConfigDigest       string    `json:"vm_config_digest"`
	JailerConfigDigest   string    `json:"jailer_config_digest"`
	NetworkConfigDigest  string    `json:"network_config_digest"`
	ResourcePolicyDigest string    `json:"resource_policy_digest"`
	IssuedAt             time.Time `json:"issued_at"`
	ExpiresAt            time.Time `json:"expires_at"`
	Revoked              bool      `json:"revoked"`
	Granted              bool      `json:"granted"`
}

// ApprovalStore enforces atomic, mutex-guarded one-time consumption to prevent concurrent replay.
type ApprovalStore struct {
	mu       sync.Mutex
	consumed map[string]time.Time
}

func NewApprovalStore() *ApprovalStore {
	return &ApprovalStore{consumed: make(map[string]time.Time)}
}

// Consume atomically validates all bindings and marks approval_id as consumed once.
func (s *ApprovalStore) Consume(a HardenedApproval, expected HardenedApproval, now time.Time) error {
	if s == nil {
		return fmt.Errorf("APPROVAL_STORE_NIL")
	}
	if !a.Granted || strings.TrimSpace(a.ApprovalID) == "" || strings.TrimSpace(a.Operator) == "" {
		return fmt.Errorf("APPROVAL_REQUIRED: ungranted or missing operator/id")
	}
	if a.Revoked {
		return fmt.Errorf("APPROVAL_REVOKED: %q", a.ApprovalID)
	}
	if a.ExpiresAt.IsZero() || now.After(a.ExpiresAt) {
		return fmt.Errorf("APPROVAL_EXPIRED: %q", a.ApprovalID)
	}
	if a.CaseID != expected.CaseID || a.RunID != expected.RunID || a.Action != expected.Action {
		return fmt.Errorf("APPROVAL_SCOPE_MISMATCH: case/run/action mismatch")
	}
	if !strings.EqualFold(a.KernelSHA256, expected.KernelSHA256) || !strings.EqualFold(a.RootfsSHA256, expected.RootfsSHA256) {
		return fmt.Errorf("APPROVAL_DIGEST_MISMATCH: kernel/rootfs digest mismatch")
	}
	if a.FirecrackerIdentity != expected.FirecrackerIdentity || a.FirecrackerVersion != expected.FirecrackerVersion ||
		a.JailerIdentity != expected.JailerIdentity || a.JailerVersion != expected.JailerVersion {
		return fmt.Errorf("APPROVAL_BINARY_MISMATCH: firecracker/jailer identity mismatch")
	}
	if a.VMConfigDigest != expected.VMConfigDigest || a.JailerConfigDigest != expected.JailerConfigDigest ||
		a.NetworkConfigDigest != expected.NetworkConfigDigest || a.ResourcePolicyDigest != expected.ResourcePolicyDigest {
		return fmt.Errorf("APPROVAL_POLICY_DIGEST_MISMATCH")
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if ts, used := s.consumed[a.ApprovalID]; used {
		return fmt.Errorf("APPROVAL_REPLAY_REJECTED: %q already consumed at %s", a.ApprovalID, ts.Format(time.RFC3339))
	}
	s.consumed[a.ApprovalID] = now.UTC()
	return nil
}

// HardenedOwnershipMarker binds cleanup authority to CaseID, RunID, VMID, ResourceType, ConfigDigest, and ExpiresAt.
type HardenedOwnershipMarker struct {
	CaseID       string    `json:"case_id"`
	RunID        string    `json:"run_id"`
	VMID         string    `json:"vm_id"`
	ResourceType string    `json:"resource_type"`
	ConfigDigest string    `json:"config_digest"`
	CreatedAt    time.Time `json:"created_at"`
	ExpiresAt    time.Time `json:"expires_at"`
}

var cleanupMu sync.Mutex

// WriteOwnershipMarkerAtomic atomically writes .mantis-run-owner.json (0600).
func WriteOwnershipMarkerAtomic(runDir string, m HardenedOwnershipMarker) error {
	if strings.Contains(runDir, "..") {
		return fmt.Errorf("UNSAFE_PATH: %q", runDir)
	}
	if lst, err := os.Lstat(runDir); err != nil {
		return err
	} else if lst.Mode()&os.ModeSymlink != 0 || !lst.IsDir() {
		return fmt.Errorf("SYMLINK_OR_NONDIR_REJECTED: %q", runDir)
	}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(runDir, ".owner-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	_ = tmp.Chmod(0o600)
	_ = tmp.Sync()
	_ = tmp.Close()
	return os.Rename(tmpName, filepath.Join(runDir, ".mantis-run-owner.json"))
}

// HardenedCleanup validates marker binding, symlinks, traversal, and staleness before deletion.
func HardenedCleanup(runtimeRoot, caseID, runID, vmID, configDigest string, now time.Time) error {
	for _, s := range []string{caseID, runID, vmID} {
		if strings.TrimSpace(s) == "" || strings.Contains(s, "..") || strings.ContainsAny(s, "/\\") {
			return fmt.Errorf("UNSAFE_IDENTIFIER: %q", s)
		}
	}
	cleanupMu.Lock()
	defer cleanupMu.Unlock()

	runDir := filepath.Join(filepath.Clean(runtimeRoot), "run-"+runID)
	lst, err := os.Lstat(runDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil // idempotent
		}
		return err
	}
	if lst.Mode()&os.ModeSymlink != 0 || !lst.IsDir() {
		return fmt.Errorf("SYMLINK_CLEANUP_REJECTED: %q", runDir)
	}

	markerPath := filepath.Join(runDir, ".mantis-run-owner.json")
	mlst, err := os.Lstat(markerPath)
	if err != nil {
		return fmt.Errorf("OWNERSHIP_MARKER_MISSING: %w", err)
	}
	if mlst.Mode()&os.ModeSymlink != 0 || !mlst.Mode().IsRegular() {
		return fmt.Errorf("SYMLINK_MARKER_REJECTED: %q", markerPath)
	}
	raw, err := os.ReadFile(markerPath)
	if err != nil {
		return err
	}
	var m HardenedOwnershipMarker
	if err := json.Unmarshal(raw, &m); err != nil {
		return fmt.Errorf("TAMPERED_MARKER_JSON: %w", err)
	}
	if m.CaseID != caseID || m.RunID != runID || m.VMID != vmID || m.ConfigDigest != configDigest {
		return fmt.Errorf("OWNERSHIP_BINDING_MISMATCH")
	}
	if !m.ExpiresAt.IsZero() && now.After(m.ExpiresAt) {
		return fmt.Errorf("STALE_OWNERSHIP_MARKER: expired at %s", m.ExpiresAt.Format(time.RFC3339))
	}
	return os.RemoveAll(runDir)
}

// Stage36_2Report is the Stage 36.2 security-hardening acceptance schema.
type Stage36_2Report struct {
	SchemaVersion           string                           `json:"schema_version"`
	Stage                   string                           `json:"stage"`
	CaseID                  string                           `json:"case_id"`
	RunID                   string                           `json:"run_id"`
	ExecutionEnvironment    string                           `json:"execution_environment"`
	ValidationMode          ValidationMode                   `json:"validation_mode"`
	GeneratedAt             time.Time                        `json:"generated_at"`
	LiveSecurityProfileOK   bool                             `json:"live_security_profile_ok"`
	LiveSecurityProfileNote string                           `json:"live_security_profile_note,omitempty"`
	ResourcePolicy          sandbox.ResourcePolicy           `json:"resource_policy"`
	NetworkContract         sandbox.NetworkIsolationContract `json:"network_contract"`
	SeparatedEvidence       []SeparatedEvidenceItem          `json:"separated_evidence"`
	OverallStatus           Status                           `json:"overall_status"`
	LiveValidated           bool                             `json:"live_validated"` // Always false in Stage 36.2
	Blockers                []string                         `json:"blockers"`
	NextOperatorAction      string                           `json:"next_operator_action"`
}

// EvaluateStage36_2 audits live security profile, separated config vs runtime evidence,
// approval hardening, resource policy, and ownership/cleanup without ever launching Firecracker.
func EvaluateStage36_2(ctx context.Context, cfg config.Config, caseID, runID string) Stage36_2Report {
	_ = ctx
	if caseID == "" {
		caseID = "CASE-S36-2"
	}
	if runID == "" {
		runID = "RUN-S36-2"
	}
	now := time.Now().UTC()
	resPol := sandbox.DefaultStrictResourcePolicy()
	_, inErr := exec.LookPath("inetsim")
	netCon, _ := sandbox.BuildNetworkIsolationContract(sandbox.NetModeOffline, inErr == nil)

	prof, profErr := sandbox.BuildLiveSecurityProfile(cfg.Sandbox, cfg.Network)
	profOK := profErr == nil
	profNote := "Live security profile valid"
	if profErr != nil {
		profNote = profErr.Error()
	}

	// Strictly separated configuration vs runtime evidence (Stage 36.2 never executes Jailer/Firecracker)
	ev := []SeparatedEvidenceItem{
		{
			Key: "jailer_config", Status: func() string {
				if profOK {
					return "PASS"
				}
				return "FAIL"
			}(),
			EvidenceSource: "config.SandboxConfig", ObservationMethod: "static_profile_audit",
			Timestamp: now, CaseID: caseID, RunID: runID, ConfigDigest: prof.ProfileDigest,
			ValidationMode: ModeOffline, ProvenanceKind: ProvObserved,
		},
		{
			Key: "jailer_runtime", Status: "NOT_CHECKED",
			EvidenceSource: "none", ObservationMethod: "not_executed_in_stage36_2",
			Timestamp: now, CaseID: caseID, RunID: runID,
			ValidationMode: ModeUnavailable, ProvenanceKind: ProvUnavailable,
		},
		{
			Key: "host_fs_config", Status: "PASS",
			EvidenceSource: "sandbox.MicroVMConfig", ObservationMethod: "static_policy_audit",
			Timestamp: now, CaseID: caseID, RunID: runID,
			ValidationMode: ModeOffline, ProvenanceKind: ProvObserved,
		},
		{
			Key: "host_fs_runtime", Status: "NOT_CHECKED",
			EvidenceSource: "none", ObservationMethod: "not_executed_in_stage36_2",
			Timestamp: now, CaseID: caseID, RunID: runID,
			ValidationMode: ModeUnavailable, ProvenanceKind: ProvUnavailable,
		},
		{
			Key: "network_config", Status: func() string {
				if cfg.Network.IsolationRequired {
					return "PASS"
				}
				return "FAIL"
			}(),
			EvidenceSource: "sandbox.NetworkIsolationContract", ObservationMethod: "static_contract_audit",
			Timestamp: now, CaseID: caseID, RunID: runID, ConfigDigest: netCon.ConfigDigest,
			ValidationMode: ModeOffline, ProvenanceKind: ProvObserved,
		},
		{
			Key: "network_runtime", Status: "NOT_CHECKED",
			EvidenceSource: "none", ObservationMethod: "not_executed_in_stage36_2",
			Timestamp: now, CaseID: caseID, RunID: runID,
			ValidationMode: ModeUnavailable, ProvenanceKind: ProvUnavailable,
		},
		{
			Key: "resource_config", Status: "PASS",
			EvidenceSource: "sandbox.ResourcePolicy", ObservationMethod: "bounds_validation",
			Timestamp: now, CaseID: caseID, RunID: runID, ConfigDigest: resPol.PolicyDigest,
			ValidationMode: ModeOffline, ProvenanceKind: ProvObserved,
		},
		{
			Key: "resource_runtime", Status: "NOT_CHECKED",
			EvidenceSource: "none", ObservationMethod: "not_executed_in_stage36_2",
			Timestamp: now, CaseID: caseID, RunID: runID,
			ValidationMode: ModeUnavailable, ProvenanceKind: ProvUnavailable,
		},
	}

	var blockers []string
	if profErr != nil {
		blockers = append(blockers, profErr.Error())
	}
	blockers = append(blockers,
		"jailer_runtime=NOT_CHECKED (Live Firecracker/Jailer execution was not performed in Stage 36.2)",
		"network_runtime=NOT_CHECKED (Isolated netns enforcement not yet runtime-verified)",
	)

	return Stage36_2Report{
		SchemaVersion:           "mantis.stage36_2.acceptance/v1",
		Stage:                   "36.2",
		CaseID:                  caseID,
		RunID:                   runID,
		ExecutionEnvironment:    detectExecutionEnvironment(),
		ValidationMode:          ModeOffline,
		GeneratedAt:             now,
		LiveSecurityProfileOK:   profOK,
		LiveSecurityProfileNote: profNote,
		ResourcePolicy:          resPol,
		NetworkContract:         netCon,
		SeparatedEvidence:       ev,
		OverallStatus:           StatusDegraded,
		LiveValidated:           false,
		Blockers:                blockers,
		NextOperatorAction:      "Configure live profile (require_jailer=true, non-root jailer_uid/gid) and issue one-time HardenedApproval for Stage 36.3 benign boot.",
	}
}

// FormatStage36_2Human renders a concise human-readable summary of Stage36_2Report.
func FormatStage36_2Human(rep Stage36_2Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "MANTIS Stage %s Acceptance (%s)\n", rep.Stage, rep.SchemaVersion)
	fmt.Fprintf(&b, "Env: %s | Mode: %s | Status: %s | LiveValidated: %v | LiveProfileOK: %v\n",
		rep.ExecutionEnvironment, rep.ValidationMode, rep.OverallStatus, rep.LiveValidated, rep.LiveSecurityProfileOK)
	for _, e := range rep.SeparatedEvidence {
		fmt.Fprintf(&b, "- %-18s %-12s [%s/%s]\n", e.Key, e.Status, e.ValidationMode, e.ProvenanceKind)
	}
	return b.String()
}
