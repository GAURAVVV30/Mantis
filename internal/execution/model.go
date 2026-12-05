package execution

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/interfaces"
)

// State represents the Stage 6 detonation lifecycle state.
type State string

const (
	StateCreated        State = "CREATED"
	StateValidating     State = "VALIDATING"
	StatePreparing      State = "PREPARING"
	StateIsolationCheck State = "ISOLATION_CHECK"
	StateReady          State = "READY"
	StateRunning        State = "RUNNING"
	StateStopping       State = "STOPPING"
	StateCollecting     State = "COLLECTING"
	StateCleaning       State = "CLEANING"
	StateCompleted      State = "COMPLETED"
	StateFailed         State = "FAILED"
	StateCancelled      State = "CANCELLED"
	StateTimedOut       State = "TIMED_OUT"
)

// IsTerminal reports whether s is a terminal execution state.
func IsTerminal(s State) bool {
	switch s {
	case StateCompleted, StateFailed, StateCancelled, StateTimedOut:
		return true
	default:
		return false
	}
}

// ValidTransition enforces the Stage 6 lifecycle state machine.
func ValidTransition(from, to State) bool {
	if IsTerminal(from) {
		return false
	}
	switch from {
	case StateCreated:
		return to == StateValidating || to == StateFailed || to == StateCancelled
	case StateValidating:
		return to == StatePreparing || to == StateFailed || to == StateCancelled
	case StatePreparing:
		return to == StateIsolationCheck || to == StateCleaning || to == StateFailed || to == StateCancelled
	case StateIsolationCheck:
		return to == StateReady || to == StateCleaning || to == StateFailed || to == StateCancelled
	case StateReady:
		return to == StateRunning || to == StateCleaning || to == StateFailed || to == StateCancelled
	case StateRunning:
		return to == StateStopping || to == StateCleaning || to == StateFailed || to == StateCancelled || to == StateTimedOut
	case StateStopping:
		return to == StateCollecting || to == StateCleaning || to == StateFailed
	case StateCollecting:
		return to == StateCleaning || to == StateFailed
	case StateCleaning:
		return to == StateCompleted || to == StateFailed || to == StateCancelled || to == StateTimedOut
	default:
		return false
	}
}

// StateTransition records an immutable state transition with UTC timestamp.
type StateTransition struct {
	From      State     `json:"from"`
	To        State     `json:"to"`
	Timestamp time.Time `json:"timestamp"`
	Reason    string    `json:"reason,omitempty"`
}

// StagedArtifact records integrity-verified sample staging metadata.
type StagedArtifact struct {
	SourceEvidenceID interfaces.EvidenceID `json:"source_evidence_id"`
	SourceSHA256     string                `json:"source_sha256"`
	StagedPath       string                `json:"staged_path"`
	StagedSHA256     string                `json:"staged_sha256"`
	SizeBytes        int64                 `json:"size_bytes"`
	StagedAt         time.Time             `json:"staged_at"`
}

// AuditEvent captures one lifecycle or security-relevant execution event.
type AuditEvent struct {
	EventID      string                 `json:"event_id"`
	Sequence     uint64                 `json:"sequence"`
	ExecutionID  interfaces.ExecutionID `json:"execution_id"`
	CaseID       interfaces.CaseID      `json:"case_id"`
	EvidenceID   interfaces.EvidenceID  `json:"evidence_id,omitempty"`
	RuntimeID    string                 `json:"runtime_id,omitempty"`
	EventType    string                 `json:"event_type"`
	Timestamp    time.Time              `json:"timestamp"`
	Actor        string                 `json:"actor"`
	Result       string                 `json:"result"`
	IntegrityRef string                 `json:"integrity_ref,omitempty"`
	Detail       string                 `json:"detail,omitempty"`
}

// Job holds persisted state and provenance for a Stage 6 execution session.
type Job struct {
	ExecutionID          interfaces.ExecutionID  `json:"execution_id"`
	CaseID               interfaces.CaseID       `json:"case_id"`
	SourceEvidenceID     interfaces.EvidenceID   `json:"source_evidence_id"`
	SourceSHA256         string                  `json:"source_sha256"`
	RuntimeID            string                  `json:"runtime_id"`
	NetworkID            string                  `json:"network_id"`
	State                State                   `json:"state"`
	Transitions          []StateTransition       `json:"transitions"`
	StagedArtifact       *StagedArtifact         `json:"staged_artifact,omitempty"`
	CollectedEvidenceIDs []interfaces.EvidenceID `json:"collected_evidence_ids,omitempty"`
	VCPUs                int                     `json:"vcpus"`
	MemoryMB             int                     `json:"memory_mb"`
	Timeout              time.Duration           `json:"timeout"`
	Error                string                  `json:"error,omitempty"`
	CleanupError         string                  `json:"cleanup_error,omitempty"`
	CreatedAt            time.Time               `json:"created_at"`
	StartedAt            *time.Time              `json:"started_at,omitempty"`
	FinishedAt           *time.Time              `json:"finished_at,omitempty"`
	UpdatedAt            time.Time               `json:"updated_at"`
}

// Request describes a bounded controlled execution request.
type Request struct {
	CaseID     interfaces.CaseID
	EvidenceID interfaces.EvidenceID
	VCPUs      int
	MemoryMB   int
	Timeout    time.Duration
	Actor      string
}

// NewExecutionID generates a unique, filesystem-safe ExecutionID (<= 26 chars).
func NewExecutionID(now time.Time) (interfaces.ExecutionID, error) {
	var rnd [6]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", fmt.Errorf("generate execution id: %w", err)
	}
	return interfaces.ExecutionID(fmt.Sprintf("exec-%s-%s", now.UTC().Format("20060102"), hex.EncodeToString(rnd[:]))), nil
}

func newAuditEventID(now time.Time) (string, error) {
	var rnd [6]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", fmt.Errorf("generate audit event id: %w", err)
	}
	return fmt.Sprintf("EAUD-%s-%s", now.UTC().Format("20060102"), hex.EncodeToString(rnd[:])), nil
}

func validateExecutionID(id interfaces.ExecutionID) error {
	s := string(id)
	if s == "" || len(s) > 48 {
		return errors.New("execution_id must be between 1 and 48 characters")
	}
	for _, r := range s {
		ok := (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_'
		if !ok {
			return fmt.Errorf("execution_id %q contains disallowed character %q", s, r)
		}
	}
	return nil
}
