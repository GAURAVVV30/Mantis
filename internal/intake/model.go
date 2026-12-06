package intake

import (
	"errors"
	"time"
)

const (
	// SchemaVersion identifies Stage 17 intake artifact and transfer records.
	SchemaVersion = "mantis.stage17.intake/v1"
)

// State represents the persisted Stage 17 archive intake and guest transfer lifecycle.
type State string

const (
	StateReceiving        State = "RECEIVING"
	StateReceived         State = "RECEIVED"
	StateValidating       State = "VALIDATING"
	StateValidated        State = "VALIDATED"
	StateRejected         State = "REJECTED"
	StateTransferPending  State = "TRANSFER_PENDING"
	StateTransferring     State = "TRANSFERRING"
	StateTransferVerified State = "TRANSFER_VERIFIED"
	StateTransferFailed   State = "TRANSFER_FAILED"
	StateCancelled        State = "CANCELLED"
)

// ValidTransition enforces legal Stage 17 artifact/transfer state transitions.
func ValidTransition(from, to State) bool {
	if from == to {
		return false
	}
	switch from {
	case StateReceiving:
		return to == StateReceived || to == StateRejected || to == StateCancelled
	case StateReceived:
		return to == StateValidating || to == StateRejected || to == StateCancelled
	case StateValidating:
		return to == StateValidated || to == StateRejected || to == StateCancelled
	case StateValidated:
		return to == StateTransferPending || to == StateCancelled
	case StateTransferPending:
		return to == StateTransferring || to == StateTransferFailed || to == StateCancelled
	case StateTransferring:
		return to == StateTransferVerified || to == StateTransferFailed || to == StateCancelled
	case StateTransferFailed:
		return to == StateTransferPending || to == StateCancelled
	default:
		return false
	}
}

// ArchiveValidationMetadata captures bounded, metadata-only inspection results without host extraction.
type ArchiveValidationMetadata struct {
	Format                   string   `json:"format"`
	Valid                    bool     `json:"valid"`
	Encrypted                bool     `json:"encrypted"`
	EntryCount               int      `json:"entry_count"`
	DeclaredUncompressedSize int64    `json:"declared_uncompressed_bytes"`
	NestedArchiveIndicators  []string `json:"nested_archive_indicators,omitempty"`
	TraversalIndicators      []string `json:"traversal_indicators,omitempty"`
	Warnings                 []string `json:"warnings,omitempty"`
	RejectionReason          string   `json:"rejection_reason,omitempty"`
	Note                     string   `json:"note"`
}

// ArtifactRecord persists server-controlled metadata and provenance for an uploaded archive.
// Host storage paths are omitted from JSON responses to ordinary API clients.
type ArtifactRecord struct {
	SchemaVersion     string                     `json:"schema_version"`
	ArtifactID        string                     `json:"artifact_id"`
	CaseID            string                     `json:"case_id"`
	EvidenceID        string                     `json:"evidence_id,omitempty"`
	SHA256            string                     `json:"sha256"`
	SizeBytes         int64                      `json:"size_bytes"`
	SanitizedFilename string                     `json:"sanitized_filename"`
	Analyst           string                     `json:"analyst"`
	State             State                      `json:"state"`
	Archive           *ArchiveValidationMetadata `json:"archive,omitempty"`
	Duplicate         bool                       `json:"duplicate,omitempty"`
	Error             string                     `json:"error,omitempty"`
	CreatedAt         time.Time                  `json:"created_at"`
	UpdatedAt         time.Time                  `json:"updated_at"`
	storagePath       string
}

// TransferRecord tracks an authorized, chunked, integrity-verified host-to-guest archive transfer.
type TransferRecord struct {
	SchemaVersion string    `json:"schema_version"`
	TransferID    string    `json:"transfer_id"`
	CaseID        string    `json:"case_id"`
	ArtifactID    string    `json:"artifact_id"`
	ExecutionID   string    `json:"execution_id"`
	EvidenceID    string    `json:"evidence_id"`
	ExpectedSHA   string    `json:"expected_sha256"`
	VerifiedSHA   string    `json:"verified_sha256,omitempty"`
	BytesTotal    int64     `json:"bytes_total"`
	BytesSent     int64     `json:"bytes_sent"`
	Attempts      int       `json:"attempts"`
	State         State     `json:"state"`
	GuestRef      string    `json:"guest_ref,omitempty"`
	Error         string    `json:"error,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// AuditEvent records security-relevant Stage 17 intake and transfer events without leaking sample bytes or host paths.
type AuditEvent struct {
	EventID     string    `json:"event_id"`
	EventType   string    `json:"event_type"`
	CaseID      string    `json:"case_id"`
	ArtifactID  string    `json:"artifact_id,omitempty"`
	TransferID  string    `json:"transfer_id,omitempty"`
	ExecutionID string    `json:"execution_id,omitempty"`
	Actor       string    `json:"actor"`
	Status      string    `json:"status"`
	Detail      string    `json:"detail,omitempty"`
	Timestamp   time.Time `json:"timestamp"`
}

var (
	ErrUnsupportedArchive = errors.New("unsupported or disallowed archive format")
	ErrInvalidArchive     = errors.New("malformed or invalid archive")
	ErrEncryptedArchive   = errors.New("encrypted archives are disallowed by policy")
	ErrInvalidTransition  = errors.New("invalid intake/transfer state transition")
)
