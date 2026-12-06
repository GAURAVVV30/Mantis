package guestextract

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	// SchemaVersion identifies Stage 18 guest extraction manifests and job states.
	SchemaVersion = "mantis.stage18.guest-extract/v1"
	// ParserVersion identifies the bounded pure-Go guest archive parser.
	ParserVersion = "mantis-guest-archive/1.0"
	// PolicyVersion identifies the extraction resource & safety policy schema.
	PolicyVersion = "mantis.stage18.policy/v1"
)

// State represents the Stage 18 guest-side archive processing lifecycle.
type State string

const (
	StateReceived       State = "RECEIVED"
	StateIntegrityCheck State = "INTEGRITY_CHECK"
	StateInspecting     State = "INSPECTING"
	StateExtracting     State = "EXTRACTING"
	StateComplete       State = "COMPLETE"
	StatePartial        State = "PARTIAL"
	StateRejected       State = "REJECTED"
	StateFailed         State = "FAILED"
	StateCancelled      State = "CANCELLED"
	StateCleanupPending State = "CLEANUP_PENDING"
	StateCleaned        State = "CLEANED"
)

// ValidTransition enforces legal Stage 18 guest processing state transitions.
func ValidTransition(from, to State) bool {
	if from == to {
		return false
	}
	switch from {
	case StateReceived:
		return to == StateIntegrityCheck || to == StateRejected || to == StateCancelled
	case StateIntegrityCheck:
		return to == StateInspecting || to == StateRejected || to == StateFailed || to == StateCancelled
	case StateInspecting:
		return to == StateExtracting || to == StateRejected || to == StateFailed || to == StateCancelled
	case StateExtracting:
		return to == StateComplete || to == StatePartial || to == StateRejected || to == StateFailed || to == StateCancelled
	case StateComplete, StatePartial, StateRejected, StateFailed, StateCancelled:
		return to == StateCleanupPending
	case StateCleanupPending:
		return to == StateCleaned || to == StateFailed
	default:
		return false
	}
}

// EntryStatus classifies the outcome of processing an individual archive entry.
type EntryStatus string

const (
	EntryExtracted   EntryStatus = "extracted"
	EntryRejected    EntryStatus = "rejected"
	EntrySkipped     EntryStatus = "skipped"
	EntryUnsupported EntryStatus = "unsupported"
	EntryPartial     EntryStatus = "partial"
	EntryFailed      EntryStatus = "failed"
)

// ExtractionPolicy defines hard streaming and structural limits enforced inside the guest.
type ExtractionPolicy struct {
	AllowedFormats         []string      `json:"allowed_formats"`
	MaxCompressedBytes     int64         `json:"max_compressed_bytes"`
	MaxTotalExtractedBytes int64         `json:"max_total_extracted_bytes"`
	MaxEntryBytes          int64         `json:"max_entry_bytes"`
	MaxEntries             int           `json:"max_entries"`
	MaxDirectoryDepth      int           `json:"max_directory_depth"`
	MaxNestedDepth         int           `json:"max_nested_depth"`
	MaxNestedArchives      int           `json:"max_nested_archives"`
	Timeout                time.Duration `json:"timeout"`
}

// ManifestEntry records provenance and safety status for one archive entry.
type ManifestEntry struct {
	ParentArtifactID  string      `json:"parent_artifact_id"`
	DerivedArtifactID string      `json:"derived_artifact_id"`
	GuestRelativePath string      `json:"guest_relative_path"`
	EntryType         string      `json:"entry_type"`
	DeclaredSize      int64       `json:"declared_size,omitempty"`
	ActualSize        int64       `json:"actual_size"`
	SHA256            string      `json:"sha256,omitempty"`
	Status            EntryStatus `json:"status"`
	RejectionReason   string      `json:"rejection_reason,omitempty"`
	NestedDepth       int         `json:"nested_depth"`
	IsNestedArchive   bool        `json:"is_nested_archive,omitempty"`
	NestedFormat      string      `json:"nested_format,omitempty"`
	Timestamp         time.Time   `json:"timestamp"`
	ParserVersion     string      `json:"parser_version"`
	PolicyVersion     string      `json:"policy_version"`
}

// ExtractionManifest records complete provenance for a guest-side archive extraction job.
type ExtractionManifest struct {
	SchemaVersion       string          `json:"schema_version"`
	ManifestID          string          `json:"manifest_id"`
	CaseID              string          `json:"case_id"`
	JobID               string          `json:"job_id"`
	RootArtifactID      string          `json:"root_artifact_id"`
	RootSHA256          string          `json:"root_sha256"`
	RootFormat          string          `json:"root_format"`
	State               State           `json:"state"`
	TotalEntries        int             `json:"total_entries"`
	ExtractedCount      int             `json:"extracted_count"`
	RejectedCount       int             `json:"rejected_count"`
	NestedArchivesFound int             `json:"nested_archives_found"`
	TotalExtractedBytes int64           `json:"total_extracted_bytes"`
	LimitViolated       string          `json:"limit_violated,omitempty"`
	Entries             []ManifestEntry `json:"entries"`
	ParserVersion       string          `json:"parser_version"`
	PolicyVersion       string          `json:"policy_version"`
	CreatedAt           time.Time       `json:"created_at"`
}

// JobStatus tracks persisted guest processing state and cleanup status.
type JobStatus struct {
	SchemaVersion string    `json:"schema_version"`
	JobID         string    `json:"job_id"`
	CaseID        string    `json:"case_id"`
	ArtifactID    string    `json:"artifact_id"`
	ExpectedSHA   string    `json:"expected_sha256"`
	State         State     `json:"state"`
	ManifestID    string    `json:"manifest_id,omitempty"`
	WorkspaceDir  string    `json:"-"`
	CleanedUp     bool      `json:"cleaned_up"`
	Error         string    `json:"error,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// AuditEvent captures structured, log-injection-safe guest extraction telemetry.
type AuditEvent struct {
	EventID       string    `json:"event_id"`
	CorrelationID string    `json:"correlation_id"`
	CaseID        string    `json:"case_id"`
	JobID         string    `json:"job_id"`
	ArtifactID    string    `json:"artifact_id"`
	EventType     string    `json:"event_type"`
	Detail        string    `json:"detail,omitempty"`
	Timestamp     time.Time `json:"timestamp"`
}

var (
	ErrIntegrityMismatch   = errors.New("guest artifact integrity verification failed")
	ErrUnsupportedFormat   = errors.New("unsupported archive format")
	ErrResourceLimit       = errors.New("guest extraction resource limit exceeded")
	ErrInvalidWorkspace    = errors.New("invalid or unsafe guest workspace path")
	ErrUnauthorizedRequest = errors.New("unauthorized guest processing request")
)

// DeterministicDerivedID generates a stable derived artifact ID from parent ID, path, and SHA-256.
func DeterministicDerivedID(parentID, relPath, sha256Hex string) string {
	h := sha256.Sum256([]byte(parentID + "\x00" + relPath + "\x00" + sha256Hex))
	return "DART-" + hex.EncodeToString(h[:8])
}

// SanitizeLogField neutralizes control characters (newlines/tabs/NUL) from archive-controlled strings.
func SanitizeLogField(s string) string {
	r := strings.NewReplacer("\r", "\\r", "\n", "\\n", "\t", "\\t", "\x00", "")
	out := r.Replace(s)
	if len(out) > 256 {
		return out[:256] + "..."
	}
	return out
}

func formatAllowed(format string, allowed []string) bool {
	if len(allowed) == 0 {
		return format == "zip" || format == "tar" || format == "gzip"
	}
	for _, a := range allowed {
		if strings.EqualFold(strings.TrimSpace(a), format) {
			return true
		}
	}
	return false
}

func errMsg(err error) string {
	if err == nil {
		return ""
	}
	return fmt.Sprintf("%v", err)
}
