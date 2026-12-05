package cases

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/interfaces"
	"github.com/GAURAVVV30/Mantis/internal/sample"
)

// State represents the Stage 2 forensic case lifecycle state.
type State string

const (
	StateRegistered State = "registered"
	StateDuplicate  State = "duplicate"
	StateQueued     State = "queued"
	StateArchived   State = "archived"
	StateFailed     State = "failed"

	ManifestSchemaVersion = "mantis.stage2.manifest/v1"
)

// ParseState validates and normalizes a case state string.
func ParseState(raw string) (State, error) {
	switch State(strings.ToLower(strings.TrimSpace(raw))) {
	case StateRegistered:
		return StateRegistered, nil
	case StateDuplicate:
		return StateDuplicate, nil
	case StateQueued:
		return StateQueued, nil
	case StateArchived:
		return StateArchived, nil
	case StateFailed:
		return StateFailed, nil
	default:
		return "", fmt.Errorf("unknown case state %q", raw)
	}
}

// ValidTransition reports whether transitioning a case from one state to another is allowed.
func ValidTransition(from, to State) bool {
	if from == to {
		return true
	}
	switch from {
	case StateRegistered, StateDuplicate:
		return to == StateQueued || to == StateArchived || to == StateFailed
	case StateQueued:
		return to == StateArchived || to == StateFailed
	case StateFailed:
		return to == StateArchived
	case StateArchived:
		return false
	default:
		return false
	}
}

// NewCaseID generates a globally unique, filesystem-safe forensic case identifier.
func NewCaseID(now time.Time) (interfaces.CaseID, error) {
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", fmt.Errorf("generate case random bytes: %w", err)
	}
	ts := now.UTC().Format("20060102")
	return interfaces.CaseID(fmt.Sprintf("CASE-%s-%s", ts, hex.EncodeToString(rnd[:]))), nil
}

// Manifest captures Stage 2 sample acquisition metadata at ingestion time.
type Manifest struct {
	SchemaVersion      string            `json:"schema_version"`
	CaseID             interfaces.CaseID `json:"case_id"`
	SampleSHA256       string            `json:"sample_sha256"`
	OriginalFilename   string            `json:"original_filename"`
	SizeBytes          int64             `json:"size_bytes"`
	DetectedType       string            `json:"detected_type"`
	DetectedMIME       string            `json:"detected_mime"`
	IsExecutableFormat bool              `json:"is_executable_format"`
	StoragePath        string            `json:"storage_path"`
	AcquiredAt         time.Time         `json:"acquired_at"`
	IngestionSource    string            `json:"ingestion_source"`
}

// Record holds persistent case metadata for an ingested sample.
type Record struct {
	ID                 interfaces.CaseID `json:"id"`
	State              State             `json:"state"`
	SampleSHA256       string            `json:"sample_sha256"`
	OriginalFilename   string            `json:"original_filename"`
	SizeBytes          int64             `json:"size_bytes"`
	DetectedType       string            `json:"detected_type"`
	DetectedMIME       string            `json:"detected_mime"`
	HeaderHex          string            `json:"header_hex,omitempty"`
	IsExecutableFormat bool              `json:"is_executable_format"`
	StoragePath        string            `json:"storage_path"`
	Duplicate          bool              `json:"duplicate"`
	DuplicateOfCaseID  interfaces.CaseID `json:"duplicate_of_case_id,omitempty"`
	Manifest           Manifest          `json:"manifest"`
	CreatedAt          time.Time         `json:"created_at"`
	UpdatedAt          time.Time         `json:"updated_at"`
}

// ToSampleMetadata converts a Record into the shared Stage 1 SampleMetadata contract.
func (r Record) ToSampleMetadata() interfaces.SampleMetadata {
	return interfaces.SampleMetadata{
		CaseID:    r.ID,
		SHA256:    interfaces.SampleHash(r.SampleSHA256),
		Filename:  r.OriginalFilename,
		SizeBytes: r.SizeBytes,
		MIMEType:  r.DetectedMIME,
		CreatedAt: r.CreatedAt,
	}
}

// RegisterRequest supplies validated sample details for case creation.
type RegisterRequest struct {
	OriginalFilename string
	StoredSample     sample.StoredSample
	IngestionSource  string
}
