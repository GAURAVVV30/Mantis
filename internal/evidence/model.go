package evidence

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/interfaces"
)

const (
	MetadataSchemaVersion = "mantis.stage3.evidence/v1"
	ManifestSchemaVersion = "mantis.stage3.manifest/v1"
	GenesisIntegrityRef   = "GENESIS"
)

// Class separates raw acquired artifacts from derived analysis artifacts.
type Class string

const (
	ClassRaw     Class = "raw"
	ClassDerived Class = "derived"
)

// ParseClass validates an evidence class string.
func ParseClass(raw string) (Class, error) {
	switch Class(strings.ToLower(strings.TrimSpace(raw))) {
	case ClassRaw:
		return ClassRaw, nil
	case ClassDerived:
		return ClassDerived, nil
	default:
		return "", fmt.Errorf("invalid evidence class %q (must be raw or derived)", raw)
	}
}

// State represents the Stage 3 lifecycle state of an evidence record.
type State string

const (
	StateAcquired  State = "acquired"
	StateVerified  State = "verified"
	StateFinalized State = "finalized"
	StateCorrupted State = "corrupted"
)

// VerificationStatus records the outcome of SHA-256 verification.
type VerificationStatus string

const (
	VerificationUnverified VerificationStatus = "unverified"
	VerificationVerified   VerificationStatus = "verified"
	VerificationMismatch   VerificationStatus = "mismatch"
	VerificationMissing    VerificationStatus = "missing"
)

// CustodyEventType identifies the forensic operation recorded in the custody log.
type CustodyEventType string

const (
	CustodyAcquired   CustodyEventType = "acquired"
	CustodyRegistered CustodyEventType = "registered"
	CustodyVerified   CustodyEventType = "verified"
	CustodyRetrieved  CustodyEventType = "retrieved"
	CustodyExported   CustodyEventType = "exported"
	CustodyFinalized  CustodyEventType = "finalized"
)

// Provenance captures origin and acquisition context for forensic evidence.
type Provenance struct {
	Source    string `json:"source"`
	Method    string `json:"method"`
	Actor     string `json:"actor"`
	OriginRef string `json:"origin_ref,omitempty"`
}

// Record represents a Stage 3 verifiable forensic evidence item.
type Record struct {
	SchemaVersion      string                `json:"schema_version"`
	ID                 interfaces.EvidenceID `json:"id"`
	CaseID             interfaces.CaseID     `json:"case_id"`
	Class              Class                 `json:"class"`
	Type               string                `json:"type"`
	OriginalFilename   string                `json:"original_filename"`
	StorageRef         string                `json:"storage_ref"`
	SHA256             string                `json:"sha256"`
	SizeBytes          int64                 `json:"size_bytes"`
	AcquiredAt         time.Time             `json:"acquired_at"`
	Source             string                `json:"source"`
	Provenance         Provenance            `json:"provenance"`
	State              State                 `json:"state"`
	VerificationStatus VerificationStatus    `json:"verification_status"`
	LastVerifiedAt     *time.Time            `json:"last_verified_at,omitempty"`
	ParentEvidenceID   interfaces.EvidenceID `json:"parent_evidence_id,omitempty"`
	RetentionUntil     *time.Time            `json:"retention_until,omitempty"`
	FinalizedAt        *time.Time            `json:"finalized_at,omitempty"`
	CreatedAt          time.Time             `json:"created_at"`
	UpdatedAt          time.Time             `json:"updated_at"`
}

// CustodyEvent represents one append-only hash-chained custody entry.
type CustodyEvent struct {
	EventID          string                `json:"event_id"`
	Sequence         uint64                `json:"sequence"`
	EvidenceID       interfaces.EvidenceID `json:"evidence_id"`
	CaseID           interfaces.CaseID     `json:"case_id"`
	EventType        CustodyEventType      `json:"event_type"`
	Timestamp        time.Time             `json:"timestamp"`
	Actor            string                `json:"actor"`
	Operation        string                `json:"operation"`
	PrevIntegrityRef string                `json:"prev_integrity_ref"`
	EventHash        string                `json:"event_hash"`
	Result           string                `json:"result"`
	Metadata         map[string]string     `json:"metadata,omitempty"`
}

// ManifestEntry summarizes one evidence item inside a case evidence manifest.
type ManifestEntry struct {
	EvidenceID         interfaces.EvidenceID `json:"evidence_id"`
	Class              Class                 `json:"class"`
	Type               string                `json:"type"`
	OriginalFilename   string                `json:"original_filename"`
	StorageRef         string                `json:"storage_ref"`
	SHA256             string                `json:"sha256"`
	SizeBytes          int64                 `json:"size_bytes"`
	AcquiredAt         time.Time             `json:"acquired_at"`
	Source             string                `json:"source"`
	State              State                 `json:"state"`
	VerificationStatus VerificationStatus    `json:"verification_status"`
	LiveVerified       bool                  `json:"live_verified"`
	ParentEvidenceID   interfaces.EvidenceID `json:"parent_evidence_id,omitempty"`
}

// Manifest summarizes all raw and derived evidence associated with a case.
type Manifest struct {
	SchemaVersion  string            `json:"schema_version"`
	GeneratedAt    time.Time         `json:"generated_at"`
	CaseID         interfaces.CaseID `json:"case_id"`
	TotalItems     int               `json:"total_items"`
	RawItems       int               `json:"raw_items"`
	DerivedItems   int               `json:"derived_items"`
	AllVerified    bool              `json:"all_verified"`
	Items          []ManifestEntry   `json:"items"`
	ManifestSHA256 string            `json:"manifest_sha256"`
}

// AcquireRequest provides parameters for acquiring evidence into the vault.
type AcquireRequest struct {
	ID               interfaces.EvidenceID
	CaseID           interfaces.CaseID
	Class            Class
	Type             string
	OriginalFilename string
	ExpectedSHA256   string
	AcquiredAt       time.Time
	Provenance       Provenance
	ParentEvidenceID interfaces.EvidenceID
}

// AcquireResult reports the stored evidence record and deduplication status.
type AcquireResult struct {
	Record                Record                `json:"record"`
	Duplicate             bool                  `json:"duplicate"`
	DuplicateOfEvidenceID interfaces.EvidenceID `json:"duplicate_of_evidence_id,omitempty"`
	BlobReused            bool                  `json:"blob_reused"`
}

// VerificationReport provides detailed integrity and custody verification output.
type VerificationReport struct {
	EvidenceID     interfaces.EvidenceID `json:"evidence_id"`
	CaseID         interfaces.CaseID     `json:"case_id"`
	ExpectedSHA256 string                `json:"expected_sha256"`
	ActualSHA256   string                `json:"actual_sha256,omitempty"`
	ExpectedSize   int64                 `json:"expected_size"`
	ActualSize     int64                 `json:"actual_size"`
	BlobValid      bool                  `json:"blob_valid"`
	CustodyValid   bool                  `json:"custody_valid"`
	CustodyEvents  int                   `json:"custody_events"`
	Status         VerificationStatus    `json:"status"`
	VerifiedAt     time.Time             `json:"verified_at"`
	Error          string                `json:"error,omitempty"`
}

// InspectResult bundles an evidence Record with its append-only custody history.
type InspectResult struct {
	Record       Record         `json:"record"`
	Custody      []CustodyEvent `json:"custody"`
	CustodyValid bool           `json:"custody_valid"`
}

// NewEvidenceID generates a collision-resistant EvidenceID.
func NewEvidenceID(now time.Time) (interfaces.EvidenceID, error) {
	return newPrefixedID("EVD", now)
}

// NewCustodyEventID generates a collision-resistant CustodyEvent ID.
func NewCustodyEventID(now time.Time) (string, error) {
	id, err := newPrefixedID("CUST", now)
	return string(id), err
}

func newPrefixedID(prefix string, now time.Time) (interfaces.EvidenceID, error) {
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", fmt.Errorf("generate random id bytes: %w", err)
	}
	return interfaces.EvidenceID(fmt.Sprintf("%s-%s-%s", prefix, now.UTC().Format("20060102"), hex.EncodeToString(rnd[:]))), nil
}

func validateIdentifier(id string) error {
	if id == "" || len(id) > 64 {
		return errors.New("identifier must be between 1 and 64 characters")
	}
	for _, r := range id {
		ok := (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_'
		if !ok {
			return fmt.Errorf("identifier %q contains disallowed character %q", id, r)
		}
	}
	return nil
}

func validateEvidenceType(t string) error {
	trimmed := strings.TrimSpace(t)
	if trimmed == "" || len(trimmed) > 64 {
		return errors.New("evidence type must be between 1 and 64 characters")
	}
	for _, r := range trimmed {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == ':'
		if !ok {
			return fmt.Errorf("evidence type %q contains disallowed character %q", t, r)
		}
	}
	return nil
}
