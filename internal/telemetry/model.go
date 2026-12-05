package telemetry

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/GAURAVVV30/Mantis/internal/interfaces"
)

const (
	SchemaVersion        = "mantis.stage7.telemetry/v1"
	SummarySchemaVersion = "mantis.stage7.summary/v1"

	maxEventTypeLen    = 64
	maxMetadataEntries = 16
	maxMetadataKeyLen  = 48
	maxMetadataValLen  = 256
)

// TrustLevel distinguishes host-observed facts from untrusted guest-reported observations.
type TrustLevel string

const (
	TrustHostObserved   TrustLevel = "host_observed"
	TrustGuestUntrusted TrustLevel = "guest_untrusted"
)

// Category defines supported Stage 7 telemetry event categories.
type Category string

const (
	CategoryProcess     Category = "process"
	CategoryFile        Category = "file"
	CategoryNetwork     Category = "network"
	CategoryExecution   Category = "execution"
	CategoryPersistence Category = "persistence"
	CategoryPrivilege   Category = "privilege"
	CategoryRuntime     Category = "runtime"
	CategoryCollection  Category = "collection"
)

// ParseCategory validates a telemetry category string.
func ParseCategory(raw string) (Category, error) {
	switch Category(strings.ToLower(strings.TrimSpace(raw))) {
	case CategoryProcess:
		return CategoryProcess, nil
	case CategoryFile:
		return CategoryFile, nil
	case CategoryNetwork:
		return CategoryNetwork, nil
	case CategoryExecution:
		return CategoryExecution, nil
	case CategoryPersistence:
		return CategoryPersistence, nil
	case CategoryPrivilege:
		return CategoryPrivilege, nil
	case CategoryRuntime:
		return CategoryRuntime, nil
	case CategoryCollection:
		return CategoryCollection, nil
	default:
		return "", fmt.Errorf("unsupported telemetry category %q", raw)
	}
}

// Event represents one validated, bounded Stage 7 telemetry observation.
type Event struct {
	EventID              string                 `json:"event_id"`
	SchemaVersion        string                 `json:"schema_version"`
	CaseID               interfaces.CaseID      `json:"case_id"`
	ExecutionID          interfaces.ExecutionID `json:"execution_id"`
	RuntimeID            string                 `json:"runtime_id,omitempty"`
	Source               string                 `json:"source"`
	Category             Category               `json:"category"`
	EventType            string                 `json:"event_type"`
	SourceTimestamp      *time.Time             `json:"source_timestamp,omitempty"`
	HostReceiptTimestamp time.Time              `json:"host_receipt_timestamp"`
	GuestSequence        uint64                 `json:"guest_sequence,omitempty"`
	HostSequence         uint64                 `json:"host_sequence"`
	PID                  int                    `json:"pid,omitempty"`
	PPID                 int                    `json:"ppid,omitempty"`
	TrustLevel           TrustLevel             `json:"trust_level"`
	Metadata             map[string]string      `json:"metadata,omitempty"`
	CollectionStatus     string                 `json:"collection_status"`
	IntegrityRef         string                 `json:"integrity_ref,omitempty"`
}

// GuestFrame is the strictly scoped message schema accepted from the guest transport.
// Only message_type == "telemetry_event" is accepted; arbitrary commands are rejected.
type GuestFrame struct {
	AuthToken   string            `json:"auth_token"`
	MessageType string            `json:"message_type"`
	Category    string            `json:"category"`
	EventType   string            `json:"event_type"`
	Timestamp   *time.Time        `json:"timestamp,omitempty"`
	Sequence    uint64            `json:"sequence,omitempty"`
	PID         int               `json:"pid,omitempty"`
	PPID        int               `json:"ppid,omitempty"`
	Metadata    map[string]string `json:"metadata,omitempty"`
}

// LossSummary explicitly records dropped, rejected, and errored telemetry counts.
type LossSummary struct {
	DroppedBufferFull uint64 `json:"dropped_buffer_full"`
	DroppedRateLimit  uint64 `json:"dropped_rate_limit"`
	DroppedDiskLimit  uint64 `json:"dropped_disk_limit"`
	RejectedMalformed uint64 `json:"rejected_malformed"`
	RejectedOversized uint64 `json:"rejected_oversized"`
	RejectedAuth      uint64 `json:"rejected_auth"`
	SourceErrors      uint64 `json:"source_errors"`
	Complete          bool   `json:"complete"`
}

// TotalDroppedOrRejected returns the sum of all loss/rejection counters.
func (l LossSummary) TotalDroppedOrRejected() uint64 {
	return l.DroppedBufferFull + l.DroppedRateLimit + l.DroppedDiskLimit +
		l.RejectedMalformed + l.RejectedOversized + l.RejectedAuth + l.SourceErrors
}

// SessionStatus summarizes one execution-scoped telemetry collection session.
type SessionStatus struct {
	ExecutionID       interfaces.ExecutionID `json:"execution_id"`
	CaseID            interfaces.CaseID      `json:"case_id"`
	State             string                 `json:"state"` // active, stopped, failed
	SocketPath        string                 `json:"socket_path,omitempty"`
	StartedAt         time.Time              `json:"started_at"`
	StoppedAt         *time.Time             `json:"stopped_at,omitempty"`
	AcceptedEvents    uint64                 `json:"accepted_events"`
	BytesWritten      int64                  `json:"bytes_written"`
	Loss              LossSummary            `json:"loss"`
	RawEvidenceID     interfaces.EvidenceID  `json:"raw_evidence_id,omitempty"`
	SummaryEvidenceID interfaces.EvidenceID  `json:"summary_evidence_id,omitempty"`
	Error             string                 `json:"error,omitempty"`
}

// TelemetryStatus summarizes overall collector readiness and sessions.
type TelemetryStatus struct {
	Enabled        bool               `json:"enabled"`
	ActiveSessions int                `json:"active_sessions"`
	Sources        []SourceDescriptor `json:"sources"`
	Sessions       []SessionStatus    `json:"sessions"`
}

// SourceDescriptor documents one telemetry source, its mechanism, and its blind spots.
type SourceDescriptor struct {
	Name                string     `json:"name"`
	Enabled             bool       `json:"enabled"`
	TrustLevel          TrustLevel `json:"trust_level"`
	ObservedLocation    string     `json:"observed_location"`
	CollectionMechanism string     `json:"collection_mechanism"`
	PermissionsRequired string     `json:"permissions_required"`
	GuestTamperable     bool       `json:"guest_tamperable"`
	BlindSpots          string     `json:"blind_spots"`
}

// ValidateGuestFrame enforces strict schema, field length, and safe character bounds on guest input.
func ValidateGuestFrame(frame GuestFrame) (Category, map[string]string, error) {
	if strings.TrimSpace(frame.MessageType) != "telemetry_event" {
		return "", nil, fmt.Errorf("unsupported guest message_type %q", frame.MessageType)
	}
	cat, err := ParseCategory(frame.Category)
	if err != nil {
		return "", nil, err
	}
	evType := strings.TrimSpace(frame.EventType)
	if evType == "" || len(evType) > maxEventTypeLen || !isSafeToken(evType) {
		return "", nil, fmt.Errorf("invalid event_type %q", frame.EventType)
	}
	if frame.PID < 0 || frame.PPID < 0 {
		return "", nil, errors.New("pid and ppid must be non-negative")
	}
	if len(frame.Metadata) > maxMetadataEntries {
		return "", nil, fmt.Errorf("metadata exceeds %d entries", maxMetadataEntries)
	}

	cleanMeta := make(map[string]string, len(frame.Metadata))
	for k, v := range frame.Metadata {
		ck := strings.TrimSpace(k)
		if ck == "" || len(ck) > maxMetadataKeyLen || !isSafeToken(ck) {
			return "", nil, fmt.Errorf("invalid metadata key %q", k)
		}
		if len(v) > maxMetadataValLen {
			return "", nil, fmt.Errorf("metadata value for %q exceeds %d bytes", ck, maxMetadataValLen)
		}
		cleanMeta[ck] = sanitizePrintable(v)
	}
	return cat, cleanMeta, nil
}

func isSafeToken(s string) bool {
	for _, r := range s {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.' || r == ':'
		if !ok {
			return false
		}
	}
	return true
}

func sanitizePrintable(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == 0 || (unicode.IsControl(r) && r != '\t' && r != ' ') {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func newTelemetryEventID(now time.Time) (string, error) {
	var rnd [6]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", err
	}
	return fmt.Sprintf("TEL-%s-%s", now.UTC().Format("20060102"), hex.EncodeToString(rnd[:])), nil
}

func newAuthToken() (string, error) {
	var rnd [32]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(rnd[:]), nil
}
