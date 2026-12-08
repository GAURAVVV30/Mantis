package telemetry

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

const MaxSerialLineBytes = 4096

// SerialHealthEvent represents an untrusted guest diagnostic message read from /dev/ttyS0.
type SerialHealthEvent struct {
	EventType      string    `json:"event_type"`
	Status         string    `json:"status"`
	GuestIdentity  string    `json:"guest_identity"`
	HostCaseID     string    `json:"host_case_id"`
	HostRunID      string    `json:"host_run_id"`
	HostVMID       string    `json:"host_vm_id"`
	SequenceNumber uint64    `json:"sequence_number"`
	HostReceivedAt time.Time `json:"host_received_at"`
	TrustNote      string    `json:"trust_note"`
}

// ParseSerialHealthLine validates a bounded serial console JSON line and binds it strictly
// to host-established case/run/VM context (never trusting guest_identity as authentication).
func ParseSerialHealthLine(line []byte, hostCaseID, hostRunID, hostVMID string, seq uint64) (SerialHealthEvent, error) {
	if len(line) == 0 || len(line) > MaxSerialLineBytes {
		return SerialHealthEvent{}, fmt.Errorf("SERIAL_SIZE_INVALID: %d bytes (max %d)", len(line), MaxSerialLineBytes)
	}
	if !utf8.Valid(line) {
		return SerialHealthEvent{}, fmt.Errorf("SERIAL_INVALID_UTF8")
	}
	var raw struct {
		EventType     string `json:"event_type"`
		Status        string `json:"status"`
		GuestIdentity string `json:"guest_identity"`
	}
	if err := json.Unmarshal(line, &raw); err != nil {
		return SerialHealthEvent{}, fmt.Errorf("SERIAL_MALFORMED_JSON: %w", err)
	}
	if strings.TrimSpace(raw.EventType) == "" || strings.TrimSpace(raw.Status) == "" {
		return SerialHealthEvent{}, fmt.Errorf("SERIAL_MISSING_FIELDS: event_type and status required")
	}
	return SerialHealthEvent{
		EventType:      strings.TrimSpace(raw.EventType),
		Status:         strings.TrimSpace(raw.Status),
		GuestIdentity:  strings.TrimSpace(raw.GuestIdentity),
		HostCaseID:     hostCaseID,
		HostRunID:      hostRunID,
		HostVMID:       hostVMID,
		SequenceNumber: seq,
		HostReceivedAt: time.Now().UTC(),
		TrustNote:      "untrusted_serial_diagnostic_only",
	}, nil
}
