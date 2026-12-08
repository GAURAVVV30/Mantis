package telemetry

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/GAURAVVV30/Mantis/internal/evidencegraph"
)

const (
	MaxGuestEnvelopeBytes = 64 * 1024
	MaxGuestEventsPerRun  = 1000
)

// GuestEventCategory enumerates supported Stage 35 guest telemetry categories.
type GuestEventCategory string

const (
	CatProcessLifecycle GuestEventCategory = "process_lifecycle"
	CatFileActivity     GuestEventCategory = "file_activity"
	CatNetworkActivity  GuestEventCategory = "network_activity"
	CatRuntimeStatus    GuestEventCategory = "guest_runtime_status"
	CatAgentHealth      GuestEventCategory = "agent_health"
	CatIntegrityEvent   GuestEventCategory = "integrity_event"
)

var supportedCategories = map[GuestEventCategory]bool{
	CatProcessLifecycle: true,
	CatFileActivity:     true,
	CatNetworkActivity:  true,
	CatRuntimeStatus:    true,
	CatAgentHealth:      true,
	CatIntegrityEvent:   true,
}

// GuestTelemetryEnvelope is the untrusted guest-to-host telemetry envelope validated before graph ingestion.
type GuestTelemetryEnvelope struct {
	EventID          string             `json:"event_id"`
	CaseID           string             `json:"case_id"`
	AnalysisRunID    string             `json:"analysis_run_id"`
	VMID             string             `json:"vm_id"`
	GuestIdentity    string             `json:"guest_identity"`
	SourceComponent  string             `json:"source_component"`
	EventType        GuestEventCategory `json:"event_type"`
	SequenceNumber   uint64             `json:"sequence_number"`
	GuestTimestamp   *time.Time         `json:"guest_timestamp,omitempty"` // nil if absent; never fabricated
	HostReceivedAt   time.Time          `json:"host_received_at"`
	HostVerifiedAt   time.Time          `json:"host_verified_at"`
	TimestampQuality string             `json:"timestamp_quality"` // guest_untrusted, host_received
	PayloadDigest    string             `json:"payload_digest"`
	Payload          map[string]string  `json:"payload"`
	Provenance       string             `json:"provenance"`
	ValidationState  string             `json:"validation_state"`
}

// TelemetryIngestor validates untrusted guest telemetry and ingests verified observations into evidencegraph.Graph.
type TelemetryIngestor struct {
	mu            sync.Mutex
	expectedCase  string
	expectedRun   string
	expectedVMID  string
	maxEvents     int
	ingestedCount int
	lastSeq       map[string]uint64
}

// NewTelemetryIngestor constructs a case/run/VM-scoped telemetry validator.
func NewTelemetryIngestor(caseID, runID, vmID string, maxEvents int) *TelemetryIngestor {
	if maxEvents <= 0 || maxEvents > MaxGuestEventsPerRun {
		maxEvents = MaxGuestEventsPerRun
	}
	return &TelemetryIngestor{
		expectedCase: caseID,
		expectedRun:  runID,
		expectedVMID: vmID,
		maxEvents:    maxEvents,
		lastSeq:      make(map[string]uint64),
	}
}

// ComputePayloadDigest deterministically computes SHA-256 over canonical payload JSON.
func ComputePayloadDigest(payload map[string]string) string {
	b, _ := json.Marshal(payload)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// IngestRaw validates a raw JSON guest frame, enforces sequence/replay/case/VM/digest bounds,
// adds host-side timestamps and provenance, and inserts nodes/edges into g.
func (t *TelemetryIngestor) IngestRaw(ctx context.Context, raw []byte, g *evidencegraph.Graph) (GuestTelemetryEnvelope, error) {
	if err := ctx.Err(); err != nil {
		return GuestTelemetryEnvelope{}, err
	}
	if len(raw) == 0 || len(raw) > MaxGuestEnvelopeBytes {
		return GuestTelemetryEnvelope{}, fmt.Errorf("INVALID_FRAME_SIZE: %d bytes (max %d)", len(raw), MaxGuestEnvelopeBytes)
	}
	if !utf8.Valid(raw) {
		return GuestTelemetryEnvelope{}, fmt.Errorf("INVALID_UTF8_FRAME")
	}

	var env GuestTelemetryEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return GuestTelemetryEnvelope{}, fmt.Errorf("MALFORMED_TELEMETRY_JSON: %w", err)
	}
	if strings.TrimSpace(env.EventID) == "" || strings.TrimSpace(env.SourceComponent) == "" {
		return GuestTelemetryEnvelope{}, fmt.Errorf("MISSING_TELEMETRY_IDENTITY")
	}
	if !supportedCategories[env.EventType] {
		return GuestTelemetryEnvelope{}, fmt.Errorf("UNSUPPORTED_EVENT_TYPE: %q", env.EventType)
	}
	if env.CaseID != t.expectedCase {
		return GuestTelemetryEnvelope{}, fmt.Errorf("CROSS_CASE_TELEMETRY_REJECTED: got %q want %q", env.CaseID, t.expectedCase)
	}
	if env.AnalysisRunID != t.expectedRun {
		return GuestTelemetryEnvelope{}, fmt.Errorf("CROSS_RUN_TELEMETRY_REJECTED: got %q want %q", env.AnalysisRunID, t.expectedRun)
	}
	if env.VMID != t.expectedVMID {
		return GuestTelemetryEnvelope{}, fmt.Errorf("CROSS_VM_TELEMETRY_REJECTED: got %q want %q", env.VMID, t.expectedVMID)
	}

	// Verify payload digest independently on host (never trust guest digest alone)
	actualDigest := ComputePayloadDigest(env.Payload)
	if env.PayloadDigest != "" && !strings.EqualFold(env.PayloadDigest, actualDigest) {
		return GuestTelemetryEnvelope{}, fmt.Errorf("PAYLOAD_DIGEST_MISMATCH: expected %s got %s", env.PayloadDigest, actualDigest)
	}
	env.PayloadDigest = actualDigest

	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ingestedCount >= t.maxEvents {
		return GuestTelemetryEnvelope{}, fmt.Errorf("RESOURCE_EXHAUSTED: telemetry event budget %d exceeded", t.maxEvents)
	}
	if env.SequenceNumber == 0 {
		return GuestTelemetryEnvelope{}, fmt.Errorf("INVALID_SEQUENCE_NUMBER: must be >= 1")
	}
	seqKey := env.VMID + "|" + env.SourceComponent
	if prev, ok := t.lastSeq[seqKey]; ok && env.SequenceNumber <= prev {
		return GuestTelemetryEnvelope{}, fmt.Errorf("REPLAY_OR_OUT_OF_ORDER: seq %d <= last %d", env.SequenceNumber, prev)
	}
	t.lastSeq[seqKey] = env.SequenceNumber
	t.ingestedCount++

	now := time.Now().UTC()
	env.HostReceivedAt = now
	env.HostVerifiedAt = now
	if env.GuestTimestamp != nil {
		env.TimestampQuality = "guest_untrusted"
	} else {
		env.TimestampQuality = "host_received"
	}
	env.ValidationState = "HOST_VERIFIED"

	if g != nil {
		nt := evidencegraph.NodeTelemetryEvent
		switch env.EventType {
		case CatProcessLifecycle:
			nt = evidencegraph.NodeProcess
		case CatFileActivity:
			nt = evidencegraph.NodeFile
		case CatNetworkActivity:
			nt = evidencegraph.NodeNetworkArtifact
		}
		attrs := make(map[string]string, len(env.Payload)+2)
		for k, v := range env.Payload {
			attrs[k] = v
		}
		attrs["vm_id"] = env.VMID
		attrs["payload_digest"] = env.PayloadDigest

		nodeID := "tel-" + env.EventID
		if err := g.AddNode(evidencegraph.GraphNode{
			NodeID:             nodeID,
			CaseID:             t.expectedCase,
			AnalysisRunID:      t.expectedRun,
			NodeType:           nt,
			SourceType:         "guest_telemetry",
			SourceID:           "vm:" + env.VMID + ":" + env.SourceComponent,
			SourceTimestamp:    env.GuestTimestamp,
			IngestionTimestamp: now,
			EvidenceClass:      "raw",
			TrustClass:         "untrusted_guest_telemetry",
			ValidationStatus:   env.ValidationState,
			DataOrigin:         "firecracker_guest",
			Attributes:         attrs,
		}); err != nil {
			return GuestTelemetryEnvelope{}, err
		}
	}
	return env, nil
}
