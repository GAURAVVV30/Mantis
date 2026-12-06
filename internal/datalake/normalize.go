package datalake

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/detonation"
	"github.com/GAURAVVV30/Mantis/internal/kernelprofile"
	"github.com/GAURAVVV30/Mantis/internal/staticanalysis"
	"github.com/GAURAVVV30/Mantis/internal/telemetry"
)

const clockDriftThreshold = 5 * time.Minute

// RawSubmission wraps heterogeneous upstream telemetry for Layer A preservation and Layer B normalization.
type RawSubmission struct {
	CaseID              string            `json:"case_id"`
	AnalysisJobID       string            `json:"analysis_job_id"`
	ArtifactID          string            `json:"artifact_id,omitempty"`
	VMID                string            `json:"vm_id,omitempty"`
	KernelProfileID     string            `json:"kernel_profile_id,omitempty"`
	Source              string            `json:"source"`
	SourceClass         string            `json:"source_class"` // static, dynamic, kernel, network, host
	SourceEventID       string            `json:"source_event_id,omitempty"`
	SourceSchemaVersion string            `json:"source_schema_version,omitempty"`
	SensorID            string            `json:"sensor_id,omitempty"`
	SensorVersion       string            `json:"sensor_version,omitempty"`
	EventType           string            `json:"event_type"`
	EventCategory       string            `json:"event_category"`
	EventTimestamp      *time.Time        `json:"event_timestamp,omitempty"`
	CollectionTimestamp *time.Time        `json:"collection_timestamp,omitempty"`
	TrustLevel          TrustLevel        `json:"trust_level"`
	CorrelationID       string            `json:"correlation_id,omitempty"`
	EvidenceReference   string            `json:"evidence_reference,omitempty"`
	DeliverySequence    string            `json:"delivery_sequence,omitempty"` // differentiates legitimate repeated events
	Attributes          map[string]string `json:"attributes,omitempty"`
	SchemaVersion       string            `json:"schema_version,omitempty"`
}

// FromStaticReport adapts a Stage 19 staticanalysis.ArtifactReport into RawSubmissions.
func FromStaticReport(rep staticanalysis.ArtifactReport, evidenceRef string) []RawSubmission {
	ts := rep.AnalyzedAt
	subs := []RawSubmission{
		{
			CaseID:              rep.CaseID,
			AnalysisJobID:       rep.JobID,
			ArtifactID:          rep.ArtifactID,
			Source:              "stage19_static_pipeline",
			SourceClass:         "static",
			SourceEventID:       "static-" + rep.ArtifactID,
			SourceSchemaVersion: rep.SchemaVersion,
			SensorID:            "staticanalysis",
			SensorVersion:       rep.AnalyzerVersion,
			EventType:           "static_artifact_analyzed",
			EventCategory:       "static_analysis",
			EventTimestamp:      &ts,
			CollectionTimestamp: &ts,
			TrustLevel:          TrustDerived,
			EvidenceReference:   evidenceRef,
			Attributes: map[string]string{
				"detected_format": rep.Identity.DetectedFormat,
				"sha256":          rep.Hashes.SHA256,
				"status":          rep.Status,
			},
		},
	}
	for _, f := range rep.Findings {
		fts := f.Timestamp
		subs = append(subs, RawSubmission{
			CaseID:              f.CaseID,
			AnalysisJobID:       f.JobID,
			ArtifactID:          f.ArtifactID,
			Source:              "stage19_static_pipeline",
			SourceClass:         "static",
			SourceEventID:       f.FindingID,
			SourceSchemaVersion: rep.SchemaVersion,
			SensorID:            f.AnalyzerName,
			SensorVersion:       rep.AnalyzerVersion,
			EventType:           f.RuleID,
			EventCategory:       "static_finding",
			EventTimestamp:      &fts,
			CollectionTimestamp: &fts,
			TrustLevel:          TrustDerived,
			EvidenceReference:   evidenceRef,
			Attributes: map[string]string{
				"severity": f.Severity,
				"class":    string(f.EvidenceClass),
				"summary":  f.Description,
			},
		})
	}
	return subs
}

// FromDetonationTimeline adapts Stage 20 detonation.TimelineEvents into RawSubmissions.
func FromDetonationTimeline(events []detonation.TimelineEvent) []RawSubmission {
	subs := make([]RawSubmission, 0, len(events))
	for _, ev := range events {
		ts := ev.Timestamp
		cts := ev.CollectionTime
		srcClass := "dynamic"
		if ev.TrustLevel == detonation.TrustSimulated {
			srcClass = "network"
		} else if ev.TrustLevel == detonation.TrustHostObserved {
			srcClass = "host"
		}
		subs = append(subs, RawSubmission{
			CaseID:              ev.CaseID,
			AnalysisJobID:       ev.JobID,
			ArtifactID:          ev.ArtifactID,
			VMID:                ev.VMID,
			Source:              ev.EventSource,
			SourceClass:         srcClass,
			SourceEventID:       ev.EventID,
			SourceSchemaVersion: detonation.SchemaVersion,
			SensorID:            ev.EventSource,
			SensorVersion:       ev.SensorVersion,
			EventType:           ev.Action,
			EventCategory:       ev.Category,
			EventTimestamp:      &ts,
			CollectionTimestamp: &cts,
			TrustLevel:          TrustLevel(ev.TrustLevel),
			EvidenceReference:   ev.EvidenceRef,
			Attributes: map[string]string{
				"outcome":            ev.Outcome,
				"object_ref":         ev.ObjectRef,
				"ambiguous_ordering": fmt.Sprintf("%v", ev.AmbiguousOrdering),
			},
		})
	}
	return subs
}

// FromKernelTelemetry adapts Stage 21 kernelprofile.KernelTelemetryEvents into RawSubmissions.
func FromKernelTelemetry(events []kernelprofile.KernelTelemetryEvent) []RawSubmission {
	subs := make([]RawSubmission, 0, len(events))
	for _, ev := range events {
		ts := ev.Timestamp
		srcClass := "kernel"
		if ev.TrustLevel == kernelprofile.TrustHostObserved {
			srcClass = "host"
		}
		subs = append(subs, RawSubmission{
			CaseID:              ev.CaseID,
			AnalysisJobID:       ev.JobID,
			ArtifactID:          ev.ArtifactID,
			VMID:                ev.VMID,
			KernelProfileID:     ev.KernelProfileID,
			Source:              ev.Source,
			SourceClass:         srcClass,
			SourceEventID:       ev.EventID,
			SourceSchemaVersion: kernelprofile.SchemaVersion,
			SensorID:            ev.Source,
			SensorVersion:       ev.SensorVersion,
			EventType:           ev.Action,
			EventCategory:       ev.Category,
			EventTimestamp:      &ts,
			CollectionTimestamp: &ts,
			TrustLevel:          TrustLevel(ev.TrustLevel),
			EvidenceReference:   ev.EvidenceRef,
			Attributes: map[string]string{
				"outcome":           ev.Outcome,
				"object_ref":        ev.ObjectRef,
				"collection_status": ev.CollectionStatus,
			},
		})
	}
	return subs
}

// FromStage7Event adapts a Stage 7 telemetry.Event into a RawSubmission.
func FromStage7Event(ev telemetry.Event, evidenceRef string) RawSubmission {
	tl := TrustGuestAgentReported
	if ev.TrustLevel == telemetry.TrustHostObserved {
		tl = TrustHostObserved
	}
	ts := ev.HostReceiptTimestamp
	return RawSubmission{
		CaseID:              string(ev.CaseID),
		AnalysisJobID:       string(ev.ExecutionID),
		VMID:                ev.RuntimeID,
		Source:              ev.Source,
		SourceClass:         "host",
		SourceEventID:       ev.EventID,
		SourceSchemaVersion: ev.SchemaVersion,
		SensorID:            ev.Source,
		EventType:           ev.EventType,
		EventCategory:       string(ev.Category),
		EventTimestamp:      ev.SourceTimestamp,
		CollectionTimestamp: &ts,
		TrustLevel:          tl,
		EvidenceReference:   evidenceRef,
		Attributes:          ev.Metadata,
	}
}

// Deduplicator performs controlled, idempotent deduplication without dropping legitimate repeated events.
type Deduplicator struct {
	mu   sync.Mutex
	seen map[string]bool
}

// NewDeduplicator initializes a thread-safe Deduplicator.
func NewDeduplicator() *Deduplicator {
	return &Deduplicator{seen: make(map[string]bool)}
}

// Check evaluates whether a submission is a duplicate delivery.
// Uses (Source, SourceEventID) when SourceEventID is present.
// When SourceEventID is absent, uses DeliverySequence; if both are absent, preserves as legitimate repeated event.
func (d *Deduplicator) Check(sub RawSubmission) (isDup bool, decision string) {
	if strings.TrimSpace(sub.SourceEventID) != "" {
		key := "src:" + sub.Source + "|" + sub.SourceEventID
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.seen[key] {
			return true, "duplicate_suppressed"
		}
		d.seen[key] = true
		return false, "unique_source_event_id"
	}
	if strings.TrimSpace(sub.DeliverySequence) != "" {
		b, _ := json.Marshal(sub)
		sum := sha256.Sum256(b)
		key := "seq:" + sub.CaseID + "|" + sub.AnalysisJobID + "|" + sub.DeliverySequence + "|" + hex.EncodeToString(sum[:8])
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.seen[key] {
			return true, "duplicate_suppressed"
		}
		d.seen[key] = true
		return false, "unique_delivery_sequence"
	}
	// Do NOT deduplicate solely because two events share identical timestamps/payloads.
	return false, "repeated_legitimate_preserved"
}

// NormalizeSubmission transforms a RawSubmission into a CanonicalEvent while preserving original
// timestamps, trust classifications, and recording clock drift or late arrival.
func NormalizeSubmission(sub RawSubmission, rawRecordID string, ingestionTime time.Time, schemaVersion string) (CanonicalEvent, error) {
	if schemaVersion == "" {
		schemaVersion = CanonicalSchemaVersion
	}
	if sub.SchemaVersion != "" {
		schemaVersion = sub.SchemaVersion
	}
	evID := strings.TrimSpace(sub.SourceEventID)
	if evID == "" || hasUnsafeID(evID) {
		evID = newLakeID("ev", ingestionTime)
	}

	status := StatusNormalized
	if sub.EventTimestamp != nil {
		diff := ingestionTime.Sub(*sub.EventTimestamp)
		if diff < -clockDriftThreshold || diff > clockDriftThreshold {
			if diff < -clockDriftThreshold {
				status = StatusClockDriftDetected
			} else {
				status = StatusLateArriving
			}
		}
	} else {
		status = StatusOrderingAmbiguous
	}

	ev := CanonicalEvent{
		EventID:              evID,
		CaseID:               sub.CaseID,
		AnalysisJobID:        sub.AnalysisJobID,
		ArtifactID:           sub.ArtifactID,
		VMID:                 sub.VMID,
		KernelProfileID:      sub.KernelProfileID,
		EventType:            sub.EventType,
		EventCategory:        sub.EventCategory,
		EventTimestamp:       sub.EventTimestamp, // preserved untouched
		CollectionTimestamp:  sub.CollectionTimestamp,
		IngestionTimestamp:   ingestionTime.UTC(),
		Source:               sub.Source,
		SourceEventID:        sub.SourceEventID,
		SensorID:             sub.SensorID,
		SensorVersion:        sub.SensorVersion,
		TrustLevel:           sub.TrustLevel,
		SchemaVersion:        schemaVersion,
		NormalizationVersion: NormalizationVersion,
		CorrelationID:        sub.CorrelationID,
		EvidenceReference:    sub.EvidenceReference,
		RawRecordID:          rawRecordID,
		Attributes:           sub.Attributes,
		ProcessingStatus:     status,
	}
	if err := ValidateCanonicalEvent(ev); err != nil {
		return CanonicalEvent{}, err
	}
	return ev, nil
}
