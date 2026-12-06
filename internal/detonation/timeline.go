package detonation

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"
)

// BuildTimelineAndFindings normalizes guest, host, and simulated network observations into an
// ordered timeline, computes TelemetryTrustSummary, and derives cautious BehavioralFindings.
func BuildTimelineAndFindings(
	job *DetonationJob,
	launchRes GuestLaunchResult,
	now time.Time,
) ([]TimelineEvent, TelemetryTrustSummary, []BehavioralFinding) {
	trust := TelemetryTrustSummary{
		DroppedEvents:        launchRes.DroppedEvents,
		GuestDisconnected:    launchRes.GuestDisconnected,
		TamperingIndicators:  append([]string{}, launchRes.TamperingIndicators...),
		VisibilityDisclaimer: "Guest-observed telemetry may be incomplete or tampered if guest kernel is compromised; missing events do not imply absence of behavior.",
	}

	events := make([]TimelineEvent, 0, len(launchRes.Observations)+2)

	// Host-observed lifecycle anchor
	events = append(events, TimelineEvent{
		CaseID:         job.CaseID,
		JobID:          job.JobID,
		ArtifactID:     job.ArtifactID,
		VMID:           job.VMID,
		EventID:        "HOST-START-" + job.JobID,
		Timestamp:      now.UTC(),
		CollectionTime: now.UTC(),
		EventSource:    "host_orchestrator",
		Category:       "lifecycle",
		ObjectRef:      job.ArtifactID,
		Action:         "detonation_started",
		Outcome:        "started",
		EvidenceRef:    job.EvidenceID,
		TrustLevel:     TrustHostObserved,
		SensorVersion:  "mantis-stage20/1.0",
	})
	trust.HostObservedCount++

	for i, obs := range launchRes.Observations {
		tl := obs.TrustLevel
		if tl == "" {
			tl = TrustGuestObserved
		}
		switch tl {
		case TrustHostObserved:
			trust.HostObservedCount++
		case TrustSimulated:
			trust.SimulatedCount++
		default:
			trust.GuestObservedCount++
		}

		ts := obs.Timestamp.UTC()
		ambig := false
		if ts.IsZero() {
			ts = now.UTC()
			ambig = true
		}
		evID := obs.EventID
		if evID == "" {
			evID = fmt.Sprintf("OBS-%04d", i+1)
		}
		events = append(events, TimelineEvent{
			CaseID:            job.CaseID,
			JobID:             job.JobID,
			ArtifactID:        job.ArtifactID,
			VMID:              job.VMID,
			EventID:           evID,
			Timestamp:         ts,
			CollectionTime:    now.UTC(),
			EventSource:       obs.Source,
			Category:          obs.Category,
			ProcessID:         obs.ProcessID,
			ParentProcessID:   obs.ParentProcessID,
			ObjectRef:         obs.ObjectRef,
			Action:            obs.Action,
			Outcome:           obs.Outcome,
			EvidenceRef:       job.EvidenceID,
			TrustLevel:        tl,
			SensorVersion:     obs.SensorVersion,
			AmbiguousOrdering: ambig,
		})
	}

	sort.SliceStable(events, func(i, j int) bool {
		if !events[i].Timestamp.Equal(events[j].Timestamp) {
			return events[i].Timestamp.Before(events[j].Timestamp)
		}
		return events[i].EventID < events[j].EventID
	})
	trust.TotalEvents = len(events)

	var findings []BehavioralFinding
	if trust.GuestDisconnected || len(trust.TamperingIndicators) > 0 {
		findings = append(findings, BehavioralFinding{
			FindingID:               detFindingID(job.JobID, "telemetry_integrity"),
			Category:                "monitoring_gap_or_tamper",
			Status:                  StatusInferred,
			EvidenceRefs:            []string{job.EvidenceID},
			Source:                  "host_orchestrator",
			Interval:                now.UTC().Format(time.RFC3339),
			Confidence:              "medium",
			Interpretation:          "Guest telemetry channel disconnected or reported tampering indicators; runtime visibility may be incomplete.",
			AlternativeExplanations: []string{"Guest process crashed or timed out before flushing final telemetry."},
			Limitations:             []string{"Cannot distinguish intentional sensor evasion from guest crash without host-side verification."},
		})
	}

	netCount := 0
	persistCount := 0
	for _, ev := range events {
		cat := strings.ToLower(ev.Category)
		if cat == "network" || cat == "dns" {
			netCount++
		}
		if cat == "persistence" {
			persistCount++
		}
	}
	if netCount > 0 {
		findings = append(findings, BehavioralFinding{
			FindingID:               detFindingID(job.JobID, "simulated_network"),
			Category:                "network_simulation_activity",
			Status:                  StatusSimulated,
			EvidenceRefs:            []string{job.EvidenceID},
			Source:                  "inetsim_network_boundary",
			Interval:                now.UTC().Format(time.RFC3339),
			Confidence:              "high",
			Interpretation:          fmt.Sprintf("Observed %d network/DNS attempt(s) captured inside isolated simulation network.", netCount),
			AlternativeExplanations: []string{"Standard runtime or library initialization DNS lookup."},
			Limitations:             []string{"Traffic was routed strictly to INetSim simulation; no real external C2 callback occurred."},
		})
	}
	if persistCount > 0 {
		findings = append(findings, BehavioralFinding{
			FindingID:               detFindingID(job.JobID, "persistence_attempt"),
			Category:                "persistence_attempt",
			Status:                  StatusAttempted,
			EvidenceRefs:            []string{job.EvidenceID},
			Source:                  "guest_telemetry",
			Interval:                now.UTC().Format(time.RFC3339),
			Confidence:              "medium",
			Interpretation:          fmt.Sprintf("Observed %d persistence-related attempt(s) inside disposable guest.", persistCount),
			AlternativeExplanations: []string{"Benign installer or configuration update."},
			Limitations:             []string{"Attempted persistence inside disposable microVM does not prove durable persistence."},
		})
	}

	return events, trust, findings
}

func detFindingID(jobID, kind string) string {
	h := sha256.Sum256([]byte(jobID + "\x00" + kind))
	return "DBF-" + hex.EncodeToString(h[:6])
}
