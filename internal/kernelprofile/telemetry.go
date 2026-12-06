package kernelprofile

import (
	"fmt"
	"sort"
	"time"
)

// EvaluateIntegrity compares baseline vs runtime kernel state and enforces guest-compromise-aware disclaimers.
func EvaluateIntegrity(job *KernelAnalysisJob, res GuestKernelResult, now time.Time) IntegritySummary {
	summary := IntegritySummary{
		KernelBuildObserved:    res.KernelBuildReported,
		BaselineModules:        append([]string(nil), res.BaselineModules...),
		RuntimeModules:         append([]string(nil), res.RuntimeModules...),
		AgentHealthy:           !res.AgentDisconnected && !res.KernelPanic && !res.UnexpectedReboot && len(res.TamperingIndicators) == 0,
		VerificationDisclaimer: "Guest-reported kernel integrity cannot independently prove containment or absence of rootkit hiding; host lifecycle and network boundaries remain authoritative.",
		Observations:           append([]KernelIntegrityObservation(nil), res.IntegrityObs...),
	}

	baseSet := make(map[string]bool, len(res.BaselineModules))
	for _, m := range res.BaselineModules {
		baseSet[m] = true
	}
	rtSet := make(map[string]bool, len(res.RuntimeModules))
	for _, m := range res.RuntimeModules {
		rtSet[m] = true
		if !baseSet[m] {
			summary.UnexpectedModuleChanges = append(summary.UnexpectedModuleChanges, "added:"+m)
		}
	}
	for _, m := range res.BaselineModules {
		if !rtSet[m] {
			summary.UnexpectedModuleChanges = append(summary.UnexpectedModuleChanges, "removed:"+m)
		}
	}
	sort.Strings(summary.UnexpectedModuleChanges)

	if res.KernelBuildReported != "" && res.KernelBuildReported != job.ProfileSnapshot.KernelBuildID {
		summary.IntegrityCompromised = true
		summary.Observations = append(summary.Observations, KernelIntegrityObservation{
			ObservationID: newKernelID("int-kbuild", now),
			Kind:          "integrity_alert",
			Component:     "guest_kernel_build",
			Detail:        fmt.Sprintf("reported build %q differs from profile %q", res.KernelBuildReported, job.ProfileSnapshot.KernelBuildID),
			Source:        "host_integrity_verifier",
			TrustLevel:    TrustSuspectedTampered,
			Timestamp:     now,
		})
	}

	if len(summary.UnexpectedModuleChanges) > 0 {
		summary.Observations = append(summary.Observations, KernelIntegrityObservation{
			ObservationID: newKernelID("int-mod", now),
			Kind:          "integrity_alert",
			Component:     "kernel_modules",
			Detail:        fmt.Sprintf("unexpected module inventory delta: %v", summary.UnexpectedModuleChanges),
			Source:        "guest_module_monitor",
			TrustLevel:    TrustGuestKernelObserved,
			Timestamp:     now,
		})
	}

	if len(res.TamperingIndicators) > 0 || res.AgentDisconnected {
		summary.IntegrityCompromised = true
		summary.Observations = append(summary.Observations, KernelIntegrityObservation{
			ObservationID: newKernelID("int-tamper", now),
			Kind:          "integrity_alert",
			Component:     "guest_monitoring_agent",
			Detail:        fmt.Sprintf("agent_disconnected=%v tampering=%v", res.AgentDisconnected, res.TamperingIndicators),
			Source:        "host_supervisor",
			TrustLevel:    TrustSuspectedTampered,
			Timestamp:     now,
		})
	}

	return summary
}

// ClassifyCrashOrFailure distinguishes sample-induced crashes from infrastructure failures using supporting evidence.
func ClassifyCrashOrFailure(res GuestKernelResult, runErr error, cancelled bool) FailureReport {
	if cancelled {
		return FailureReport{
			Classification:           CrashHostTermination,
			Reason:                   "analyst or orchestrator cancellation",
			AgentDisconnected:        res.AgentDisconnected,
			CrashEvidenceRecoverable: len(res.Events) > 0,
			SupportingEvidence:       []string{"host_cancellation_signal"},
		}
	}
	if res.TimedOut {
		return FailureReport{
			Classification:           CrashTimeout,
			Reason:                   "execution exceeded policy max_runtime",
			AgentDisconnected:        res.AgentDisconnected,
			CrashEvidenceRecoverable: len(res.Events) > 0,
			SupportingEvidence:       []string{"host_execution_deadline_exceeded"},
		}
	}
	if res.KernelPanic || res.UnexpectedReboot {
		cls := CrashUndetermined
		var evidence []string
		if res.KernelPanic {
			evidence = append(evidence, "guest_kernel_panic_signal")
		}
		if res.UnexpectedReboot {
			evidence = append(evidence, "guest_unexpected_reboot_signal")
		}
		if res.Started {
			// Only suspect sample induction when execution had actually started inside the guest.
			cls = CrashSampleInducedSuspect
			evidence = append(evidence, "occurred_after_guest_execution_start")
		}
		return FailureReport{
			Classification:           cls,
			Reason:                   "guest kernel panic or unexpected reboot",
			KernelPanicDetected:      res.KernelPanic,
			UnexpectedReboot:         res.UnexpectedReboot,
			AgentDisconnected:        res.AgentDisconnected,
			CrashEvidenceRecoverable: len(res.Events) > 0 || len(res.IntegrityObs) > 0,
			SupportingEvidence:       evidence,
		}
	}
	if runErr != nil {
		cls := CrashInfrastructureFailure
		if res.Started {
			cls = CrashUndetermined
		}
		return FailureReport{
			Classification:           cls,
			Reason:                   runErr.Error(),
			AgentDisconnected:        res.AgentDisconnected,
			CrashEvidenceRecoverable: len(res.Events) > 0,
			SupportingEvidence:       []string{"runner_error:" + runErr.Error()},
		}
	}
	return FailureReport{
		Classification:           CrashNone,
		CrashEvidenceRecoverable: true,
	}
}

// NormalizeKernelTelemetry normalizes raw guest/host observations and derives grounded KernelFindings.
func NormalizeKernelTelemetry(
	job *KernelAnalysisJob,
	res GuestKernelResult,
	integrity IntegritySummary,
	failure FailureReport,
	now time.Time,
) ([]KernelTelemetryEvent, []KernelFinding) {
	var events []KernelTelemetryEvent

	// Authoritative host lifecycle event
	events = append(events, KernelTelemetryEvent{
		EventID:          newKernelID("kevt-host", now),
		CaseID:           job.CaseID,
		JobID:            job.JobID,
		VMID:             job.VMID,
		ArtifactID:       job.ArtifactID,
		KernelProfileID:  job.ProfileSnapshot.ProfileID,
		Timestamp:        now,
		Source:           "host_orchestrator",
		TrustLevel:       TrustHostObserved,
		SensorVersion:    "mantis-stage21-v1",
		Category:         "vm_lifecycle",
		ObjectRef:        job.VMID,
		Action:           "isolated_kernel_detonation",
		Outcome:          string(job.State),
		EvidenceRef:      job.EvidenceID,
		CollectionStatus: "complete",
	})

	for i, raw := range res.Events {
		tl := raw.TrustLevel
		// Guest cannot assert host_observed trust.
		if tl == "" || tl == TrustHostObserved {
			tl = TrustGuestAgentReported
		}
		if res.AgentDisconnected || len(res.TamperingIndicators) > 0 {
			tl = TrustSuspectedTampered
		}
		ts := raw.Timestamp
		if ts.IsZero() {
			ts = now
		}
		evID := raw.EventID
		if evID == "" {
			evID = fmt.Sprintf("%s-raw-%d", job.JobID, i+1)
		}
		src := raw.Source
		if src == "" {
			src = "guest_kernel_agent"
		}
		cat := raw.Category
		if cat == "" {
			cat = "kernel_activity"
		}
		status := "collected"
		if res.DroppedEvents > 0 {
			status = "partial_with_drops"
		}
		events = append(events, KernelTelemetryEvent{
			EventID:          evID,
			CaseID:           job.CaseID,
			JobID:            job.JobID,
			VMID:             job.VMID,
			ArtifactID:       job.ArtifactID,
			KernelProfileID:  job.ProfileSnapshot.ProfileID,
			Timestamp:        ts.UTC(),
			Source:           src,
			TrustLevel:       tl,
			SensorVersion:    raw.SensorVersion,
			Category:         cat,
			ObjectRef:        raw.ObjectRef,
			Action:           raw.Action,
			Outcome:          raw.Outcome,
			EvidenceRef:      job.EvidenceID,
			CollectionStatus: status,
		})
	}

	if res.AgentDisconnected || res.DroppedEvents > 0 || len(res.TamperingIndicators) > 0 {
		events = append(events, KernelTelemetryEvent{
			EventID:          newKernelID("kevt-gap", now),
			CaseID:           job.CaseID,
			JobID:            job.JobID,
			VMID:             job.VMID,
			ArtifactID:       job.ArtifactID,
			KernelProfileID:  job.ProfileSnapshot.ProfileID,
			Timestamp:        now,
			Source:           "host_telemetry_supervisor",
			TrustLevel:       TrustHostObserved,
			SensorVersion:    "mantis-stage21-v1",
			Category:         "agent_interruption",
			ObjectRef:        job.VMID,
			Action:           "telemetry_gap_or_tamper_detected",
			Outcome:          fmt.Sprintf("disconnected=%v dropped=%d", res.AgentDisconnected, res.DroppedEvents),
			EvidenceRef:      job.EvidenceID,
			CollectionStatus: "gap_recorded",
		})
	}

	if res.KernelPanic || res.UnexpectedReboot {
		cat := "kernel_panic"
		if res.UnexpectedReboot && !res.KernelPanic {
			cat = "unexpected_reboot"
		}
		events = append(events, KernelTelemetryEvent{
			EventID:          newKernelID("kevt-crash", now),
			CaseID:           job.CaseID,
			JobID:            job.JobID,
			VMID:             job.VMID,
			ArtifactID:       job.ArtifactID,
			KernelProfileID:  job.ProfileSnapshot.ProfileID,
			Timestamp:        now,
			Source:           "host_vm_supervisor",
			TrustLevel:       TrustHostObserved,
			SensorVersion:    "mantis-stage21-v1",
			Category:         cat,
			ObjectRef:        job.VMID,
			Action:           string(failure.Classification),
			Outcome:          failure.Reason,
			EvidenceRef:      job.EvidenceID,
			CollectionStatus: "crash_recorded",
		})
	}

	// Derive evidence-grounded KernelFindings
	var findings []KernelFinding
	if len(integrity.UnexpectedModuleChanges) > 0 || integrity.IntegrityCompromised {
		findings = append(findings, KernelFinding{
			FindingID:               newKernelID("kf-int", now),
			Category:                "kernel_integrity_anomaly",
			ObservedEvidence:        append([]string{}, integrity.UnexpectedModuleChanges...),
			Source:                  "kernel_integrity_evaluator",
			TrustLevel:              TrustDerived,
			Timestamp:               now,
			Confidence:              "medium",
			Interpretation:          "Observed kernel module inventory delta or integrity discrepancy inside disposable guest.",
			AlternativeExplanations: []string{"Guest kernel initialization or benign dependency module autoload."},
			Limitations:             []string{"Guest-side module lists can be manipulated if guest kernel memory was subverted."},
			Provenance:              fmt.Sprintf("job=%s profile=%s", job.JobID, job.ProfileSnapshot.ProfileID),
		})
	}

	if res.AgentDisconnected || len(res.TamperingIndicators) > 0 {
		findings = append(findings, KernelFinding{
			FindingID:               newKernelID("kf-tamper", now),
			Category:                "monitoring_interference",
			ObservedEvidence:        append([]string{fmt.Sprintf("agent_disconnected=%v", res.AgentDisconnected)}, res.TamperingIndicators...),
			Source:                  "host_telemetry_supervisor",
			TrustLevel:              TrustHostObserved,
			Timestamp:               now,
			Confidence:              "medium",
			Interpretation:          "Guest monitoring agent disconnected or emitted tampering indicators during isolated kernel execution.",
			AlternativeExplanations: []string{"Guest kernel panic, OOM kill, or transient transport failure."},
			Limitations:             []string{"Host observes transport interruption without direct guest memory forensics."},
			Provenance:              fmt.Sprintf("job=%s profile=%s", job.JobID, job.ProfileSnapshot.ProfileID),
		})
	}

	if res.KernelPanic || res.UnexpectedReboot {
		findings = append(findings, KernelFinding{
			FindingID:               newKernelID("kf-crash", now),
			Category:                "guest_kernel_crash",
			ObservedEvidence:        append([]string{}, failure.SupportingEvidence...),
			Source:                  "host_vm_supervisor",
			TrustLevel:              TrustHostObserved,
			Timestamp:               now,
			Confidence:              "medium",
			Interpretation:          fmt.Sprintf("Guest VM experienced kernel panic or unexpected reboot (%s).", failure.Classification),
			AlternativeExplanations: []string{"Kernel ABI mismatch, missing dependency, or guest memory limit exhaustion."},
			Limitations:             []string{"Crash alone does not prove malicious intent without corroborating exploit/module telemetry."},
			Provenance:              fmt.Sprintf("job=%s profile=%s", job.JobID, job.ProfileSnapshot.ProfileID),
		})
	}

	for _, ev := range events {
		if ev.Category == "module_load_attempt" || ev.Category == "privilege_event" {
			findings = append(findings, KernelFinding{
				FindingID:               newKernelID("kf-beh", now),
				Category:                ev.Category,
				ObservedEvidence:        []string{fmt.Sprintf("%s:%s->%s", ev.Action, ev.ObjectRef, ev.Outcome)},
				Source:                  ev.Source,
				TrustLevel:              ev.TrustLevel,
				Timestamp:               ev.Timestamp,
				Confidence:              "low",
				Interpretation:          fmt.Sprintf("Observed %s (%s) inside isolated guest.", ev.Category, ev.Action),
				AlternativeExplanations: []string{"Normal module initialization or test harness invocation."},
				Limitations:             []string{"In-guest observation is guest-tamperable and requires host/static corroboration."},
				Provenance:              fmt.Sprintf("job=%s event=%s profile=%s", job.JobID, ev.EventID, job.ProfileSnapshot.ProfileID),
			})
		}
	}

	return events, findings
}
