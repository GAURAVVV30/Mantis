package correlation

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/interfaces"
	"github.com/GAURAVVV30/Mantis/internal/telemetry"
)

// Correlate applies explicit, versioned, case/execution-scoped correlation rules
// to normalized events and produces factual BehavioralRecord summaries.
func Correlate(
	events []NormalizedEvent,
	caseID interfaces.CaseID,
	execID interfaces.ExecutionID,
	sourceEvID interfaces.EvidenceID,
	cfg config.ProcessingConfig,
) ([]Correlation, []BehavioralRecord, bool) {
	if len(events) == 0 {
		return nil, nil, false
	}

	// Filter defensively to enforce strict single-case/single-execution scoping.
	scoped := make([]NormalizedEvent, 0, len(events))
	for _, ev := range events {
		if ev.CaseID == caseID && ev.ExecutionID == execID {
			scoped = append(scoped, ev)
		}
	}
	if len(scoped) == 0 {
		return nil, nil, false
	}

	var correlations []Correlation
	var behaviors []BehavioralRecord
	truncated := false

	addPair := func(cor Correlation, beh BehavioralRecord) bool {
		if len(correlations) >= cfg.MaxDerivedRecords || len(behaviors) >= cfg.MaxDerivedRecords {
			truncated = true
			return false
		}
		correlations = append(correlations, cor)
		behaviors = append(behaviors, beh)
		return true
	}

	// R001_PROCESS_ANCESTRY (direct): group process events by PPID->PID ancestry.
	procByPID := make(map[int][]NormalizedEvent)
	for _, ev := range scoped {
		if ev.Category == telemetry.CategoryProcess && ev.PID > 0 {
			procByPID[ev.PID] = append(procByPID[ev.PID], ev)
		}
	}
	pids := sortedPIDKeys(procByPID)
	for _, pid := range pids {
		group := procByPID[pid]
		for _, child := range group {
			if child.PPID <= 0 {
				continue
			}
			parents := procByPID[child.PPID]
			if len(parents) == 0 {
				continue
			}
			parent := parents[0]
			if parent.NormalizedID == child.NormalizedID {
				continue
			}
			ids := []string{parent.NormalizedID, child.NormalizedID}
			cid := deterministicID("COR", append([]string{string(execID), "R001_PROCESS_ANCESTRY"}, ids...)...)
			wStart, wEnd := minMaxTime(parent.NormalizedTimestamp, child.NormalizedTimestamp)
			cor := Correlation{
				CorrelationID:     cid,
				CaseID:            caseID,
				ExecutionID:       execID,
				RuleID:            "R001_PROCESS_ANCESTRY",
				RuleVersion:       CorrelationRuleVersion,
				RelationshipKind:  RelationshipDirect,
				Confidence:        "direct_evidence",
				SourceEventIDs:    ids,
				SourceEvidenceIDs: []interfaces.EvidenceID{sourceEvID},
				Explanation:       fmt.Sprintf("Process event PID %d (%s) has PPID %d matching observed process PID %d (%s)", child.PID, child.Subtype, child.PPID, parent.PID, parent.Subtype),
				Limitations:       "Guest-reported PID/PPID fields are untrusted if originating from guest_vsock; PID reuse over long runs is possible",
				WindowStart:       wStart,
				WindowEnd:         wEnd,
			}
			beh := BehavioralRecord{
				RecordID:           deterministicID("BEH", cid),
				SchemaVersion:      BehaviorSchemaVersion,
				CaseID:             caseID,
				ExecutionID:        execID,
				NormalizedEventIDs: ids,
				SourceEvidenceIDs:  []interfaces.EvidenceID{sourceEvID},
				RuleIDs:            []string{"R001_PROCESS_ANCESTRY"},
				CorrelationIDs:     []string{cid},
				Summary:            fmt.Sprintf("Observed process PID %d (%s) referencing parent PID %d (%s) during execution %s.", child.PID, child.Subtype, parent.PID, parent.Subtype, execID),
				ProcessingVersion:  ProcessingVersion,
				Provenance:         fmt.Sprintf("source=%s rule=R001_PROCESS_ANCESTRY", sourceEvID),
				Limitations:        cor.Limitations,
			}
			if !addPair(cor, beh) {
				return correlations, behaviors, truncated
			}
		}
	}

	// R002_PROCESS_FILE_ACTIVITY (direct): connect process events and file events sharing PID.
	filesByPID := make(map[int][]NormalizedEvent)
	for _, ev := range scoped {
		if ev.Category == telemetry.CategoryFile && ev.PID > 0 {
			filesByPID[ev.PID] = append(filesByPID[ev.PID], ev)
		}
	}
	for _, pid := range sortedPIDKeys(filesByPID) {
		procs := procByPID[pid]
		files := filesByPID[pid]
		if len(procs) == 0 || len(files) == 0 {
			continue
		}
		ids := make([]string, 0, 1+len(files))
		ids = append(ids, procs[0].NormalizedID)
		wStart, wEnd := procs[0].NormalizedTimestamp, procs[0].NormalizedTimestamp
		var fileRefs []string
		for _, f := range files {
			ids = append(ids, f.NormalizedID)
			wStart, wEnd = expandWindow(wStart, wEnd, f.NormalizedTimestamp)
			if f.FileRef != "" {
				fileRefs = append(fileRefs, f.FileRef)
			}
		}
		cid := deterministicID("COR", append([]string{string(execID), "R002_PROCESS_FILE_ACTIVITY"}, ids...)...)
		refDesc := "file activity"
		if len(fileRefs) > 0 {
			refDesc = strings.Join(fileRefs, ", ")
		}
		cor := Correlation{
			CorrelationID:     cid,
			CaseID:            caseID,
			ExecutionID:       execID,
			RuleID:            "R002_PROCESS_FILE_ACTIVITY",
			RuleVersion:       CorrelationRuleVersion,
			RelationshipKind:  RelationshipDirect,
			Confidence:        "direct_evidence",
			SourceEventIDs:    ids,
			SourceEvidenceIDs: []interfaces.EvidenceID{sourceEvID},
			Explanation:       fmt.Sprintf("Process PID %d and %d file event(s) (%s) share the same execution and PID", pid, len(files), refDesc),
			Limitations:       "Guest-reported PID/file paths may be incomplete or altered if guest agent was tampered with",
			WindowStart:       wStart,
			WindowEnd:         wEnd,
		}
		beh := BehavioralRecord{
			RecordID:           deterministicID("BEH", cid),
			SchemaVersion:      BehaviorSchemaVersion,
			CaseID:             caseID,
			ExecutionID:        execID,
			NormalizedEventIDs: ids,
			SourceEvidenceIDs:  []interfaces.EvidenceID{sourceEvID},
			RuleIDs:            []string{"R002_PROCESS_FILE_ACTIVITY"},
			CorrelationIDs:     []string{cid},
			Summary:            fmt.Sprintf("Process PID %d was associated with %d file observation(s) (%s) in execution %s.", pid, len(files), refDesc, execID),
			ProcessingVersion:  ProcessingVersion,
			Provenance:         fmt.Sprintf("source=%s rule=R002_PROCESS_FILE_ACTIVITY", sourceEvID),
			Limitations:        cor.Limitations,
		}
		if !addPair(cor, beh) {
			return correlations, behaviors, truncated
		}
	}

	// R003_DNS_NETWORK_PROXIMITY (heuristic): DNS/network observations within CorrelationWindow.
	var netEvents []NormalizedEvent
	for _, ev := range scoped {
		if ev.Category == telemetry.CategoryNetwork || ev.DNSQuery != "" || ev.NetworkEndpoint != "" {
			netEvents = append(netEvents, ev)
		}
	}
	for i := 0; i < len(netEvents); i++ {
		if netEvents[i].DNSQuery == "" && !strings.Contains(strings.ToLower(netEvents[i].Subtype), "dns") {
			continue
		}
		for j := i + 1; j < len(netEvents); j++ {
			diff := netEvents[j].NormalizedTimestamp.Sub(netEvents[i].NormalizedTimestamp)
			if diff < 0 || diff > cfg.CorrelationWindow {
				continue
			}
			ids := []string{netEvents[i].NormalizedID, netEvents[j].NormalizedID}
			cid := deterministicID("COR", append([]string{string(execID), "R003_DNS_NETWORK_PROXIMITY"}, ids...)...)
			wStart, wEnd := minMaxTime(netEvents[i].NormalizedTimestamp, netEvents[j].NormalizedTimestamp)
			cor := Correlation{
				CorrelationID:     cid,
				CaseID:            caseID,
				ExecutionID:       execID,
				RuleID:            "R003_DNS_NETWORK_PROXIMITY",
				RuleVersion:       CorrelationRuleVersion,
				RelationshipKind:  RelationshipHeuristic,
				Confidence:        "temporal_heuristic",
				SourceEventIDs:    ids,
				SourceEvidenceIDs: []interfaces.EvidenceID{sourceEvID},
				Explanation:       fmt.Sprintf("DNS observation (%s) was followed within %s by network observation (%s)", netEvents[i].Subtype, diff.Round(time.Millisecond), netEvents[j].Subtype),
				Limitations:       "Temporal proximity within correlation_window does not prove causal resolution between the two network events",
				WindowStart:       wStart,
				WindowEnd:         wEnd,
			}
			beh := BehavioralRecord{
				RecordID:           deterministicID("BEH", cid),
				SchemaVersion:      BehaviorSchemaVersion,
				CaseID:             caseID,
				ExecutionID:        execID,
				NormalizedEventIDs: ids,
				SourceEvidenceIDs:  []interfaces.EvidenceID{sourceEvID},
				RuleIDs:            []string{"R003_DNS_NETWORK_PROXIMITY"},
				CorrelationIDs:     []string{cid},
				Summary:            fmt.Sprintf("Observed DNS activity (%s) followed by network activity (%s) within %s during execution %s.", netEvents[i].Subtype, netEvents[j].Subtype, cfg.CorrelationWindow, execID),
				ProcessingVersion:  ProcessingVersion,
				Provenance:         fmt.Sprintf("source=%s rule=R003_DNS_NETWORK_PROXIMITY", sourceEvID),
				Limitations:        cor.Limitations,
			}
			if !addPair(cor, beh) {
				return correlations, behaviors, truncated
			}
			break
		}
	}

	// R004_EXECUTION_RUNTIME_LIFECYCLE (direct): connect host-observed execution & runtime events.
	var lifecycleEvents []NormalizedEvent
	for _, ev := range scoped {
		if (ev.Category == telemetry.CategoryExecution || ev.Category == telemetry.CategoryRuntime) &&
			ev.TrustLevel == telemetry.TrustHostObserved {
			lifecycleEvents = append(lifecycleEvents, ev)
		}
	}
	if len(lifecycleEvents) >= 2 {
		ids := make([]string, 0, len(lifecycleEvents))
		wStart, wEnd := lifecycleEvents[0].NormalizedTimestamp, lifecycleEvents[0].NormalizedTimestamp
		for _, ev := range lifecycleEvents {
			ids = append(ids, ev.NormalizedID)
			wStart, wEnd = expandWindow(wStart, wEnd, ev.NormalizedTimestamp)
		}
		cid := deterministicID("COR", append([]string{string(execID), "R004_EXECUTION_RUNTIME_LIFECYCLE"}, ids...)...)
		cor := Correlation{
			CorrelationID:     cid,
			CaseID:            caseID,
			ExecutionID:       execID,
			RuleID:            "R004_EXECUTION_RUNTIME_LIFECYCLE",
			RuleVersion:       CorrelationRuleVersion,
			RelationshipKind:  RelationshipDirect,
			Confidence:        "direct_evidence",
			SourceEventIDs:    ids,
			SourceEvidenceIDs: []interfaces.EvidenceID{sourceEvID},
			Explanation:       fmt.Sprintf("Connected %d host-observed execution and runtime lifecycle events for execution %s", len(lifecycleEvents), execID),
			Limitations:       "Host runtime observations reflect VM lifecycle state only and do not capture in-guest syscalls",
			WindowStart:       wStart,
			WindowEnd:         wEnd,
		}
		beh := BehavioralRecord{
			RecordID:           deterministicID("BEH", cid),
			SchemaVersion:      BehaviorSchemaVersion,
			CaseID:             caseID,
			ExecutionID:        execID,
			NormalizedEventIDs: ids,
			SourceEvidenceIDs:  []interfaces.EvidenceID{sourceEvID},
			RuleIDs:            []string{"R004_EXECUTION_RUNTIME_LIFECYCLE"},
			CorrelationIDs:     []string{cid},
			Summary:            fmt.Sprintf("Recorded %d host-observed runtime and execution lifecycle transitions for execution %s.", len(lifecycleEvents), execID),
			ProcessingVersion:  ProcessingVersion,
			Provenance:         fmt.Sprintf("source=%s rule=R004_EXECUTION_RUNTIME_LIFECYCLE", sourceEvID),
			Limitations:        cor.Limitations,
		}
		if !addPair(cor, beh) {
			return correlations, behaviors, truncated
		}
	}

	return correlations, behaviors, truncated
}

func sortedPIDKeys(m map[int][]NormalizedEvent) []int {
	keys := make([]int, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Ints(keys)
	return keys
}

func minMaxTime(a, b time.Time) (time.Time, time.Time) {
	if a.After(b) {
		return b, a
	}
	return a, b
}

func expandWindow(start, end, t time.Time) (time.Time, time.Time) {
	if t.Before(start) {
		start = t
	}
	if t.After(end) {
		end = t
	}
	return start, end
}
