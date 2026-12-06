package analytics

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/datalake"
)

// AssessDataQuality evaluates data quality issues without quietly altering raw telemetry.
func AssessDataQuality(events []datalake.CanonicalEvent) DataQualityReport {
	rep := DataQualityReport{TotalRows: len(events)}
	seenIDs := make(map[string]bool, len(events))
	jobs := make(map[string]bool)
	var prevIngest time.Time

	for _, ev := range events {
		jobs[ev.AnalysisJobID] = true
		if ev.EventTimestamp == nil {
			rep.MissingTimestamps++
		}
		if ev.ProcessingStatus == datalake.StatusClockDriftDetected {
			rep.ClockDriftEvents++
		}
		if ev.ProcessingStatus == datalake.StatusOrderingAmbiguous {
			rep.AmbiguousOrderingEvents++
		}
		if !prevIngest.IsZero() && ev.IngestionTimestamp.Before(prevIngest) {
			rep.OutOfOrderEvents++
		}
		prevIngest = ev.IngestionTimestamp

		key := ev.CaseID + "|" + ev.AnalysisJobID + "|" + ev.EventID
		if seenIDs[key] {
			rep.DuplicateEvents++
		}
		seenIDs[key] = true

		if strings.TrimSpace(ev.EvidenceReference) == "" {
			rep.MissingProvenanceRefs++
		}
	}

	rep.DistinctSandboxJobs = len(jobs)
	if rep.MissingTimestamps > 0 {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf("%d events lack event_timestamp", rep.MissingTimestamps))
	}
	if rep.ClockDriftEvents > 0 {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf("%d events exhibit clock drift", rep.ClockDriftEvents))
	}
	if rep.MissingProvenanceRefs > 0 {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf("%d events lack evidence_reference", rep.MissingProvenanceRefs))
	}
	return rep
}

// CorrelateEvents performs session/execution-scoped cross-source correlation without assuming
// PID uniqueness across separate executions or equating temporal proximity with causation.
func CorrelateEvents(events []datalake.CanonicalEvent, now time.Time) []CorrelationRecord {
	type execKey struct{ caseID, jobID string }
	byExec := make(map[execKey][]datalake.CanonicalEvent)
	for _, ev := range events {
		k := execKey{ev.CaseID, ev.AnalysisJobID}
		byExec[k] = append(byExec[k], ev)
	}

	var out []CorrelationRecord

	// 1. CORR-001: Exact ArtifactID cross-source correlation within the same CaseID
	byArtifact := make(map[string][]datalake.CanonicalEvent)
	for _, ev := range events {
		if ev.ArtifactID != "" {
			k := ev.CaseID + "|" + ev.ArtifactID
			byArtifact[k] = append(byArtifact[k], ev)
		}
	}
	for _, grp := range byArtifact {
		srcs := map[string]bool{}
		var ids []string
		tlMap := map[datalake.TrustLevel]bool{}
		for _, ev := range grp {
			srcs[ev.Source] = true
			ids = append(ids, ev.EventID)
			tlMap[ev.TrustLevel] = true
		}
		if len(srcs) > 1 {
			out = append(out, CorrelationRecord{
				CorrelationID:   deterministicCorrID("CORR-001", grp[0].CaseID, grp[0].ArtifactID, ids),
				RuleID:          "CORR-001",
				RuleVersion:     CorrelationRuleVersion,
				MatchKind:       "exact",
				Confidence:      "high",
				Rationale:       fmt.Sprintf("Exact artifact_id %q observed across %d distinct telemetry sources.", grp[0].ArtifactID, len(srcs)),
				CaseID:          grp[0].CaseID,
				AnalysisJobID:   grp[0].AnalysisJobID,
				SourceEventIDs:  ids,
				TrustLevels:     sortedTrustLevels(tlMap),
				ObservedVsInfer: "observed",
				Timestamp:       now,
			})
		}
	}

	// 2. CORR-002 & CORR-003: Execution-scoped correlations (never across different AnalysisJobIDs)
	for ek, grp := range byExec {
		var procIDs, netIDs, tamperIDs []string
		procTL := map[datalake.TrustLevel]bool{}
		netTL := map[datalake.TrustLevel]bool{}
		tamperTL := map[datalake.TrustLevel]bool{}

		for _, ev := range grp {
			cat := strings.ToLower(ev.EventCategory)
			switch {
			case cat == "process" || cat == "execution" || cat == "process_lifecycle":
				procIDs = append(procIDs, ev.EventID)
				procTL[ev.TrustLevel] = true
			case cat == "network" || cat == "dns" || cat == "network_activity":
				netIDs = append(netIDs, ev.EventID)
				netTL[ev.TrustLevel] = true
			}
			if ev.TrustLevel == datalake.TrustSuspectedTampered || cat == "agent_interruption" || cat == "kernel_panic" {
				tamperIDs = append(tamperIDs, ev.EventID)
				tamperTL[ev.TrustLevel] = true
			}
		}

		if len(procIDs) > 0 && len(netIDs) > 0 {
			combined := append(append([]string{}, procIDs...), netIDs...)
			for tl := range procTL {
				netTL[tl] = true
			}
			obsType := "inferred"
			if netTL[datalake.TrustSimulated] {
				obsType = "simulated"
			}
			out = append(out, CorrelationRecord{
				CorrelationID:   deterministicCorrID("CORR-002", ek.caseID, ek.jobID, combined),
				RuleID:          "CORR-002",
				RuleVersion:     CorrelationRuleVersion,
				MatchKind:       "heuristic",
				Confidence:      "medium",
				Rationale:       "Process activity and network activity occurred within the same isolated execution job; temporal co-occurrence does not prove direct socket ownership.",
				CaseID:          ek.caseID,
				AnalysisJobID:   ek.jobID,
				SourceEventIDs:  combined,
				TrustLevels:     sortedTrustLevels(netTL),
				ObservedVsInfer: obsType,
				Timestamp:       now,
			})
		}

		if len(tamperIDs) > 0 {
			out = append(out, CorrelationRecord{
				CorrelationID:   deterministicCorrID("CORR-003", ek.caseID, ek.jobID, tamperIDs),
				RuleID:          "CORR-003",
				RuleVersion:     CorrelationRuleVersion,
				MatchKind:       "exact",
				Confidence:      "high",
				Rationale:       "Telemetry interruption, suspected tampering, or guest kernel panic recorded in execution.",
				CaseID:          ek.caseID,
				AnalysisJobID:   ek.jobID,
				SourceEventIDs:  tamperIDs,
				TrustLevels:     sortedTrustLevels(tamperTL),
				ObservedVsInfer: "observed",
				Timestamp:       now,
			})
		}
	}

	sort.Slice(out, func(i, j int) bool { return out[i].CorrelationID < out[j].CorrelationID })
	return out
}

// ComputeFeatures derives reproducible, provenance-linked features from canonical events.
func ComputeFeatures(events []datalake.CanonicalEvent) []FeatureValue {
	type execKey struct{ caseID, jobID string }
	byExec := make(map[execKey][]datalake.CanonicalEvent)
	for _, ev := range events {
		k := execKey{ev.CaseID, ev.AnalysisJobID}
		byExec[k] = append(byExec[k], ev)
	}

	var keys []execKey
	for k := range byExec {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].caseID != keys[j].caseID {
			return keys[i].caseID < keys[j].caseID
		}
		return keys[i].jobID < keys[j].jobID
	})

	var features []FeatureValue
	for _, k := range keys {
		grp := byExec[k]
		var procIDs, fileIDs, netIDs, gapIDs []string
		procTL, fileTL, netTL, gapTL := map[datalake.TrustLevel]bool{}, map[datalake.TrustLevel]bool{}, map[datalake.TrustLevel]bool{}, map[datalake.TrustLevel]bool{}
		dests := map[string]bool{}

		for _, ev := range grp {
			cat := strings.ToLower(ev.EventCategory)
			switch {
			case cat == "process" || cat == "execution" || cat == "process_lifecycle":
				procIDs = append(procIDs, ev.EventID)
				procTL[ev.TrustLevel] = true
			case cat == "file" || cat == "filesystem_activity" || cat == "static_analysis" || cat == "static_finding":
				fileIDs = append(fileIDs, ev.EventID)
				fileTL[ev.TrustLevel] = true
			case cat == "network" || cat == "dns" || cat == "network_activity":
				netIDs = append(netIDs, ev.EventID)
				netTL[ev.TrustLevel] = true
				if ep := strings.TrimSpace(ev.Attributes["object_ref"]); ep != "" {
					dests[ep] = true
				}
			}
			if ev.TrustLevel == datalake.TrustSuspectedTampered || cat == "agent_interruption" || ev.ProcessingStatus == datalake.StatusOrderingAmbiguous {
				gapIDs = append(gapIDs, ev.EventID)
				gapTL[ev.TrustLevel] = true
			}
		}

		features = append(features,
			FeatureValue{
				FeatureName:      "process_event_count",
				FeatureVersion:   FeatureSchemaVersion,
				CaseID:           k.caseID,
				AnalysisJobID:    k.jobID,
				Value:            int64(len(procIDs)),
				OutputDataType:   "int64",
				ObservationClass: "derived",
				SourceEventIDs:   procIDs,
				TrustLevels:      sortedTrustLevels(procTL),
				Limitations:      "Descriptor only; high count does not prove maliciousness.",
			},
			FeatureValue{
				FeatureName:      "file_activity_count",
				FeatureVersion:   FeatureSchemaVersion,
				CaseID:           k.caseID,
				AnalysisJobID:    k.jobID,
				Value:            int64(len(fileIDs)),
				OutputDataType:   "int64",
				ObservationClass: "derived",
				SourceEventIDs:   fileIDs,
				TrustLevels:      sortedTrustLevels(fileTL),
				Limitations:      "Guest file visibility depends on guest sensor integrity.",
			},
			FeatureValue{
				FeatureName:      "network_event_count",
				FeatureVersion:   FeatureSchemaVersion,
				CaseID:           k.caseID,
				AnalysisJobID:    k.jobID,
				Value:            int64(len(netIDs)),
				OutputDataType:   "int64",
				ObservationClass: "derived",
				SourceEventIDs:   netIDs,
				TrustLevels:      sortedTrustLevels(netTL),
				Limitations:      "Simulated INetSim responses reflect attempted egress, not external C2 reachability.",
			},
			FeatureValue{
				FeatureName:      "network_destination_diversity",
				FeatureVersion:   FeatureSchemaVersion,
				CaseID:           k.caseID,
				AnalysisJobID:    k.jobID,
				Value:            int64(len(dests)),
				OutputDataType:   "int64",
				ObservationClass: "derived",
				SourceEventIDs:   netIDs,
				TrustLevels:      sortedTrustLevels(netTL),
				Limitations:      "Encrypted payloads without SNI/DNS may undercount distinct destinations.",
			},
			FeatureValue{
				FeatureName:      "telemetry_gap_and_tamper_count",
				FeatureVersion:   FeatureSchemaVersion,
				CaseID:           k.caseID,
				AnalysisJobID:    k.jobID,
				Value:            int64(len(gapIDs)),
				OutputDataType:   "int64",
				ObservationClass: "derived",
				SourceEventIDs:   gapIDs,
				TrustLevels:      sortedTrustLevels(gapTL),
				Limitations:      "Zero count does not prove absence of stealthy guest compromise.",
			},
		)
	}
	return features
}

// ExecuteAllowlistedQuery runs an allowlisted query template over filtered Stage 22 Parquet rows.
func ExecuteAllowlistedQuery(req QueryRequest, events []datalake.CanonicalEvent, maxRows int, now time.Time) ([]map[string]any, bool) {
	if req.LimitRows > 0 && req.LimitRows < maxRows {
		maxRows = req.LimitRows
	}

	var filtered []datalake.CanonicalEvent
	for _, ev := range events {
		if req.CaseID != "" && ev.CaseID != req.CaseID {
			continue
		}
		if req.AnalysisJobID != "" && ev.AnalysisJobID != req.AnalysisJobID {
			continue
		}
		if req.ProfileID != "" && ev.KernelProfileID != req.ProfileID {
			continue
		}
		if req.StartTime != nil && ev.IngestionTimestamp.Before(*req.StartTime) {
			continue
		}
		if req.EndTime != nil && ev.IngestionTimestamp.After(*req.EndTime) {
			continue
		}
		filtered = append(filtered, ev)
	}

	var rows []map[string]any
	switch req.Template {
	case TemplateProcessActivity:
		for _, ev := range filtered {
			cat := strings.ToLower(ev.EventCategory)
			if cat == "process" || cat == "execution" || cat == "vm_lifecycle" || cat == "process_lifecycle" {
				rows = append(rows, eventToRow(ev))
			}
		}
	case TemplateFileActivity:
		for _, ev := range filtered {
			cat := strings.ToLower(ev.EventCategory)
			if cat == "file" || cat == "filesystem_activity" || cat == "static_analysis" || cat == "static_finding" {
				rows = append(rows, eventToRow(ev))
			}
		}
	case TemplateNetworkSummary:
		type netKey struct{ caseID, jobID, src, tl, evType string }
		counts := map[netKey]int{}
		for _, ev := range filtered {
			cat := strings.ToLower(ev.EventCategory)
			if cat == "network" || cat == "dns" || cat == "network_activity" {
				counts[netKey{ev.CaseID, ev.AnalysisJobID, ev.Source, string(ev.TrustLevel), ev.EventType}]++
			}
		}
		for k, c := range counts {
			rows = append(rows, map[string]any{
				"case_id":         k.caseID,
				"analysis_job_id": k.jobID,
				"source":          k.src,
				"trust_level":     k.tl,
				"event_type":      k.evType,
				"event_count":     c,
			})
		}
	case TemplateBehavioralTimeline:
		sort.Slice(filtered, func(i, j int) bool {
			if !filtered[i].IngestionTimestamp.Equal(filtered[j].IngestionTimestamp) {
				return filtered[i].IngestionTimestamp.Before(filtered[j].IngestionTimestamp)
			}
			return filtered[i].EventID < filtered[j].EventID
		})
		for _, ev := range filtered {
			rows = append(rows, eventToRow(ev))
		}
	case TemplateCrossSourceCorrelations:
		for _, c := range CorrelateEvents(filtered, now) {
			rows = append(rows, map[string]any{
				"correlation_id":       c.CorrelationID,
				"rule_id":              c.RuleID,
				"match_kind":           c.MatchKind,
				"confidence":           c.Confidence,
				"case_id":              c.CaseID,
				"analysis_job_id":      c.AnalysisJobID,
				"source_event_ids":     c.SourceEventIDs,
				"observed_vs_inferred": c.ObservedVsInfer,
				"rationale":            c.Rationale,
			})
		}
	case TemplateFeatureSummary:
		for _, f := range ComputeFeatures(filtered) {
			rows = append(rows, map[string]any{
				"feature_name":      f.FeatureName,
				"feature_version":   f.FeatureVersion,
				"case_id":           f.CaseID,
				"analysis_job_id":   f.AnalysisJobID,
				"value":             f.Value,
				"observation_class": f.ObservationClass,
				"source_event_ids":  f.SourceEventIDs,
			})
		}
	case TemplateDataQuality:
		dq := AssessDataQuality(filtered)
		rows = append(rows, map[string]any{
			"total_rows":                dq.TotalRows,
			"missing_timestamps":        dq.MissingTimestamps,
			"out_of_order_events":       dq.OutOfOrderEvents,
			"clock_drift_events":        dq.ClockDriftEvents,
			"duplicate_events":          dq.DuplicateEvents,
			"missing_provenance_refs":   dq.MissingProvenanceRefs,
			"ambiguous_ordering_events": dq.AmbiguousOrderingEvents,
			"distinct_sandbox_jobs":     dq.DistinctSandboxJobs,
			"warnings":                  dq.Warnings,
		})
	}

	truncated := false
	if len(rows) > maxRows {
		rows = rows[:maxRows]
		truncated = true
	}
	return rows, truncated
}

func eventToRow(ev datalake.CanonicalEvent) map[string]any {
	return map[string]any{
		"event_id":            ev.EventID,
		"case_id":             ev.CaseID,
		"analysis_job_id":     ev.AnalysisJobID,
		"artifact_id":         ev.ArtifactID,
		"vm_id":               ev.VMID,
		"kernel_profile_id":   ev.KernelProfileID,
		"event_type":          ev.EventType,
		"event_category":      ev.EventCategory,
		"event_timestamp":     ev.EventTimestamp,
		"ingestion_timestamp": ev.IngestionTimestamp,
		"source":              ev.Source,
		"trust_level":         ev.TrustLevel,
		"evidence_reference":  ev.EvidenceReference,
		"processing_status":   ev.ProcessingStatus,
	}
}

func deterministicCorrID(ruleID, caseID, scope string, ids []string) string {
	sorted := append([]string(nil), ids...)
	sort.Strings(sorted)
	h := sha256.New()
	h.Write([]byte(ruleID + "|" + caseID + "|" + scope + "|" + strings.Join(sorted, ",")))
	return "corr-" + hex.EncodeToString(h.Sum(nil))[:16]
}

func sortedTrustLevels(m map[datalake.TrustLevel]bool) []datalake.TrustLevel {
	out := make([]datalake.TrustLevel, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}
