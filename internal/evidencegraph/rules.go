package evidencegraph

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
)

// RuleDefinition documents a deterministic correlation rule.
type RuleDefinition struct {
	RuleID        string   `json:"rule_id"`
	Version       string   `json:"version"`
	Description   string   `json:"description"`
	RequiredTypes []string `json:"required_types"`
	OutputRel     string   `json:"output_relation"`
	FindingType   string   `json:"finding_type"`
	Limitations   string   `json:"limitations"`
}

// RegisteredRules returns the deterministic Stage 34 correlation rule catalog.
func RegisteredRules() []RuleDefinition {
	return []RuleDefinition{
		{RuleID: "RULE-EXACT-HASH-001", Version: "1.0", Description: "Exact SHA-256 indicator match across observed artifact/static/CTI/RAG", RequiredTypes: []string{"sha256"}, OutputRel: string(RelMatches), FindingType: "OBSERVED_INDICATOR_MATCH", Limitations: "Indicator match does not prove execution or malware attribution"},
		{RuleID: "RULE-EXACT-DOMAIN-002", Version: "1.0", Description: "Exact normalized domain match across network/CTI/RAG", RequiredTypes: []string{"domain"}, OutputRel: string(RelMatches), FindingType: "OBSERVED_INDICATOR_MATCH", Limitations: "Domain match does not prove causality or malicious intent"},
		{RuleID: "RULE-EXACT-URL-003", Version: "1.0", Description: "Exact normalized URL match", RequiredTypes: []string{"url"}, OutputRel: string(RelMatches), FindingType: "OBSERVED_INDICATOR_MATCH", Limitations: "URL match alone does not confirm payload delivery"},
		{RuleID: "RULE-EXACT-IP-004", Version: "1.0", Description: "Exact normalized IPv4/IPv6 match", RequiredTypes: []string{"ip"}, OutputRel: string(RelMatches), FindingType: "OBSERVED_INDICATOR_MATCH", Limitations: "Shared hosting/CDN IPs may cause benign overlap"},
		{RuleID: "RULE-PROC-FILE-005", Version: "1.0", Description: "Process-to-file linkage requiring process_instance_id and file_digest/path", RequiredTypes: []string{"process_instance_id"}, OutputRel: string(RelCreated), FindingType: "PROCESS_FILE_LINKAGE", Limitations: "Requires telemetry process_instance_id (PID alone insufficient)"},
		{RuleID: "RULE-NET-PROC-006", Version: "1.0", Description: "Network event-to-process linkage via process_instance_id", RequiredTypes: []string{"process_instance_id"}, OutputRel: string(RelCommunicatesWith), FindingType: "NETWORK_PROCESS_LINKAGE", Limitations: "Requires direct telemetry process_instance_id attribution"},
		{RuleID: "RULE-CONFLICT-007", Version: "1.0", Description: "Contradictory verdict detection across sources on the same indicator", RequiredTypes: []string{"verdict"}, OutputRel: string(RelContradicts), FindingType: "CONFLICTING_VERDICT", Limitations: "Preserves both sides unresolved; no majority voting"},
	}
}

func detID(prefix string, parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "|")))
	return prefix + "-" + hex.EncodeToString(sum[:8])
}

// EvaluateRules executes all deterministic correlation rules on g without LLM involvement.
func EvaluateRules(ctx context.Context, g *Graph) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := g.ValidateIntegrity(); err != nil {
		return err
	}
	nodeIDs := make([]string, 0, len(g.Nodes))
	for id := range g.Nodes {
		nodeIDs = append(nodeIDs, id)
	}
	sort.Strings(nodeIDs)

	// Reset derived findings/conflicts for deterministic re-evaluation
	g.Findings = nil
	g.Conflicts = nil

	// Index nodes by normalized exact keys
	bySHA := map[string][]GraphNode{}
	byDomain := map[string][]GraphNode{}
	byURL := map[string][]GraphNode{}
	byIP := map[string][]GraphNode{}
	procsByInst := map[string]GraphNode{}

	for _, id := range nodeIDs {
		n := g.Nodes[id]
		if sha := strings.ToLower(strings.TrimSpace(n.Attributes["sha256"])); len(sha) == 64 {
			bySHA[sha] = append(bySHA[sha], n)
		}
		if dom := NormalizeDomain(n.Attributes["domain"]); dom != "" {
			byDomain[dom] = append(byDomain[dom], n)
		}
		if u, ok := NormalizeURL(n.Attributes["url"]); ok {
			byURL[u] = append(byURL[u], n)
		}
		if ip, ok := NormalizeIP(n.Attributes["ip"]); ok {
			byIP[ip] = append(byIP[ip], n)
		}
		if n.NodeType == NodeProcess && strings.TrimSpace(n.Attributes["process_instance_id"]) != "" {
			procsByInst[n.Attributes["process_instance_id"]] = n
		}
	}

	correlateGroup := func(ruleID, keyLabel, keyVal string, group []GraphNode) error {
		if len(group) < 2 {
			return nil
		}
		// Deduplicate independent sources (SourceID + optional upstream Origin)
		uniqSources := map[string]bool{}
		var sourceIDs, nodeRefs, provRefs []string
		for _, n := range group {
			orig := n.Attributes["upstream_source"]
			if orig == "" {
				orig = n.SourceID
			}
			if !uniqSources[orig] {
				uniqSources[orig] = true
				sourceIDs = append(sourceIDs, orig)
			}
			nodeRefs = append(nodeRefs, n.NodeID)
			provRefs = append(provRefs, n.NodeID)
		}
		if len(uniqSources) < 2 {
			// Same source repeated does not produce cross-source corroboration
			return nil
		}
		anchor := group[0]
		for i := 1; i < len(group); i++ {
			edgeID := detID("edge", ruleID, anchor.NodeID, group[i].NodeID, keyVal)
			if err := g.AddEdge(GraphEdge{
				EdgeID:         edgeID,
				CaseID:         g.CaseID,
				AnalysisRunID:  g.AnalysisRunID,
				FromNodeID:     anchor.NodeID,
				ToNodeID:       group[i].NodeID,
				Relation:       RelMatches,
				RuleID:         ruleID,
				RuleVersion:    "1.0",
				ProvenanceRefs: []string{anchor.NodeID, group[i].NodeID},
				CreatedAt:      anchor.IngestionTimestamp,
			}); err != nil {
				return err
			}
		}

		strength := StrengthExactIndicatorMatch
		if len(uniqSources) >= 2 {
			strength = StrengthMultiSourceCorroboration
		}

		// Conflict check (RULE-CONFLICT-007)
		var malNodes, benNodes []GraphNode
		for _, n := range group {
			switch strings.ToLower(strings.TrimSpace(n.Attributes["verdict"])) {
			case "malicious":
				malNodes = append(malNodes, n)
			case "benign":
				benNodes = append(benNodes, n)
			}
		}
		var conflictIDs []string
		if len(malNodes) > 0 && len(benNodes) > 0 {
			strength = StrengthConflictingEvidence
			a, b := malNodes[0], benNodes[0]
			cid := detID("conflict", a.NodeID, b.NodeID, keyVal)
			conflictIDs = append(conflictIDs, cid)
			_ = g.AddEdge(GraphEdge{
				EdgeID: detID("edge", "RULE-CONFLICT-007", a.NodeID, b.NodeID),
				CaseID: g.CaseID, AnalysisRunID: g.AnalysisRunID,
				FromNodeID: a.NodeID, ToNodeID: b.NodeID, Relation: RelContradicts,
				RuleID: "RULE-CONFLICT-007", RuleVersion: "1.0",
				ProvenanceRefs: []string{a.NodeID, b.NodeID}, CreatedAt: a.IngestionTimestamp,
			})
			g.Conflicts = append(g.Conflicts, ConflictRecord{
				ConflictID: cid, CaseID: g.CaseID, SubjectNodeID: anchor.NodeID,
				SideANodeID: a.NodeID, SideBNodeID: b.NodeID,
				SideASource: a.SourceID, SideBSource: b.SourceID,
				Reason:         fmt.Sprintf("Contradictory verdicts (malicious vs benign) on %s=%s", keyLabel, keyVal),
				Status:         "UNRESOLVED",
				ProvenanceRefs: []string{a.NodeID, b.NodeID},
			})
		}

		g.Findings = append(g.Findings, CorrelationFinding{
			FindingID:          detID("find", ruleID, keyLabel, keyVal),
			CaseID:             g.CaseID,
			AnalysisRunID:      g.AnalysisRunID,
			RuleID:             ruleID,
			RuleVersion:        "1.0",
			FindingType:        "OBSERVED_INDICATOR_MATCH",
			Strength:           strength,
			MatchedNodeIDs:     nodeRefs,
			SourceIDs:          sourceIDs,
			UniqueSourceCount:  len(uniqSources),
			IndependentSources: len(uniqSources) >= 2,
			Explanation:        fmt.Sprintf("Exact %s match on %s across %d independent source(s)", keyLabel, keyVal, len(uniqSources)),
			CannotConclude:     "Indicator match does not prove execution, causality, or malware attribution",
			NeededEvidence:     "Direct dynamic execution telemetry and host impact confirmation",
			ConflictIDs:        conflictIDs,
			ProvenanceRefs:     provRefs,
		})
		return nil
	}

	for _, k := range sortedMapKeys(bySHA) {
		if err := correlateGroup("RULE-EXACT-HASH-001", "sha256", k, bySHA[k]); err != nil {
			return err
		}
	}
	for _, k := range sortedMapKeys(byDomain) {
		if err := correlateGroup("RULE-EXACT-DOMAIN-002", "domain", k, byDomain[k]); err != nil {
			return err
		}
	}
	for _, k := range sortedMapKeys(byURL) {
		if err := correlateGroup("RULE-EXACT-URL-003", "url", k, byURL[k]); err != nil {
			return err
		}
	}
	for _, k := range sortedMapKeys(byIP) {
		if err := correlateGroup("RULE-EXACT-IP-004", "ip", k, byIP[k]); err != nil {
			return err
		}
	}

	// Process-to-file (RULE-PROC-FILE-005) and Network-to-process (RULE-NET-PROC-006)
	for _, id := range nodeIDs {
		n := g.Nodes[id]
		instID := strings.TrimSpace(n.Attributes["process_instance_id"])
		if instID == "" {
			continue
		}
		proc, ok := procsByInst[instID]
		if !ok || proc.NodeID == n.NodeID {
			continue
		}
		if n.NodeType == NodeFile {
			if err := g.AddEdge(GraphEdge{
				EdgeID: detID("edge", "RULE-PROC-FILE-005", proc.NodeID, n.NodeID),
				CaseID: g.CaseID, AnalysisRunID: g.AnalysisRunID,
				FromNodeID: proc.NodeID, ToNodeID: n.NodeID, Relation: RelCreated,
				RuleID: "RULE-PROC-FILE-005", RuleVersion: "1.0",
				ProvenanceRefs: []string{proc.NodeID, n.NodeID}, CreatedAt: proc.IngestionTimestamp,
			}); err != nil {
				return err
			}
		} else if n.NodeType == NodeNetworkArtifact {
			if err := g.AddEdge(GraphEdge{
				EdgeID: detID("edge", "RULE-NET-PROC-006", proc.NodeID, n.NodeID),
				CaseID: g.CaseID, AnalysisRunID: g.AnalysisRunID,
				FromNodeID: proc.NodeID, ToNodeID: n.NodeID, Relation: RelCommunicatesWith,
				RuleID: "RULE-NET-PROC-006", RuleVersion: "1.0",
				ProvenanceRefs: []string{proc.NodeID, n.NodeID}, CreatedAt: proc.IngestionTimestamp,
			}); err != nil {
				return err
			}
		}
	}

	return g.ValidateIntegrity()
}

func sortedMapKeys(m map[string][]GraphNode) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
