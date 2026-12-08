package mantis_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/acceptance"
	"github.com/GAURAVVV30/Mantis/internal/app"
	"github.com/GAURAVVV30/Mantis/internal/cli"
	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/evidencegraph"
	"github.com/GAURAVVV30/Mantis/internal/report"
)

func TestStage34EvidenceGraphRulesIntegrityAndSecurity(t *testing.T) {
	ctx := context.Background()
	const caseID = "CASE-S34-TEST"
	const runID = "INV-S34-TEST"

	g, err := evidencegraph.NewGraph(caseID, runID)
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	now := time.Now().UTC()
	sha := strings.Repeat("b", 64)

	// 1. Cross-case node rejected
	if err := g.AddNode(evidencegraph.GraphNode{
		NodeID: "bad-case", CaseID: "OTHER-CASE", AnalysisRunID: runID, NodeType: evidencegraph.NodeFile,
		SourceType: "t", SourceID: "s", IngestionTimestamp: now,
	}); err == nil || !strings.Contains(err.Error(), "CROSS_CASE_DENIED") {
		t.Fatalf("expected CROSS_CASE_DENIED, got %v", err)
	}

	// 2. Cross-run node rejected
	if err := g.AddNode(evidencegraph.GraphNode{
		NodeID: "bad-run", CaseID: caseID, AnalysisRunID: "OTHER-RUN", NodeType: evidencegraph.NodeFile,
		SourceType: "t", SourceID: "s", IngestionTimestamp: now,
	}); err == nil || !strings.Contains(err.Error(), "CROSS_RUN_DENIED") {
		t.Fatalf("expected CROSS_RUN_DENIED, got %v", err)
	}

	// 3. Invalid node type, missing provenance, and future timestamp rejected
	if err := g.AddNode(evidencegraph.GraphNode{
		NodeID: "bad-type", CaseID: caseID, AnalysisRunID: runID, NodeType: "UNSUPPORTED_TYPE",
		SourceType: "t", SourceID: "s", IngestionTimestamp: now,
	}); err == nil {
		t.Fatalf("expected invalid node_type rejection")
	}
	if err := g.AddNode(evidencegraph.GraphNode{
		NodeID: "no-prov", CaseID: caseID, AnalysisRunID: runID, NodeType: evidencegraph.NodeFile,
		IngestionTimestamp: now,
	}); err == nil {
		t.Fatalf("expected missing provenance rejection")
	}
	future := now.Add(72 * time.Hour)
	if err := g.AddNode(evidencegraph.GraphNode{
		NodeID: "future-ts", CaseID: caseID, AnalysisRunID: runID, NodeType: evidencegraph.NodeFile,
		SourceType: "t", SourceID: "s", SourceTimestamp: &future, IngestionTimestamp: now,
	}); err == nil {
		t.Fatalf("expected future source_timestamp rejection")
	}

	// 4. Duplicate source must NOT count as independent corroboration
	for _, id := range []string{"dup-1", "dup-2"} {
		if err := g.AddNode(evidencegraph.GraphNode{
			NodeID: id, CaseID: caseID, AnalysisRunID: runID, NodeType: evidencegraph.NodeCTIRecord,
			SourceType: "cti", SourceID: "same-source", IngestionTimestamp: now,
			Attributes: map[string]string{"sha256": sha},
		}); err != nil {
			t.Fatalf("AddNode %s: %v", id, err)
		}
	}
	if err := evidencegraph.EvaluateRules(ctx, g); err != nil {
		t.Fatalf("EvaluateRules (dup): %v", err)
	}
	if len(g.Findings) != 0 {
		t.Fatalf("expected 0 findings when only 1 unique source exists, got %+v", g.Findings)
	}

	// 5. Independent contradictory source creates CONFLICTING_EVIDENCE + ConflictRecord (UNRESOLVED)
	if err := g.AddNode(evidencegraph.GraphNode{
		NodeID: "obs-1", CaseID: caseID, AnalysisRunID: runID, NodeType: evidencegraph.NodeObservedArtifact,
		SourceType: "intake", SourceID: "intake-local", IngestionTimestamp: now,
		Attributes: map[string]string{"sha256": sha, "verdict": "benign"},
	}); err != nil {
		t.Fatalf("AddNode obs-1: %v", err)
	}
	if err := g.AddNode(evidencegraph.GraphNode{
		NodeID: "cti-mal", CaseID: caseID, AnalysisRunID: runID, NodeType: evidencegraph.NodeCTIRecord,
		SourceType: "cti", SourceID: "other-cti", IngestionTimestamp: now,
		Attributes: map[string]string{"sha256": sha, "verdict": "malicious"},
	}); err != nil {
		t.Fatalf("AddNode cti-mal: %v", err)
	}
	if err := evidencegraph.EvaluateRules(ctx, g); err != nil {
		t.Fatalf("EvaluateRules (conflict): %v", err)
	}
	if len(g.Findings) != 1 || g.Findings[0].Strength != evidencegraph.StrengthConflictingEvidence || len(g.Conflicts) != 1 {
		t.Fatalf("expected CONFLICTING_EVIDENCE finding + 1 unresolved conflict, got findings=%+v conflicts=%+v", g.Findings, g.Conflicts)
	}

	// 6. Dangling edge rejected
	if err := g.AddEdge(evidencegraph.GraphEdge{
		EdgeID: "e-dangle", CaseID: caseID, AnalysisRunID: runID,
		FromNodeID: "obs-1", ToNodeID: "missing-node", Relation: evidencegraph.RelMatches,
		ProvenanceRefs: []string{"obs-1"},
	}); err == nil || !strings.Contains(err.Error(), "DANGLING_EDGE") {
		t.Fatalf("expected DANGLING_EDGE, got %v", err)
	}

	// 7. Persistence + Tamper detection + Path traversal rejection
	dir := t.TempDir()
	if err := evidencegraph.Save(dir, g); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if _, err := evidencegraph.Load(dir, "../escape"); err == nil {
		t.Fatalf("expected path traversal rejection on Load")
	}
	// Tamper persisted file and verify Load fails closed (never silently repairs)
	p := filepath.Join(dir, caseID+".graph.json")
	raw, _ := os.ReadFile(p)
	tampered := strings.Replace(string(raw), "intake-local", "tampered-source", 1)
	_ = os.WriteFile(p, []byte(tampered), 0o600)
	if _, err := evidencegraph.Load(dir, caseID); err == nil {
		t.Fatalf("expected tampered graph load to fail closed")
	}

	// 8. XXE rejection still active
	if err := report.ValidateXMLBytes([]byte(`<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><r>&e;</r>`), 4096); err == nil {
		t.Fatalf("expected XXE rejection")
	}
}

func TestStage34CLIAndAcceptanceDeterminism(t *testing.T) {
	ctx := context.Background()
	var stdout, stderr bytes.Buffer

	if code := cli.Execute(ctx, []string{"stage34", "--help"}, &stdout, &stderr, os.Getenv, app.BuildInfo{Version: "34.0-test"}); code != 0 {
		t.Fatalf("stage34 --help exited %d: %s", code, stderr.String())
	}

	for _, sub := range []string{"graph", "correlate", "acceptance"} {
		stdout.Reset()
		stderr.Reset()
		if code := cli.Execute(ctx, []string{"stage34", sub, "--offline"}, &stdout, &stderr, os.Getenv, app.BuildInfo{Version: "34.0-test"}); code != 0 {
			t.Fatalf("stage34 %s --offline exited %d: %s", sub, code, stderr.String())
		}
	}

	// Verify deterministic repeatability of GraphDigest across two independent offline evaluations
	r1 := acceptance.EvaluateStage34(ctx, config.Default(), os.Getenv, "34.0-test", acceptance.RAGValidationOptions{Mode: acceptance.RAGModeOffline})
	r2 := acceptance.EvaluateStage34(ctx, config.Default(), os.Getenv, "34.0-test", acceptance.RAGValidationOptions{Mode: acceptance.RAGModeOffline})
	if r1.GraphDigest == "" || r1.GraphDigest != r2.GraphDigest {
		t.Fatalf("expected deterministic GraphDigest across runs, got %q vs %q", r1.GraphDigest, r2.GraphDigest)
	}
	if r1.LiveValidated {
		t.Fatalf("offline Stage 34 acceptance must never set live_validated=true")
	}
}

func FuzzStage34GraphLoadAndNormalization(f *testing.F) {
	f.Add(`{"schema_version":"mantis.evidencegraph/v1","case_id":"c1"}`, "Example.COM.")
	f.Add(`{broken`, "https://example.com/a?b=1")

	f.Fuzz(func(t *testing.T, rawJSON, rawInd string) {
		dir := t.TempDir()
		_ = os.WriteFile(filepath.Join(dir, "c1.graph.json"), []byte(rawJSON), 0o600)
		_, _ = evidencegraph.Load(dir, "c1")
		_ = evidencegraph.NormalizeDomain(rawInd)
		_, _ = evidencegraph.NormalizeIP(rawInd)
		_, _ = evidencegraph.NormalizeURL(rawInd)
	})
}
