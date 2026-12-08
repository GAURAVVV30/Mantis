package evidencegraph

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
	"time"
)

var validNodeTypes = map[NodeType]bool{
	NodeObservedArtifact: true, NodeStaticResult: true, NodeTelemetryEvent: true,
	NodeNetworkArtifact: true, NodeFile: true, NodeProcess: true,
	NodeRegistryArtifact: true, NodeDomain: true, NodeIPAddress: true,
	NodeURL: true, NodeHash: true, NodeCTIRecord: true, NodeRAGDocument: true,
	NodeAnalystHypothesis: true, NodeCorrelationResult: true, NodeVerifiedFinding: true,
	NodeAnalysisRun: true, NodeCase: true,
}

var validRelations = map[RelationType]bool{
	RelObservedIn: true, RelDerivedFrom: true, RelReferences: true, RelMatches: true,
	RelCommunicatesWith: true, RelCreated: true, RelModified: true, RelExecuted: true,
	RelCorrelatedWith: true, RelSupports: true, RelContradicts: true,
	RelHypothesizes: true, RelAttributedTo: true,
}

// NewGraph constructs an empty case-scoped Graph.
func NewGraph(caseID, runID string) (*Graph, error) {
	if strings.TrimSpace(caseID) == "" || strings.TrimSpace(runID) == "" {
		return nil, fmt.Errorf("case_id and analysis_run_id are required")
	}
	return &Graph{
		SchemaVersion:   GraphSchemaVersion,
		CaseID:          caseID,
		AnalysisRunID:   runID,
		Nodes:           make(map[string]GraphNode),
		IntegrityStatus: "VALID",
	}, nil
}

// ComputeNodeDigest deterministically hashes canonical node identity and attributes.
func ComputeNodeDigest(n GraphNode) string {
	keys := make([]string, 0, len(n.Attributes))
	for k := range n.Attributes {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString(n.NodeID)
	b.WriteByte('|')
	b.WriteString(n.CaseID)
	b.WriteByte('|')
	b.WriteString(string(n.NodeType))
	b.WriteByte('|')
	b.WriteString(n.SourceID)
	for _, k := range keys {
		b.WriteByte('|')
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(n.Attributes[k])
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

// ComputeEdgeDigest deterministically hashes an edge and its provenance.
func ComputeEdgeDigest(e GraphEdge) string {
	raw := fmt.Sprintf("%s|%s|%s|%s|%s|%s|%s", e.EdgeID, e.CaseID, e.FromNodeID, e.ToNodeID, e.Relation, e.RuleID, strings.Join(e.ProvenanceRefs, ","))
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// AddNode validates, normalizes, and inserts a GraphNode into the case-scoped graph.
func (g *Graph) AddNode(n GraphNode) error {
	if strings.TrimSpace(n.NodeID) == "" {
		return fmt.Errorf("node_id must not be empty")
	}
	if !validNodeTypes[n.NodeType] {
		return fmt.Errorf("invalid node_type %q", n.NodeType)
	}
	if n.CaseID != g.CaseID {
		return fmt.Errorf("CROSS_CASE_DENIED: node case_id %q != graph case_id %q", n.CaseID, g.CaseID)
	}
	if n.AnalysisRunID != "" && n.AnalysisRunID != g.AnalysisRunID {
		return fmt.Errorf("CROSS_RUN_DENIED: node run_id %q != graph run_id %q", n.AnalysisRunID, g.AnalysisRunID)
	}
	if strings.TrimSpace(n.SourceID) == "" || strings.TrimSpace(n.SourceType) == "" {
		return fmt.Errorf("MISSING_PROVENANCE: node %q requires source_id and source_type", n.NodeID)
	}
	if n.IngestionTimestamp.IsZero() {
		n.IngestionTimestamp = time.Now().UTC()
	} else {
		n.IngestionTimestamp = n.IngestionTimestamp.UTC()
	}
	if n.SourceTimestamp != nil {
		ts := n.SourceTimestamp.UTC()
		if ts.After(time.Now().UTC().Add(24 * time.Hour)) {
			return fmt.Errorf("INVALID_TIMESTAMP: node %q source_timestamp is in the future", n.NodeID)
		}
		n.SourceTimestamp = &ts
	}
	n.SchemaVersion = GraphSchemaVersion
	expected := ComputeNodeDigest(n)
	if strings.TrimSpace(n.ContentDigest) == "" {
		n.ContentDigest = expected
	} else if !strings.EqualFold(n.ContentDigest, expected) {
		return fmt.Errorf("DIGEST_MISMATCH: node %q content_digest mismatch", n.NodeID)
	}
	if existing, exists := g.Nodes[n.NodeID]; exists {
		if existing.ContentDigest != n.ContentDigest {
			return fmt.Errorf("DUPLICATE_NODE_CONFLICT: node %q already exists with different digest", n.NodeID)
		}
		return nil
	}
	g.Nodes[n.NodeID] = n
	return nil
}

// AddEdge validates references, relation, provenance, and inserts a GraphEdge.
func (g *Graph) AddEdge(e GraphEdge) error {
	if strings.TrimSpace(e.EdgeID) == "" {
		return fmt.Errorf("edge_id must not be empty")
	}
	if !validRelations[e.Relation] {
		return fmt.Errorf("invalid relation %q", e.Relation)
	}
	if e.CaseID != g.CaseID {
		return fmt.Errorf("CROSS_CASE_DENIED: edge case_id %q != graph case_id %q", e.CaseID, g.CaseID)
	}
	if _, ok := g.Nodes[e.FromNodeID]; !ok {
		return fmt.Errorf("DANGLING_EDGE: from_node_id %q not found", e.FromNodeID)
	}
	if _, ok := g.Nodes[e.ToNodeID]; !ok {
		return fmt.Errorf("DANGLING_EDGE: to_node_id %q not found", e.ToNodeID)
	}
	if len(e.ProvenanceRefs) == 0 {
		return fmt.Errorf("MISSING_PROVENANCE: edge %q requires provenance_refs", e.EdgeID)
	}
	if e.CreatedAt.IsZero() {
		e.CreatedAt = time.Now().UTC()
	}
	expected := ComputeEdgeDigest(e)
	if strings.TrimSpace(e.ContentDigest) == "" {
		e.ContentDigest = expected
	} else if !strings.EqualFold(e.ContentDigest, expected) {
		return fmt.Errorf("DIGEST_MISMATCH: edge %q content_digest mismatch", e.EdgeID)
	}
	for _, cur := range g.Edges {
		if cur.EdgeID == e.EdgeID {
			return nil
		}
	}
	g.Edges = append(g.Edges, e)
	return nil
}

// ValidateIntegrity checks all nodes, edges, digests, and case boundaries.
func (g *Graph) ValidateIntegrity() error {
	for id, n := range g.Nodes {
		if n.NodeID != id || !validNodeTypes[n.NodeType] || n.CaseID != g.CaseID {
			g.IntegrityStatus = "CORRUPTED"
			return fmt.Errorf("INVALID_NODE: %q", id)
		}
		if !strings.EqualFold(n.ContentDigest, ComputeNodeDigest(n)) {
			g.IntegrityStatus = "TAMPERED"
			return fmt.Errorf("TAMPERED_NODE_DIGEST: %q", id)
		}
	}
	for _, e := range g.Edges {
		if !validRelations[e.Relation] || e.CaseID != g.CaseID {
			g.IntegrityStatus = "CORRUPTED"
			return fmt.Errorf("INVALID_EDGE: %q", e.EdgeID)
		}
		if _, ok := g.Nodes[e.FromNodeID]; !ok {
			g.IntegrityStatus = "CORRUPTED"
			return fmt.Errorf("DANGLING_EDGE: %q -> %q", e.EdgeID, e.FromNodeID)
		}
		if _, ok := g.Nodes[e.ToNodeID]; !ok {
			g.IntegrityStatus = "CORRUPTED"
			return fmt.Errorf("DANGLING_EDGE: %q -> %q", e.EdgeID, e.ToNodeID)
		}
		if len(e.ProvenanceRefs) == 0 {
			g.IntegrityStatus = "CORRUPTED"
			return fmt.Errorf("MISSING_EDGE_PROVENANCE: %q", e.EdgeID)
		}
		if !strings.EqualFold(e.ContentDigest, ComputeEdgeDigest(e)) {
			g.IntegrityStatus = "TAMPERED"
			return fmt.Errorf("TAMPERED_EDGE_DIGEST: %q", e.EdgeID)
		}
	}
	g.IntegrityStatus = "VALID"
	g.GraphDigest = g.ComputeGraphDigest()
	return nil
}

// ComputeGraphDigest returns a deterministic SHA-256 over sorted node/edge digests.
func (g *Graph) ComputeGraphDigest() string {
	type snap struct {
		Schema string               `json:"s"`
		CaseID string               `json:"c"`
		Nodes  map[string]GraphNode `json:"n"`
		Edges  []GraphEdge          `json:"e"`
	}
	b, _ := json.Marshal(snap{Schema: g.SchemaVersion, CaseID: g.CaseID, Nodes: g.Nodes, Edges: g.Edges})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// NormalizeDomain performs conservative DNS normalization without inventing equivalence.
func NormalizeDomain(raw string) string {
	d := strings.TrimSpace(strings.ToLower(raw))
	d = strings.TrimSuffix(d, ".")
	return d
}

// NormalizeIP normalizes IPv4/IPv6 addresses strictly via net.ParseIP.
func NormalizeIP(raw string) (string, bool) {
	ip := net.ParseIP(strings.TrimSpace(raw))
	if ip == nil {
		return "", false
	}
	return ip.String(), true
}

// NormalizeURL preserves scheme, host (lowercased), port, path, and query without stripping security-relevant parts.
func NormalizeURL(raw string) (string, bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", false
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	return u.String(), true
}
