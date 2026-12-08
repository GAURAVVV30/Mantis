package evidencegraph

import (
	"context"
	"fmt"
	"time"
)

const (
	MaxQueryDepth = 5
	MaxQueryNodes = 256
)

// QueryEngine provides bounded, case-isolated graph queries without arbitrary traversal.
type QueryEngine struct {
	Graph *Graph
}

func (q *QueryEngine) authorize(caseID string) error {
	if q == nil || q.Graph == nil {
		return fmt.Errorf("graph not loaded")
	}
	if caseID == "" || caseID != q.Graph.CaseID {
		return fmt.Errorf("CROSS_CASE_DENIED: unauthorized case %q", caseID)
	}
	return nil
}

func (q *QueryEngine) GetNode(caseID, nodeID string) (GraphNode, error) {
	if err := q.authorize(caseID); err != nil {
		return GraphNode{}, err
	}
	n, ok := q.Graph.Nodes[nodeID]
	if !ok {
		return GraphNode{}, fmt.Errorf("node %q not found", nodeID)
	}
	return n, nil
}

func (q *QueryEngine) NodesByCase(caseID string) ([]GraphNode, error) {
	if err := q.authorize(caseID); err != nil {
		return nil, err
	}
	out := make([]GraphNode, 0, len(q.Graph.Nodes))
	for _, n := range q.Graph.Nodes {
		out = append(out, n)
		if len(out) >= MaxQueryNodes {
			break
		}
	}
	return out, nil
}

func (q *QueryEngine) NodesByType(caseID string, nt NodeType) ([]GraphNode, error) {
	if err := q.authorize(caseID); err != nil {
		return nil, err
	}
	var out []GraphNode
	for _, n := range q.Graph.Nodes {
		if n.NodeType == nt {
			out = append(out, n)
			if len(out) >= MaxQueryNodes {
				break
			}
		}
	}
	return out, nil
}

func (q *QueryEngine) NodesBySource(caseID, sourceID string) ([]GraphNode, error) {
	if err := q.authorize(caseID); err != nil {
		return nil, err
	}
	var out []GraphNode
	for _, n := range q.Graph.Nodes {
		if n.SourceID == sourceID {
			out = append(out, n)
			if len(out) >= MaxQueryNodes {
				break
			}
		}
	}
	return out, nil
}

func (q *QueryEngine) RelationshipsByNode(caseID, nodeID string) ([]GraphEdge, error) {
	if err := q.authorize(caseID); err != nil {
		return nil, err
	}
	var out []GraphEdge
	for _, e := range q.Graph.Edges {
		if e.FromNodeID == nodeID || e.ToNodeID == nodeID {
			out = append(out, e)
		}
	}
	return out, nil
}

func (q *QueryEngine) DirectNeighbors(caseID, nodeID string) ([]GraphNode, error) {
	edges, err := q.RelationshipsByNode(caseID, nodeID)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{nodeID: true}
	var out []GraphNode
	for _, e := range edges {
		next := e.ToNodeID
		if next == nodeID {
			next = e.FromNodeID
		}
		if !seen[next] {
			seen[next] = true
			if n, ok := q.Graph.Nodes[next]; ok {
				out = append(out, n)
			}
		}
	}
	return out, nil
}

// BoundedPaths performs cycle-safe BFS up to maxDepth (capped at MaxQueryDepth) and maxNodes.
func (q *QueryEngine) BoundedPaths(ctx context.Context, caseID, startID, targetID string, maxDepth int) ([][]string, error) {
	if err := q.authorize(caseID); err != nil {
		return nil, err
	}
	if maxDepth <= 0 || maxDepth > MaxQueryDepth {
		maxDepth = MaxQueryDepth
	}
	qCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	queue := [][]string{{startID}}
	var paths [][]string
	visitedNodes := 0
	for len(queue) > 0 {
		if err := qCtx.Err(); err != nil {
			return paths, err
		}
		path := queue[0]
		queue = queue[1:]
		last := path[len(path)-1]
		if last == targetID {
			paths = append(paths, path)
			continue
		}
		if len(path) >= maxDepth+1 {
			continue
		}
		neighbors, err := q.DirectNeighbors(caseID, last)
		if err != nil {
			return nil, err
		}
		for _, nb := range neighbors {
			inPath := false
			for _, p := range path {
				if p == nb.NodeID {
					inPath = true
					break
				}
			}
			if inPath {
				continue
			}
			visitedNodes++
			if visitedNodes > MaxQueryNodes {
				return paths, fmt.Errorf("QUERY_LIMIT_EXCEEDED: max nodes (%d) reached", MaxQueryNodes)
			}
			nextPath := append(append([]string(nil), path...), nb.NodeID)
			queue = append(queue, nextPath)
		}
	}
	return paths, nil
}

func (q *QueryEngine) FindingsByNode(caseID, nodeID string) ([]CorrelationFinding, error) {
	if err := q.authorize(caseID); err != nil {
		return nil, err
	}
	var out []CorrelationFinding
	for _, f := range q.Graph.Findings {
		for _, id := range f.MatchedNodeIDs {
			if id == nodeID {
				out = append(out, f)
				break
			}
		}
	}
	return out, nil
}

func (q *QueryEngine) ConflictsByFinding(caseID, findingID string) ([]ConflictRecord, error) {
	if err := q.authorize(caseID); err != nil {
		return nil, err
	}
	var want map[string]bool
	for _, f := range q.Graph.Findings {
		if f.FindingID == findingID {
			want = make(map[string]bool, len(f.ConflictIDs))
			for _, cid := range f.ConflictIDs {
				want[cid] = true
			}
			break
		}
	}
	var out []ConflictRecord
	for _, c := range q.Graph.Conflicts {
		if want[c.ConflictID] {
			out = append(out, c)
		}
	}
	return out, nil
}

func (q *QueryEngine) GraphProvenance(caseID string) ([]string, error) {
	if err := q.authorize(caseID); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []string
	for _, n := range q.Graph.Nodes {
		if !seen[n.SourceID] {
			seen[n.SourceID] = true
			out = append(out, n.SourceID)
		}
	}
	return out, nil
}
