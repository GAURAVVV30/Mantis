package evidencegraph

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func safeGraphPath(dir, caseID string) (string, error) {
	if strings.TrimSpace(caseID) == "" || strings.Contains(caseID, "..") || strings.ContainsAny(caseID, "/\\") {
		return "", fmt.Errorf("UNSAFE_CASE_ID: %q", caseID)
	}
	cleanDir := filepath.Clean(dir)
	target := filepath.Join(cleanDir, caseID+".graph.json")
	if !strings.HasPrefix(target, cleanDir+string(filepath.Separator)) && cleanDir != "." {
		return "", fmt.Errorf("PATH_TRAVERSAL_REJECTED: %q", target)
	}
	return target, nil
}

// Save atomically persists a validated Graph with crash-safe temp+fsync+rename.
func Save(dir string, g *Graph) error {
	if g == nil {
		return fmt.Errorf("graph is nil")
	}
	if err := g.ValidateIntegrity(); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Clean(dir), 0o750); err != nil {
		return err
	}
	target, err := safeGraphPath(dir, g.CaseID)
	if err != nil {
		return err
	}
	raw, err := json.MarshalIndent(g, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Clean(dir), ".graph-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, target)
}

// Load reads a persisted Graph and verifies its schema, graph digest, and node/edge integrity.
// It refuses to silently repair corrupted evidence.
func Load(dir, caseID string) (*Graph, error) {
	target, err := safeGraphPath(dir, caseID)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(target)
	if err != nil {
		return nil, err
	}
	var g Graph
	if err := json.Unmarshal(raw, &g); err != nil {
		return nil, fmt.Errorf("CORRUPTED_GRAPH_JSON: %w", err)
	}
	if g.SchemaVersion != GraphSchemaVersion {
		return nil, fmt.Errorf("UNSUPPORTED_GRAPH_SCHEMA: %q", g.SchemaVersion)
	}
	if g.CaseID != caseID {
		return nil, fmt.Errorf("CROSS_CASE_DENIED: file case_id %q != requested %q", g.CaseID, caseID)
	}
	recordedDigest := g.GraphDigest
	if err := g.ValidateIntegrity(); err != nil {
		return nil, fmt.Errorf("GRAPH_INTEGRITY_FAILED: %w", err)
	}
	if recordedDigest != "" && recordedDigest != g.GraphDigest {
		return nil, fmt.Errorf("GRAPH_DIGEST_TAMPERED: recorded %s != computed %s", recordedDigest, g.GraphDigest)
	}
	return &g, nil
}
