package attack

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/correlation"
	"github.com/GAURAVVV30/Mantis/internal/ingest"
	"github.com/GAURAVVV30/Mantis/internal/interfaces"
	"github.com/GAURAVVV30/Mantis/internal/logger"
)

func testAttackConfig(t *testing.T) config.Config {
	t.Helper()
	tmp := t.TempDir()
	cfg := config.Default()
	cfg.Storage.DataDir = tmp
	cfg.Storage.TempDir = filepath.Join(tmp, "tmp")
	cfg.Storage.SamplesDir = filepath.Join(tmp, "samples")
	cfg.Storage.CasesDir = filepath.Join(tmp, "cases")
	cfg.Storage.EvidenceDir = filepath.Join(tmp, "evidence")
	cfg.Storage.ProcessingDir = filepath.Join(tmp, "processing")
	cfg.Storage.AttackDir = filepath.Join(tmp, "attack")
	return cfg
}

func sampleAttackDatasetJSON() string {
	return `{
  "schema_version": "mantis.stage11.attack-dataset/v1",
  "domain": "enterprise-attack",
  "dataset_version": "v15.1-synthetic",
  "source": "local-test-fixture",
  "techniques": [
    {"id":"T1059","name":"Command and Scripting Interpreter","tactics":["execution"],"status":"active"},
    {"id":"T1059.004","name":"Unix Shell","is_sub_technique":true,"tactics":["execution"],"status":"active"},
    {"id":"T1071","name":"Application Layer Protocol","tactics":["command-and-control"],"status":"active"},
    {"id":"T1071.004","name":"DNS","is_sub_technique":true,"tactics":["command-and-control"],"status":"active"},
    {"id":"T1105","name":"Ingress Tool Transfer","tactics":["command-and-control"],"status":"active"},
    {"id":"T1001","name":"Deprecated Technique","tactics":["command-and-control"],"status":"deprecated"},
    {"id":"T1002","name":"Revoked Technique","tactics":["exfiltration"],"status":"revoked"}
  ]
}`
}

func TestDatasetValidationImportAndSecurityBounds(t *testing.T) {
	ctx := context.Background()
	cfg := testAttackConfig(t)
	store, err := NewDatasetStore(cfg)
	if err != nil {
		t.Fatalf("NewDatasetStore: %v", err)
	}

	// No dataset imported yet
	st, err := store.Status()
	if err != nil || st.Loaded {
		t.Fatalf("expected unloaded status, got %+v (err=%v)", st, err)
	}
	if _, err := store.ActiveDataset(); !errors.Is(err, ErrDatasetNotLoaded) {
		t.Fatalf("expected ErrDatasetNotLoaded, got %v", err)
	}

	// Valid MANTIS JSON dataset
	validPath := filepath.Join(t.TempDir(), "attack.json")
	_ = os.WriteFile(validPath, []byte(sampleAttackDatasetJSON()), 0o600)
	ds, err := store.ImportDatasetFile(ctx, validPath)
	if err != nil {
		t.Fatalf("ImportDatasetFile: %v", err)
	}
	if ds.TechniqueCount != 7 || ds.SubTechCount != 2 || ds.DeprecatedCount != 1 || ds.RevokedCount != 1 || ds.ContentSHA256 == "" {
		t.Fatalf("unexpected dataset summary: %+v", ds)
	}

	// STIX 2.1 bundle import
	stixPath := filepath.Join(t.TempDir(), "stix-attack.json")
	_ = os.WriteFile(stixPath, []byte(`{
  "type":"bundle",
  "id":"bundle--attack-test",
  "objects":[
    {"type":"x-mitre-collection","name":"Enterprise ATT&CK","x_mitre_version":"14.1"},
    {"type":"attack-pattern","name":"Command and Scripting Interpreter","external_references":[{"source_name":"mitre-attack","external_id":"T1059"}],"kill_chain_phases":[{"kill_chain_name":"mitre-attack","phase_name":"execution"}]}
  ]
}`), 0o600)
	if _, err := store.ValidateDatasetFile(stixPath); err != nil {
		t.Fatalf("ValidateDatasetFile STIX: %v", err)
	}

	// Reject missing parent for sub-technique
	badParent := filepath.Join(t.TempDir(), "bad-parent.json")
	_ = os.WriteFile(badParent, []byte(`{
  "schema_version":"mantis.stage11.attack-dataset/v1",
  "domain":"enterprise-attack",
  "dataset_version":"v1",
  "techniques":[{"id":"T1059.004","name":"Unix Shell","is_sub_technique":true}]
}`), 0o600)
	if _, err := store.ValidateDatasetFile(badParent); err == nil {
		t.Fatalf("expected missing parent rejection")
	}

	// Reject invalid technique ID & duplicate ID
	badID := filepath.Join(t.TempDir(), "bad-id.json")
	_ = os.WriteFile(badID, []byte(`{
  "schema_version":"mantis.stage11.attack-dataset/v1",
  "domain":"enterprise-attack",
  "dataset_version":"v1",
  "techniques":[{"id":"INVALID","name":"Bad"}]
}`), 0o600)
	if _, err := store.ValidateDatasetFile(badID); err == nil {
		t.Fatalf("expected invalid technique ID rejection")
	}

	dupID := filepath.Join(t.TempDir(), "dup-id.json")
	_ = os.WriteFile(dupID, []byte(`{
  "schema_version":"mantis.stage11.attack-dataset/v1",
  "domain":"enterprise-attack",
  "dataset_version":"v1",
  "techniques":[{"id":"T1059","name":"A"},{"id":"T1059","name":"B"}]
}`), 0o600)
	if _, err := store.ValidateDatasetFile(dupID); err == nil {
		t.Fatalf("expected duplicate technique ID rejection")
	}

	// Reject traversal, symlink, and oversized file
	if _, err := store.ValidateDatasetFile("../escape.json"); err == nil {
		t.Fatalf("expected traversal rejection")
	}
	symPath := filepath.Join(t.TempDir(), "sym.json")
	if os.Symlink(validPath, symPath) == nil {
		if _, err := store.ValidateDatasetFile(symPath); err == nil {
			t.Fatalf("expected symlink rejection")
		}
	}
	cfgSmall := cfg
	cfgSmall.Attack.MaxDatasetBytes = 32
	smallStore, _ := NewDatasetStore(cfgSmall)
	if _, err := smallStore.ValidateDatasetFile(validPath); err == nil {
		t.Fatalf("expected oversized dataset rejection")
	}
}

func TestMapperDeterministicRulesAISuggestionsAndProvenance(t *testing.T) {
	ctx := context.Background()
	cfg := testAttackConfig(t)
	dsStore, err := NewDatasetStore(cfg)
	if err != nil {
		t.Fatalf("NewDatasetStore: %v", err)
	}
	dsPath := filepath.Join(t.TempDir(), "attack.json")
	_ = os.WriteFile(dsPath, []byte(sampleAttackDatasetJSON()), 0o600)
	if _, err := dsStore.ImportDatasetFile(ctx, dsPath); err != nil {
		t.Fatalf("ImportDatasetFile: %v", err)
	}

	log, _ := logger.New(cfg.Logging, &bytes.Buffer{})
	ingSvc, err := ingest.NewService(cfg, log)
	if err != nil {
		t.Fatalf("ingest.NewService: %v", err)
	}
	samplePath := filepath.Join(t.TempDir(), "sample.bin")
	_ = os.WriteFile(samplePath, []byte("\x7fELF-stage11-map"), 0o600)
	ingRes, err := ingSvc.IngestFile(ctx, samplePath)
	if err != nil {
		t.Fatalf("IngestFile: %v", err)
	}

	execID := "exec-s11-map"
	procDir := filepath.Join(cfg.Storage.ProcessingDir, "executions", execID)
	_ = os.MkdirAll(procDir, 0o750)
	events := []correlation.NormalizedEvent{
		{
			NormalizedID:     "n1",
			CaseID:           ingRes.Case.ID,
			ExecutionID:      interfaces.ExecutionID(execID),
			SourceEvidenceID: ingRes.EvidenceID,
			Category:         "process",
			Subtype:          "exec",
			Attributes:       map[string]string{"command": "/bin/sh -c id"},
		},
		{
			NormalizedID:     "n2",
			CaseID:           ingRes.Case.ID,
			ExecutionID:      interfaces.ExecutionID(execID),
			SourceEvidenceID: ingRes.EvidenceID,
			Category:         "network",
			DNSQuery:         "probe.stage11.test",
		},
		{
			NormalizedID:     "n3",
			CaseID:           ingRes.Case.ID,
			ExecutionID:      interfaces.ExecutionID(execID),
			SourceEvidenceID: ingRes.EvidenceID,
			Category:         "unknown_custom",
			Subtype:          "noop",
		},
	}
	rawEv, _ := json.Marshal(events)
	_ = os.WriteFile(filepath.Join(procDir, "normalized-events.json"), rawEv, 0o600)

	mapper := NewMapper(cfg, dsStore, ingSvc.Evidence())
	suggestions := []AISuggestion{
		{AnalysisID: "ai-1", TechniqueID: "T1105", EvidenceRefs: []string{string(ingRes.EvidenceID)}, Rationale: "AI proposed file transfer"},
		{AnalysisID: "ai-2", TechniqueID: "T9999", EvidenceRefs: []string{string(ingRes.EvidenceID)}, Rationale: "Fake technique"},
		{AnalysisID: "ai-3", TechniqueID: "T1059", EvidenceRefs: []string{"EVD-NONEXISTENT"}, Rationale: "Fake citation"},
		{AnalysisID: "ai-4", TechniqueID: "T1001", EvidenceRefs: []string{string(ingRes.EvidenceID)}, Rationale: "Deprecated technique"},
	}

	ms, err := mapper.MapExecution(ctx, string(ingRes.Case.ID), execID, suggestions)
	if err != nil {
		t.Fatalf("MapExecution: %v", err)
	}
	if len(ms.Mappings) != 3 { // T1059.004, T1071.004, and validated AI T1105
		t.Fatalf("expected 3 validated mappings, got %d: %+v", len(ms.Mappings), ms.Mappings)
	}
	if len(ms.RejectedSuggestions) != 3 {
		t.Fatalf("expected 3 rejected AI suggestions, got %+v", ms.RejectedSuggestions)
	}
	for _, mp := range ms.Mappings {
		if mp.Method == MethodAISuggestion && mp.Classification != ClassInferred {
			t.Fatalf("AI suggestion must remain inferred, got %s", mp.Classification)
		}
		if mp.TechniqueName == "" || !strings.HasPrefix(mp.DatasetVersion, "v15.1") {
			t.Fatalf("missing dataset provenance on mapping: %+v", mp)
		}
	}
	if ms.DerivedEvidenceID == "" {
		t.Fatalf("expected derived evidence ID")
	}
	if err := ingSvc.Evidence().Verify(ctx, interfaces.EvidenceID(ms.DerivedEvidenceID)); err != nil {
		t.Fatalf("derived mapping evidence verify failed: %v", err)
	}
}
