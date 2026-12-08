package tools

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/GAURAVVV30/Mantis/internal/cases"
	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/evidence"
	"github.com/GAURAVVV30/Mantis/internal/intel"
	"github.com/GAURAVVV30/Mantis/internal/interfaces"
	"github.com/GAURAVVV30/Mantis/internal/sample"
	"github.com/GAURAVVV30/Mantis/internal/yara"
)

func TestToolRegistryValidationConfinementAndPersistence(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	cfg := config.Default()
	cfg.Storage.DataDir = root
	cfg.Storage.TempDir = filepath.Join(root, "tmp")
	cfg.Storage.SamplesDir = filepath.Join(root, "samples")
	cfg.Storage.CasesDir = filepath.Join(root, "cases")
	cfg.Storage.EvidenceDir = filepath.Join(root, "evidence")
	cfg.Storage.AIDir = filepath.Join(root, "ai")
	cfg.Storage.IntelDir = filepath.Join(root, "intel")

	_ = os.MkdirAll(cfg.Storage.SamplesDir, 0o750)
	payload := []byte("BENIGN_TOOL_TEST_PAYLOAD")
	fpath := filepath.Join(cfg.Storage.SamplesDir, "benign.bin")
	_ = os.WriteFile(fpath, payload, 0o400)
	sum := sha256.Sum256(payload)
	sumHex := hex.EncodeToString(sum[:])

	caseMgr, _ := cases.NewManager(cfg.Storage.CasesDir)
	caseRec, err := caseMgr.RegisterSample(ctx, cases.RegisterRequest{
		OriginalFilename: "benign.bin",
		StoredSample: sample.StoredSample{
			SHA256: sumHex, SizeBytes: int64(len(payload)), StoragePath: fpath,
			Identification: sample.Identification{DetectedType: "text", DetectedMIME: "text/plain"},
		},
		IngestionSource: "tool_test",
	})
	if err != nil {
		t.Fatalf("RegisterSample: %v", err)
	}
	evRepo, _ := evidence.NewStore(cfg.Storage.EvidenceDir, cfg.Storage.TempDir, cfg.Evidence.MaxEvidenceBytes, cfg.Evidence.RetentionDays, caseMgr)
	intelStore, _ := intel.NewStore(cfg)
	cr, _ := yara.ParseRule(`rule Benign_Test { strings: $a = "BENIGN_TOOL_TEST" condition: $a }`, "local", "v1")

	reg := NewRegistry(cfg, evRepo, intelStore, nil, nil, nil, nil, []*yara.CompiledRule{cr})
	execCtx := ExecutionContext{
		InvestigationID: "inv-tool-test",
		CaseID:          string(caseRec.ID),
		AuthorizedBy:    "analyst-test",
		ApprovedRoots:   []string{cfg.Storage.SamplesDir},
	}

	// 1. Valid inspect_artifact persists Stage 3 evidence
	args, _ := json.Marshal(map[string]string{"artifact_path": fpath, "expected_sha256": sumHex})
	res := reg.Execute(ctx, execCtx, ToolCallRequest{Name: "inspect_artifact", Arguments: args})
	if !res.Success || res.EvidenceID == "" {
		t.Fatalf("inspect_artifact failed: %+v", res)
	}
	if err := evRepo.Verify(ctx, interfaces.EvidenceID(res.EvidenceID)); err != nil {
		t.Fatalf("Stage 3 Verify failed: %v", err)
	}

	// 2. Hash mismatch fails without persisting evidence
	badHashArgs, _ := json.Marshal(map[string]string{"artifact_path": fpath, "expected_sha256": "0000"})
	badRes := reg.Execute(ctx, execCtx, ToolCallRequest{Name: "inspect_artifact", Arguments: badHashArgs})
	if badRes.Success || badRes.EvidenceID != "" || badRes.ErrorCategory != "hash_mismatch" {
		t.Fatalf("expected hash_mismatch without evidence, got %+v", badRes)
	}

	// 3. Path traversal rejected
	travArgs, _ := json.Marshal(map[string]string{"artifact_path": filepath.Join(cfg.Storage.SamplesDir, "..", "secret")})
	travRes := reg.Execute(ctx, execCtx, ToolCallRequest{Name: "inspect_artifact", Arguments: travArgs})
	if travRes.Success || travRes.ErrorCategory != "policy_path_violation" {
		t.Fatalf("expected policy_path_violation, got %+v", travRes)
	}

	// 4. Unknown field rejected (DisallowUnknownFields)
	unkArgs := []byte(`{"artifact_path":"` + fpath + `","extra_evil":true}`)
	unkRes := reg.Execute(ctx, execCtx, ToolCallRequest{Name: "inspect_artifact", Arguments: unkArgs})
	if unkRes.Success || unkRes.ErrorCategory != "invalid_arguments" {
		t.Fatalf("expected invalid_arguments for unknown field, got %+v", unkRes)
	}

	// 5. scan_yara_rules succeeds
	yArgs, _ := json.Marshal(map[string]string{"artifact_path": fpath})
	yRes := reg.Execute(ctx, execCtx, ToolCallRequest{Name: "scan_yara_rules", Arguments: yArgs})
	if !yRes.Success || yRes.Data["match_count"] != 1 {
		t.Fatalf("scan_yara_rules unexpected: %+v", yRes)
	}

	// 6. correlate_findings & search_threat_intelligence
	cRes := reg.Execute(ctx, execCtx, ToolCallRequest{Name: "correlate_findings", Arguments: []byte(`{"indicators":["BENIGN_TOOL_TEST"]}`)})
	if !cRes.Success {
		t.Fatalf("correlate_findings failed: %+v", cRes)
	}
	sRes := reg.Execute(ctx, execCtx, ToolCallRequest{Name: "search_threat_intelligence", Arguments: []byte(`{"query":"` + sumHex + `"}`)})
	if !sRes.Success {
		t.Fatalf("search_threat_intelligence failed: %+v", sRes)
	}
}
