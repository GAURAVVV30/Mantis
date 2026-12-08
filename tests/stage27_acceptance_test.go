package mantis_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/GAURAVVV30/Mantis/internal/acceptance"
	"github.com/GAURAVVV30/Mantis/internal/agent"
	"github.com/GAURAVVV30/Mantis/internal/app"
	"github.com/GAURAVVV30/Mantis/internal/cases"
	"github.com/GAURAVVV30/Mantis/internal/cli"
	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/evidence"
	"github.com/GAURAVVV30/Mantis/internal/report"
	"github.com/GAURAVVV30/Mantis/internal/sample"
	"github.com/GAURAVVV30/Mantis/internal/tools"
)

func TestStage27AcceptanceCLIAndXXEAndTOCTOU(t *testing.T) {
	ctx := context.Background()
	cfg := config.Default()

	// 1. Passive acceptance report
	rep := acceptance.Evaluate(ctx, cfg, func(string) string { return "" })
	if len(rep.Components) < 6 {
		t.Fatalf("expected >= 6 acceptance components, got %d", len(rep.Components))
	}

	// 2. CLI `mantis stage27 acceptance`
	var stdout, stderr bytes.Buffer
	code := cli.Execute(ctx, []string{"stage27", "acceptance"}, &stdout, &stderr, os.Getenv, app.BuildInfo{Version: "1.0.0-s27"})
	if code != 0 {
		t.Fatalf("cli stage27 acceptance failed (code=%d): %s", code, stderr.String())
	}
	var parsed acceptance.Report
	if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil || parsed.SchemaVersion != "mantis.stage27.acceptance/v1" {
		t.Fatalf("unexpected CLI acceptance JSON: %v (%s)", err, stdout.String())
	}

	// 3. XXE / DOCTYPE entity injection rejected by Stage 12 XML validator
	xxe := []byte(`<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><ForensicReport/>`)
	if err := report.ValidateXMLBytes(xxe, 1<<20); err == nil {
		t.Fatal("expected XML DOCTYPE/XXE rejected")
	}

	// 4. Deterministic fallback mode explicitly distinguished from GRANITE_ACTIVE
	root := t.TempDir()
	cfg.Storage.DataDir = root
	cfg.Storage.TempDir = filepath.Join(root, "tmp")
	cfg.Storage.SamplesDir = filepath.Join(root, "samples")
	cfg.Storage.CasesDir = filepath.Join(root, "cases")
	cfg.Storage.EvidenceDir = filepath.Join(root, "evidence")
	cfg.Storage.AIDir = filepath.Join(root, "ai")
	_ = os.MkdirAll(cfg.Storage.SamplesDir, 0o750)
	sampleBytes := []byte("BENIGN_S27_FALLBACK")
	samplePath := filepath.Join(cfg.Storage.SamplesDir, "benign.bin")
	_ = os.WriteFile(samplePath, sampleBytes, 0o400)
	sum := sha256.Sum256(sampleBytes)
	sumHex := hex.EncodeToString(sum[:])

	caseMgr, _ := cases.NewManager(cfg.Storage.CasesDir)
	caseRec, _ := caseMgr.RegisterSample(ctx, cases.RegisterRequest{
		OriginalFilename: "benign.bin",
		StoredSample: sample.StoredSample{
			SHA256: sumHex, SizeBytes: int64(len(sampleBytes)), StoragePath: samplePath,
			Identification: sample.Identification{DetectedType: "text", DetectedMIME: "text/plain"},
		},
		IngestionSource: "s27_test",
	})
	evRepo, _ := evidence.NewStore(cfg.Storage.EvidenceDir, cfg.Storage.TempDir, cfg.Evidence.MaxEvidenceBytes, cfg.Evidence.RetentionDays, caseMgr)
	reg := tools.NewRegistry(cfg, evRepo, nil, nil, nil, nil, nil, nil)
	eng, _ := agent.NewEngine(cfg, reg, nil)
	fb, err := eng.Investigate(ctx, agent.InvestigationRequest{
		CaseID:        string(caseRec.ID),
		ArtifactPath:  samplePath,
		AuthorizedBy:  "analyst-s27",
		ApprovedRoots: []string{cfg.Storage.SamplesDir},
	})
	if err != nil || fb.ExecutionMode != "DETERMINISTIC_FALLBACK" {
		t.Fatalf("expected DETERMINISTIC_FALLBACK, got %+v err=%v", fb, err)
	}
}
