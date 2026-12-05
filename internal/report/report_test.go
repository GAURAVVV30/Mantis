package report

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GAURAVVV30/Mantis/internal/cases"
	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/ingest"
	"github.com/GAURAVVV30/Mantis/internal/interfaces"
	"github.com/GAURAVVV30/Mantis/internal/logger"
)

func testReportConfig(t *testing.T) config.Config {
	t.Helper()
	tmp := t.TempDir()
	cfg := config.Default()
	cfg.Storage.DataDir = tmp
	cfg.Storage.TempDir = filepath.Join(tmp, "tmp")
	cfg.Storage.SamplesDir = filepath.Join(tmp, "samples")
	cfg.Storage.CasesDir = filepath.Join(tmp, "cases")
	cfg.Storage.EvidenceDir = filepath.Join(tmp, "evidence")
	cfg.Storage.ExecutionDir = filepath.Join(tmp, "executions")
	cfg.Storage.ProcessingDir = filepath.Join(tmp, "processing")
	cfg.Storage.IntelDir = filepath.Join(tmp, "intel")
	cfg.Storage.AIDir = filepath.Join(tmp, "ai")
	cfg.Storage.AttackDir = filepath.Join(tmp, "attack")
	cfg.Storage.RiskDir = filepath.Join(tmp, "risk")
	cfg.Storage.ReportDir = filepath.Join(tmp, "reports")
	return cfg
}

func TestXMLGenerationXSDValidationAndDigestTamperDetection(t *testing.T) {
	ctx := context.Background()
	cfg := testReportConfig(t)

	log, _ := logger.New(cfg.Logging, &bytes.Buffer{})
	ingSvc, err := ingest.NewService(cfg, log)
	if err != nil {
		t.Fatalf("ingest.NewService: %v", err)
	}
	// Include XML special chars & Unicode in filename to test escaping
	samplePath := filepath.Join(t.TempDir(), "sample<&>ü.bin")
	_ = os.WriteFile(samplePath, []byte("\x7fELF-stage12-report"), 0o600)
	ingRes, err := ingSvc.IngestFile(ctx, samplePath)
	if err != nil {
		t.Fatalf("IngestFile: %v", err)
	}

	caseMgr, err := cases.NewManager(cfg.Storage.CasesDir)
	if err != nil {
		t.Fatalf("cases.NewManager: %v", err)
	}
	gen, err := NewGenerator(cfg, "1.0.0-test", caseMgr, ingSvc.Evidence(), nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("NewGenerator: %v", err)
	}

	// 1. GenerateXML via interfaces.ReportGenerator
	var iface interfaces.ReportGenerator = gen
	var buf bytes.Buffer
	if err := iface.GenerateXML(ctx, ingRes.Case.ID, &buf); err != nil {
		t.Fatalf("GenerateXML: %v", err)
	}
	if err := ValidateXMLBytes(buf.Bytes(), cfg.Report.MaxReportBytes); err != nil {
		t.Fatalf("ValidateXMLBytes failed: %v", err)
	}

	// 2. GenerateReport persists immutable XML + metadata and registers derived evidence
	meta1, xml1, err := gen.GenerateReport(ctx, GenerateRequest{CaseID: string(ingRes.Case.ID)})
	if err != nil {
		t.Fatalf("GenerateReport 1: %v", err)
	}
	if meta1.CompletenessStatus != "incomplete" || meta1.DerivedEvidenceID == "" {
		t.Fatalf("expected incomplete static-only report with derived evidence, got %+v", meta1)
	}
	if err := ingSvc.Evidence().Verify(ctx, interfaces.EvidenceID(meta1.DerivedEvidenceID)); err != nil {
		t.Fatalf("derived report evidence verify failed: %v", err)
	}

	// 3. VerifyReport succeeds, then detects tampering
	ver, err := gen.VerifyReport(ctx, meta1.ReportID)
	if err != nil || !ver.ValidXSD || !ver.DigestValid {
		t.Fatalf("VerifyReport failed: %+v, err=%v", ver, err)
	}

	_ = os.Chmod(meta1.XMLPath, 0o640)
	tampered := bytes.Replace(xml1, []byte("incomplete"), []byte("complete  "), 1)
	_ = os.WriteFile(meta1.XMLPath, tampered, 0o640)
	if _, err := gen.VerifyReport(ctx, meta1.ReportID); err == nil {
		t.Fatalf("expected VerifyReport to detect modified XML")
	}

	// 4. Regeneration creates new ReportID without overwriting earlier metadata
	meta2, _, err := gen.GenerateReport(ctx, GenerateRequest{CaseID: string(ingRes.Case.ID)})
	if err != nil || meta2.ReportID == meta1.ReportID {
		t.Fatalf("expected distinct ReportID on regeneration, got %s vs %s (err=%v)", meta2.ReportID, meta1.ReportID, err)
	}
	list, err := gen.ListReports(ctx, string(ingRes.Case.ID))
	if err != nil || len(list) != 3 { // 1 from GenerateXML + 2 from GenerateReport
		t.Fatalf("expected 3 persisted reports, got %d (err=%v)", len(list), err)
	}
}

func TestXMLSecurityXXEDTDAndOutputPathGuards(t *testing.T) {
	ctx := context.Background()
	cfg := testReportConfig(t)

	// XXE & DOCTYPE rejection
	xxePayload := []byte(`<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><ForensicReport/>`)
	if err := ValidateXMLBytes(xxePayload, cfg.Report.MaxReportBytes); err == nil || !strings.Contains(err.Error(), "DOCTYPE") {
		t.Fatalf("expected XXE/DOCTYPE rejection, got %v", err)
	}

	// Unsupported schemaVersion rejection
	badSchema := []byte(`<?xml version="1.0"?><ForensicReport xmlns="urn:mantis:forensic-report:v1" schemaVersion="mantis.stage99/v1" generatorVersion="1.0"/>`)
	if err := ValidateXMLBytes(badSchema, cfg.Report.MaxReportBytes); err == nil || !strings.Contains(err.Error(), "schemaVersion") {
		t.Fatalf("expected unsupported schemaVersion rejection, got %v", err)
	}

	// Oversized XML rejection
	if err := ValidateXMLBytes(bytes.Repeat([]byte("a"), 128), 64); err == nil {
		t.Fatalf("expected oversized XML rejection")
	}

	// OutputPath traversal, symlink, and collision guards
	log, _ := logger.New(cfg.Logging, &bytes.Buffer{})
	ingSvc, _ := ingest.NewService(cfg, log)
	samplePath := filepath.Join(t.TempDir(), "s.bin")
	_ = os.WriteFile(samplePath, []byte("\x7fELF-sec"), 0o600)
	ingRes, _ := ingSvc.IngestFile(ctx, samplePath)
	caseMgr, _ := cases.NewManager(cfg.Storage.CasesDir)
	gen, _ := NewGenerator(cfg, "test", caseMgr, ingSvc.Evidence(), nil, nil, nil, nil)

	if _, _, err := gen.GenerateReport(ctx, GenerateRequest{CaseID: string(ingRes.Case.ID), OutputPath: "../escape.xml"}); err == nil {
		t.Fatalf("expected traversal output path rejection")
	}

	existing := filepath.Join(t.TempDir(), "existing.xml")
	_ = os.WriteFile(existing, []byte("keep"), 0o600)
	if _, _, err := gen.GenerateReport(ctx, GenerateRequest{CaseID: string(ingRes.Case.ID), OutputPath: existing}); err == nil {
		t.Fatalf("expected existing-file collision rejection")
	}

	symOut := filepath.Join(t.TempDir(), "sym.xml")
	if os.Symlink(existing, symOut) == nil {
		if _, _, err := gen.GenerateReport(ctx, GenerateRequest{CaseID: string(ingRes.Case.ID), OutputPath: symOut}); err == nil {
			t.Fatalf("expected symlink output path rejection")
		}
	}
}
