package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GAURAVVV30/Mantis/internal/app"
	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/ingest"
	"github.com/GAURAVVV30/Mantis/internal/logger"
)

func TestCLIReportWorkflow(t *testing.T) {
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

	log, _ := logger.New(cfg.Logging, &bytes.Buffer{})
	ingSvc, err := ingest.NewService(cfg, log)
	if err != nil {
		t.Fatalf("ingest.NewService: %v", err)
	}
	samplePath := filepath.Join(tmp, "sample.bin")
	_ = os.WriteFile(samplePath, []byte("\x7fELF-cli-s12"), 0o600)
	ingRes, err := ingSvc.IngestFile(context.Background(), samplePath)
	if err != nil {
		t.Fatalf("IngestFile: %v", err)
	}

	cfgPath := filepath.Join(tmp, "mantis.yaml")
	_ = os.WriteFile(cfgPath, []byte("app:\n  name: mantis\n  environment: test\nstorage:\n  data_dir: "+tmp+"\n"), 0o600)

	run := func(args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		code := Execute(context.Background(), args, &out, &errBuf, func(string) string { return "" }, app.BuildInfo{Version: "test"})
		return code, out.String(), errBuf.String()
	}

	outXML := filepath.Join(tmp, "exported.xml")
	code, out, errOut := run("report", "generate", "--config", cfgPath, "--json", "--out", outXML, string(ingRes.Case.ID))
	if code != 0 {
		t.Fatalf("report generate failed (%d): %s %s", code, out, errOut)
	}
	var meta map[string]any
	if err := json.Unmarshal([]byte(out), &meta); err != nil {
		t.Fatalf("decode report generate: %v", err)
	}
	rid, _ := meta["report_id"].(string)
	if rid == "" {
		t.Fatalf("missing report_id: %s", out)
	}

	if code, outList, errList := run("report", "list", "--config", cfgPath, "--json", string(ingRes.Case.ID)); code != 0 || !strings.Contains(outList, rid) {
		t.Fatalf("report list failed (%d): %s %s", code, outList, errList)
	}
	if code, outInsp, errInsp := run("report", "inspect", "--config", cfgPath, "--json", rid); code != 0 || !strings.Contains(outInsp, rid) {
		t.Fatalf("report inspect failed (%d): %s %s", code, outInsp, errInsp)
	}
	if code, outVal, errVal := run("report", "validate", "--config", cfgPath, "--json", outXML); code != 0 || !strings.Contains(outVal, `"valid": true`) {
		t.Fatalf("report validate failed (%d): %s %s", code, outVal, errVal)
	}
	if code, outVer, errVer := run("report", "verify", "--config", cfgPath, "--json", rid); code != 0 || !strings.Contains(outVer, `"digest_valid": true`) {
		t.Fatalf("report verify failed (%d): %s %s", code, outVer, errVer)
	}
}
