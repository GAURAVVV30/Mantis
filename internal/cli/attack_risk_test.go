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
	"github.com/GAURAVVV30/Mantis/internal/correlation"
	"github.com/GAURAVVV30/Mantis/internal/ingest"
	"github.com/GAURAVVV30/Mantis/internal/interfaces"
	"github.com/GAURAVVV30/Mantis/internal/logger"
)

func TestCLIAttackAndRiskWorkflow(t *testing.T) {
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
	cfg.Storage.AttackDir = filepath.Join(tmp, "attack")
	cfg.Storage.RiskDir = filepath.Join(tmp, "risk")

	log, _ := logger.New(cfg.Logging, &bytes.Buffer{})
	ingSvc, err := ingest.NewService(cfg, log)
	if err != nil {
		t.Fatalf("ingest.NewService: %v", err)
	}
	samplePath := filepath.Join(tmp, "sample.bin")
	_ = os.WriteFile(samplePath, []byte("\x7fELF-cli-s11"), 0o600)
	ingRes, err := ingSvc.IngestFile(context.Background(), samplePath)
	if err != nil {
		t.Fatalf("IngestFile: %v", err)
	}

	execID := "exec-cli-s11"
	procDir := filepath.Join(cfg.Storage.ProcessingDir, "executions", execID)
	_ = os.MkdirAll(procDir, 0o750)
	events := []correlation.NormalizedEvent{
		{NormalizedID: "n1", CaseID: ingRes.Case.ID, ExecutionID: interfaces.ExecutionID(execID), SourceEvidenceID: ingRes.EvidenceID, Category: "network", DNSQuery: "cli.stage11.test"},
	}
	rawEv, _ := json.Marshal(events)
	_ = os.WriteFile(filepath.Join(procDir, "normalized-events.json"), rawEv, 0o600)

	dsPath := filepath.Join(tmp, "attack.json")
	_ = os.WriteFile(dsPath, []byte(`{
  "schema_version":"mantis.stage11.attack-dataset/v1",
  "domain":"enterprise-attack",
  "dataset_version":"v15.1",
  "techniques":[
    {"id":"T1071","name":"Application Layer Protocol","tactics":["command-and-control"],"status":"active"}
  ]
}`), 0o600)

	cfgPath := filepath.Join(tmp, "mantis.yaml")
	_ = os.WriteFile(cfgPath, []byte("app:\n  name: mantis\n  environment: test\nstorage:\n  data_dir: "+tmp+"\n"), 0o600)

	run := func(args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		code := Execute(context.Background(), args, &out, &errBuf, func(string) string { return "" }, app.BuildInfo{Version: "test"})
		return code, out.String(), errBuf.String()
	}

	if code, out, errOut := run("attack", "status", "--config", cfgPath, "--json"); code != 0 || !strings.Contains(out, `"loaded": false`) {
		t.Fatalf("attack status failed (%d): %s %s", code, out, errOut)
	}
	if code, out, errOut := run("attack", "dataset", "validate", "--config", cfgPath, "--json", dsPath); code != 0 || !strings.Contains(out, `"v15.1"`) {
		t.Fatalf("attack dataset validate failed (%d): %s %s", code, out, errOut)
	}
	if code, out, errOut := run("attack", "dataset", "import", "--config", cfgPath, "--json", dsPath); code != 0 || !strings.Contains(out, `"v15.1"`) {
		t.Fatalf("attack dataset import failed (%d): %s %s", code, out, errOut)
	}
	if code, out, errOut := run("attack", "map", "--config", cfgPath, "--json", "--case", string(ingRes.Case.ID), execID); code != 0 || !strings.Contains(out, `"T1071"`) {
		t.Fatalf("attack map failed (%d): %s %s", code, out, errOut)
	}
	if code, out, errOut := run("attack", "techniques", "--config", cfgPath, "--json", execID); code != 0 || !strings.Contains(out, `"T1071"`) {
		t.Fatalf("attack techniques failed (%d): %s %s", code, out, errOut)
	}

	code, out, errOut := run("risk", "assess", "--config", cfgPath, "--json", "--case", string(ingRes.Case.ID), execID)
	if code != 0 {
		t.Fatalf("risk assess failed (%d): %s %s", code, out, errOut)
	}
	var assessed map[string]any
	if err := json.Unmarshal([]byte(out), &assessed); err != nil {
		t.Fatalf("decode risk assess: %v", err)
	}
	aid, _ := assessed["assessment_id"].(string)
	if aid == "" {
		t.Fatalf("missing assessment_id: %s", out)
	}
	if code, outShow, errShow := run("risk", "show", "--config", cfgPath, "--json", aid); code != 0 || !strings.Contains(outShow, aid) {
		t.Fatalf("risk show failed (%d): %s %s", code, outShow, errShow)
	}
	if code, outHist, errHist := run("risk", "history", "--config", cfgPath, "--json", execID); code != 0 || !strings.Contains(outHist, aid) {
		t.Fatalf("risk history failed (%d): %s %s", code, outHist, errHist)
	}
}
