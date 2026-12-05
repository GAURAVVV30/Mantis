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
)

func TestCLIIntelWorkflow(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "mantis.yaml")
	cfgYAML := "app:\n  name: mantis\n  environment: test\nstorage:\n  data_dir: " + tmp + "\n"
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	feedPath := filepath.Join(tmp, "feed.json")
	feedJSON := `{
  "schema_version": "mantis.stage9.feed/v1",
  "source_id": "cli-src",
  "source_name": "CLI Feed",
  "trust_state": "verified",
  "records": [
    {"type":"domain","value":"cli-bad.test","classification":"malicious","confidence":88}
  ]
}`
	if err := os.WriteFile(feedPath, []byte(feedJSON), 0o600); err != nil {
		t.Fatalf("write feed: %v", err)
	}

	run := func(args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		code := Execute(context.Background(), args, &out, &errBuf, func(string) string { return "" }, app.BuildInfo{Version: "test"})
		return code, out.String(), errBuf.String()
	}

	if code, out, errOut := run("intel", "status", "--config", cfgPath, "--json"); code != 0 {
		t.Fatalf("status failed (%d): %s %s", code, out, errOut)
	}

	if code, out, errOut := run("intel", "import", "--config", cfgPath, "--json", feedPath); code != 0 {
		t.Fatalf("import failed (%d): %s %s", code, out, errOut)
	} else if !strings.Contains(out, `"accepted": 1`) {
		t.Fatalf("unexpected import output: %s", out)
	}

	if code, out, errOut := run("intel", "lookup", "--config", cfgPath, "--json", "cli-bad.test"); code != 0 {
		t.Fatalf("lookup failed (%d): %s %s", code, out, errOut)
	} else {
		var parsed map[string]any
		if err := json.Unmarshal([]byte(out), &parsed); err != nil || parsed["matched"] != true {
			t.Fatalf("unexpected lookup output: %s (err=%v)", out, err)
		}
	}

	if code, out, errOut := run("intel", "sources", "--config", cfgPath, "--json"); code != 0 || !strings.Contains(out, "cli-src") {
		t.Fatalf("sources failed (%d): %s %s", code, out, errOut)
	}

	if code, out, errOut := run("intel", "verify", "--config", cfgPath, "--json"); code != 0 || !strings.Contains(out, `"verified": true`) {
		t.Fatalf("verify failed (%d): %s %s", code, out, errOut)
	}
}
