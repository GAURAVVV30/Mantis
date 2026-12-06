package analytics

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"strings"
)

// PythonDuckDBPolarsBackend invokes the offline Python DuckDB + Polars analytics runner.
type PythonDuckDBPolarsBackend struct {
	PythonBin  string
	ModuleRoot string
}

// CheckRuntime verifies whether python3 with duckdb and polars is available on the host.
func (b *PythonDuckDBPolarsBackend) CheckRuntime(ctx context.Context) (bool, string) {
	bin := strings.TrimSpace(b.PythonBin)
	if bin == "" {
		bin = "python3"
	}
	cmd := exec.CommandContext(ctx, bin, "-m", "mantis_analytics.cli")
	if b.ModuleRoot != "" {
		cmd.Env = append(cmd.Environ(), "PYTHONPATH="+filepath.Clean(b.ModuleRoot))
	}
	cmd.Stdin = strings.NewReader(`{"op":"health"}`)
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		return false, strings.TrimSpace(errBuf.String())
	}
	return true, strings.TrimSpace(out.String())
}

// RunQuery executes an allowlisted query via Python DuckDB.
func (b *PythonDuckDBPolarsBackend) RunQuery(ctx context.Context, payload map[string]any, maxOutputBytes int64) (map[string]any, error) {
	return b.invoke(ctx, payload, maxOutputBytes)
}

func (b *PythonDuckDBPolarsBackend) invoke(ctx context.Context, payload map[string]any, maxOutputBytes int64) (map[string]any, error) {
	bin := strings.TrimSpace(b.PythonBin)
	if bin == "" {
		bin = "python3"
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, bin, "-m", "mantis_analytics.cli")
	if b.ModuleRoot != "" {
		cmd.Env = append(cmd.Environ(), "PYTHONPATH="+filepath.Clean(b.ModuleRoot))
	}
	cmd.Stdin = bytes.NewReader(raw)
	var out, errBuf bytes.Buffer
	cmd.Stdout = &limitedWriter{w: &out, limit: maxOutputBytes}
	cmd.Stderr = &limitedWriter{w: &errBuf, limit: 64 * 1024}
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("python analytics runner failed: %w (%s)", err, strings.TrimSpace(errBuf.String()))
	}
	var res map[string]any
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		return nil, fmt.Errorf("decode python analytics output: %w", err)
	}
	return res, nil
}

type limitedWriter struct {
	w       io.Writer
	written int64
	limit   int64
}

func (lw *limitedWriter) Write(p []byte) (int, error) {
	if lw.limit > 0 && lw.written+int64(len(p)) > lw.limit {
		return 0, ErrResourceExhausted
	}
	n, err := lw.w.Write(p)
	lw.written += int64(n)
	return n, err
}
