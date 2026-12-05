package mantis_test

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/app"
	"github.com/GAURAVVV30/Mantis/internal/cli"
	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/logger"
)

func TestStage1ExampleConfigAndLifecycleIntegration(t *testing.T) {
	exampleCfg := filepath.Join("..", "configs", "config.example.yaml")

	var stdout, stderr bytes.Buffer
	code := cli.Execute(
		context.Background(),
		[]string{"config", "validate", "--config", exampleCfg},
		&stdout,
		&stderr,
		func(string) string { return "" },
		app.DefaultBuildInfo("0.1.0-test", "local", "2026-12-05"),
	)
	if code != 0 {
		t.Fatalf("example config validation failed (code=%d): %s", code, stderr.String())
	}

	cfg, err := config.Load(exampleCfg, func(key string) string {
		if key == "MANTIS_SERVER_LISTEN_ADDR" {
			return "127.0.0.1:0"
		}
		return ""
	})
	if err != nil {
		t.Fatalf("config.Load(example) failed: %v", err)
	}

	var logBuf bytes.Buffer
	log, err := logger.New(cfg.Logging, &logBuf)
	if err != nil {
		t.Fatalf("logger.New() failed: %v", err)
	}

	a, err := app.New(cfg, log, app.DefaultBuildInfo("0.1.0-test", "local", "2026-12-05"))
	if err != nil {
		t.Fatalf("app.New() failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- a.Run(ctx)
	}()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if a.Health().IsReady() {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !a.Health().IsReady() {
		t.Fatal("service did not become ready")
	}

	tr := &http.Transport{}
	defer tr.CloseIdleConnections()
	client := &http.Client{Timeout: 2 * time.Second, Transport: tr}

	baseURL := "http://" + a.ListenAddr()
	resp, err := client.Get(baseURL + "/readyz")
	if err != nil {
		t.Fatalf("GET /readyz failed: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /readyz = %d, want 200", resp.StatusCode)
	}
	client.CloseIdleConnections()

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("App.Run() returned error: %v", err)
	}
}
