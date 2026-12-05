package mantis_test

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/GAURAVVV30/Mantis/internal/app"
	"github.com/GAURAVVV30/Mantis/internal/cli"
	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/interfaces"
	"github.com/GAURAVVV30/Mantis/internal/logger"
	"github.com/GAURAVVV30/Mantis/internal/network"
)

func TestStage5NetworkCLIWithExampleConfig(t *testing.T) {
	root := t.TempDir()
	exampleCfg := filepath.Join("..", "configs", "config.example.yaml")
	envMap := map[string]string{
		"MANTIS_DATA_DIR": filepath.Join(root, "data"),
		"MANTIS_TEMP_DIR": filepath.Join(root, "tmp"),
	}
	getenv := func(k string) string { return envMap[k] }

	var stdout, stderr bytes.Buffer
	code := cli.Execute(
		context.Background(),
		[]string{"network", "status", "--config", exampleCfg, "--json"},
		&stdout,
		&stderr,
		getenv,
		app.DefaultBuildInfo("0.1.0-test", "local", "2026-12-05"),
	)
	if code != 0 {
		t.Fatalf("network status failed (code=%d): %s", code, stderr.String())
	}

	var st network.NetworkStatus
	if err := json.Unmarshal(stdout.Bytes(), &st); err != nil {
		t.Fatalf("decode network status: %v", err)
	}
	if st.Backend != "nftables" {
		t.Errorf("Backend = %q, want nftables", st.Backend)
	}
}

func TestStage5PrivilegedNetworkIsolationAndINetSim(t *testing.T) {
	root := t.TempDir()
	cfg := config.Default()
	cfg.Storage.NetworkDir = filepath.Join(root, "network")

	log, _ := logger.New(cfg.Logging, &bytes.Buffer{})
	mgr, err := network.NewIsolationManager(cfg, log)
	if err != nil {
		t.Fatalf("NewIsolationManager() failed: %v", err)
	}

	prereqs := mgr.CheckPrerequisites(context.Background())
	if !prereqs.Ready {
		t.Skipf("skipping privileged network isolation test (requires CAP_NET_ADMIN/root, ip, nft, and inetsim): %+v", prereqs.Checks)
	}

	id := interfaces.ExecutionID("live-net-test")
	if err := mgr.Provision(context.Background(), id); err != nil {
		t.Fatalf("Provision() failed: %v", err)
	}
	defer func() { _ = mgr.Teardown(context.Background(), id) }()

	if err := mgr.VerifyIsolation(context.Background(), id); err != nil {
		t.Fatalf("VerifyIsolation() failed: %v", err)
	}
	if err := mgr.Teardown(context.Background(), id); err != nil {
		t.Fatalf("Teardown() failed: %v", err)
	}
}
