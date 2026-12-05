package mantis_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/GAURAVVV30/Mantis/internal/app"
	"github.com/GAURAVVV30/Mantis/internal/cli"
	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/interfaces"
	"github.com/GAURAVVV30/Mantis/internal/logger"
	"github.com/GAURAVVV30/Mantis/internal/sandbox"
)

func TestStage4SandboxCLIWithExampleConfig(t *testing.T) {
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
		[]string{"sandbox", "status", "--config", exampleCfg, "--json"},
		&stdout,
		&stderr,
		getenv,
		app.DefaultBuildInfo("0.1.0-test", "local", "2026-12-05"),
	)
	if code != 0 {
		t.Fatalf("sandbox status failed (code=%d): %s", code, stderr.String())
	}

	var st sandbox.RuntimeStatus
	if err := json.Unmarshal(stdout.Bytes(), &st); err != nil {
		t.Fatalf("decode sandbox status: %v", err)
	}
	if st.Runtime != "firecracker" {
		t.Errorf("Runtime = %q, want firecracker", st.Runtime)
	}
}

func TestStage4LiveFirecrackerMicroVMLifecycle(t *testing.T) {
	kernelPath := os.Getenv("MANTIS_TEST_KERNEL_PATH")
	rootfsPath := os.Getenv("MANTIS_TEST_ROOTFS_PATH")
	if kernelPath == "" || rootfsPath == "" {
		t.Skip("skipping live Firecracker microVM test: set MANTIS_TEST_KERNEL_PATH and MANTIS_TEST_ROOTFS_PATH with firecracker and /dev/kvm R/W access")
	}

	root := t.TempDir()
	cfg := config.Default()
	cfg.Storage.RuntimeDir = filepath.Join(root, "runtime")
	cfg.Sandbox.KernelPath = kernelPath
	cfg.Sandbox.RootfsPath = rootfsPath

	log, _ := logger.New(cfg.Logging, &bytes.Buffer{})
	rt, err := sandbox.NewFirecrackerRuntime(cfg, log)
	if err != nil {
		t.Fatalf("NewFirecrackerRuntime() failed: %v", err)
	}

	prereqs := rt.CheckPrerequisites(context.Background())
	if !prereqs.Ready {
		t.Skipf("skipping live Firecracker microVM test: host prerequisites not met: %+v", prereqs.Checks)
	}

	id := interfaces.ExecutionID("live-test-vm")
	if err := rt.Create(context.Background(), interfaces.SandboxConfig{ExecutionID: id, VCPUs: 1, MemoryMB: 128}); err != nil {
		t.Fatalf("Create() failed: %v", err)
	}
	defer func() { _ = rt.Destroy(context.Background(), id) }()

	if err := rt.Start(context.Background(), id); err != nil {
		t.Fatalf("Start() failed: %v", err)
	}
	if err := rt.Stop(context.Background(), id); err != nil {
		t.Fatalf("Stop() failed: %v", err)
	}
	if err := rt.Destroy(context.Background(), id); err != nil {
		t.Fatalf("Destroy() failed: %v", err)
	}
}
