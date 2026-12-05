package mantis_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/execution"
	"github.com/GAURAVVV30/Mantis/internal/ingest"
	"github.com/GAURAVVV30/Mantis/internal/interfaces"
	"github.com/GAURAVVV30/Mantis/internal/logger"
	"github.com/GAURAVVV30/Mantis/internal/network"
	"github.com/GAURAVVV30/Mantis/internal/sandbox"
)

type fakeStage6Sandbox struct {
	instances map[interfaces.ExecutionID]sandbox.InstanceInfo
}

func (f *fakeStage6Sandbox) Create(ctx context.Context, cfg interfaces.SandboxConfig) error {
	f.instances[cfg.ExecutionID] = sandbox.InstanceInfo{ExecutionID: cfg.ExecutionID, State: sandbox.StateCreated}
	return nil
}
func (f *fakeStage6Sandbox) Configure(ctx context.Context, id interfaces.ExecutionID, assets sandbox.BootAssets) error {
	return nil
}
func (f *fakeStage6Sandbox) Start(ctx context.Context, id interfaces.ExecutionID) error {
	inf := f.instances[id]
	inf.State = sandbox.StateStopped
	f.instances[id] = inf
	return nil
}
func (f *fakeStage6Sandbox) Inspect(ctx context.Context, id interfaces.ExecutionID) (sandbox.InstanceInfo, error) {
	return f.instances[id], nil
}
func (f *fakeStage6Sandbox) Stop(ctx context.Context, id interfaces.ExecutionID) error { return nil }
func (f *fakeStage6Sandbox) ForceStop(ctx context.Context, id interfaces.ExecutionID) error {
	return nil
}
func (f *fakeStage6Sandbox) Destroy(ctx context.Context, id interfaces.ExecutionID) error {
	delete(f.instances, id)
	return nil
}
func (f *fakeStage6Sandbox) CheckPrerequisites(ctx context.Context) sandbox.PrerequisiteReport {
	return sandbox.PrerequisiteReport{Runtime: "firecracker", Ready: true}
}
func (f *fakeStage6Sandbox) Status(ctx context.Context) sandbox.RuntimeStatus {
	return sandbox.RuntimeStatus{Runtime: "firecracker", Ready: true}
}

type fakeStage6Network struct{}

func (fakeStage6Network) Provision(ctx context.Context, id interfaces.ExecutionID) error { return nil }
func (fakeStage6Network) VerifyIsolation(ctx context.Context, id interfaces.ExecutionID) error {
	return nil
}
func (fakeStage6Network) Teardown(ctx context.Context, id interfaces.ExecutionID) error { return nil }
func (fakeStage6Network) Inspect(ctx context.Context, id interfaces.ExecutionID) (network.InstanceNetwork, error) {
	return network.InstanceNetwork{ExecutionID: id, State: network.StateVerified}, nil
}
func (fakeStage6Network) VerifyReport(ctx context.Context, id interfaces.ExecutionID) (network.IsolationReport, error) {
	return network.IsolationReport{ExecutionID: id, Verified: true}, nil
}
func (fakeStage6Network) CheckPrerequisites(ctx context.Context) network.PrerequisiteReport {
	return network.PrerequisiteReport{Backend: "nftables", Ready: true}
}
func (fakeStage6Network) Status(ctx context.Context) network.NetworkStatus {
	return network.NetworkStatus{Backend: "nftables", Ready: true}
}

func TestStage6EndToEndExecutionControllerWithFakes(t *testing.T) {
	root := t.TempDir()
	cfg := config.Default()
	cfg.Storage.DataDir = filepath.Join(root, "data")
	cfg.Storage.TempDir = filepath.Join(root, "tmp")
	cfg.Storage.SamplesDir = filepath.Join(root, "data", "samples")
	cfg.Storage.CasesDir = filepath.Join(root, "data", "cases")
	cfg.Storage.EvidenceDir = filepath.Join(root, "data", "evidence")
	cfg.Storage.RuntimeDir = filepath.Join(root, "data", "runtime")
	cfg.Storage.NetworkDir = filepath.Join(root, "data", "network")
	cfg.Storage.ExecutionDir = filepath.Join(root, "data", "executions")

	log, _ := logger.New(cfg.Logging, &bytes.Buffer{})
	ingSvc, err := ingest.NewService(cfg, log)
	if err != nil {
		t.Fatalf("ingest.NewService() failed: %v", err)
	}

	fixture := filepath.Join(root, "benign-exec-fixture.bin")
	if err := os.WriteFile(fixture, []byte("\x7fELF-stage6-e2e"), 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	ingRes, err := ingSvc.IngestFile(context.Background(), fixture)
	if err != nil {
		t.Fatalf("IngestFile() failed: %v", err)
	}

	ctrl, err := execution.NewController(
		cfg,
		log,
		ingSvc.Cases(),
		ingSvc.Evidence(),
		&fakeStage6Sandbox{instances: make(map[interfaces.ExecutionID]sandbox.InstanceInfo)},
		fakeStage6Network{},
	)
	if err != nil {
		t.Fatalf("NewController() failed: %v", err)
	}

	var iface interfaces.ExecutionController = ctrl
	execID, err := iface.Execute(context.Background(), ingRes.Case.ID, interfaces.SandboxConfig{
		VCPUs:    1,
		MemoryMB: 128,
		Timeout:  2 * time.Second,
	})
	if err != nil {
		t.Fatalf("Execute() failed: %v", err)
	}

	finalJob, err := ctrl.Wait(context.Background(), execID)
	if err != nil {
		t.Fatalf("Wait() failed: %v", err)
	}
	if finalJob.State != execution.StateCompleted {
		t.Fatalf("final State = %s, want COMPLETED (err=%s cleanup=%s)", finalJob.State, finalJob.Error, finalJob.CleanupError)
	}
	if len(finalJob.CollectedEvidenceIDs) != 1 {
		t.Fatalf("expected 1 derived execution_summary artifact, got %d", len(finalJob.CollectedEvidenceIDs))
	}
}
