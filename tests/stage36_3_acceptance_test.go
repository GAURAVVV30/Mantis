package mantis_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/acceptance"
	"github.com/GAURAVVV30/Mantis/internal/app"
	"github.com/GAURAVVV30/Mantis/internal/cli"
	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/sandbox"
)

type fakeStage36_3Handle struct{ pid int }

func (f *fakeStage36_3Handle) PID() int               { return f.pid }
func (f *fakeStage36_3Handle) Wait() error            { return nil }
func (f *fakeStage36_3Handle) Signal(os.Signal) error { return nil }
func (f *fakeStage36_3Handle) KillGroup() error       { return nil }

type fakeStage36_3Runner struct{}

func (fakeStage36_3Runner) Start(context.Context, sandbox.ProcessSpec) (sandbox.ProcessHandle, error) {
	return &fakeStage36_3Handle{pid: 99999}, nil
}

func TestStage36_3PersistentApprovalAndPlanReadOnly(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	kPath := filepath.Join(dir, "vmlinux")
	rPath := filepath.Join(dir, "rootfs.ext4")
	_ = os.WriteFile(kPath, []byte("K"), 0o400)
	_ = os.WriteFile(rPath, []byte("R"), 0o400)
	kSum := sha256.Sum256([]byte("K"))
	rSum := sha256.Sum256([]byte("R"))

	mPath := filepath.Join(dir, "manifest.json")
	rawM, _ := json.Marshal(sandbox.GuestManifestFile{
		Schema: sandbox.GuestManifestSchema, Arch: "amd64",
		Kernel: sandbox.GuestManifestArtifact{Path: kPath, SHA256: hex.EncodeToString(kSum[:])},
		Rootfs: sandbox.GuestManifestArtifact{Path: rPath, SHA256: hex.EncodeToString(rSum[:])},
	})
	_ = os.WriteFile(mPath, rawM, 0o400)

	cfg := config.Default()
	cfg.Sandbox.RequireJailer = true
	cfg.Sandbox.JailerUID = 1000
	cfg.Sandbox.JailerGID = 1000

	// 1. Plan is strictly read-only and does NOT consume approval
	store := &acceptance.PersistentApprovalStore{Dir: filepath.Join(dir, "approvals")}
	plan := acceptance.BuildStage36_3Plan(ctx, cfg, mPath, "C1", "R1")
	if store.IsConsumed(plan.ApprovalID) {
		t.Fatalf("BuildStage36_3Plan must never consume approval")
	}

	now := time.Now().UTC()
	appr := acceptance.Stage36_3Approval{
		HardenedApproval: acceptance.HardenedApproval{
			ApprovalID: plan.ApprovalID, Operator: "op", CaseID: "C1", RunID: "R1", Action: acceptance.Stage36_3Action,
			KernelSHA256: plan.KernelDigest, RootfsSHA256: plan.RootfsDigest,
			FirecrackerVersion: plan.FirecrackerVersion, JailerVersion: plan.JailerVersion,
			VMConfigDigest: plan.VMConfigDigest, JailerConfigDigest: plan.JailerConfigDigest,
			NetworkConfigDigest: plan.NetworkConfigDigest, ResourcePolicyDigest: plan.ResourcePolicyDigest,
			IssuedAt: now, ExpiresAt: now.Add(time.Hour), Granted: true,
		},
		FirecrackerSHA256:   plan.FirecrackerDigest,
		JailerSHA256:        plan.JailerDigest,
		GuestManifestDigest: plan.GuestManifestDigest,
	}

	// 2. First atomic consumption succeeds; second (cross-process replay) fails
	if err := store.ConsumeAtomic(appr, appr, now); err != nil {
		t.Fatalf("first ConsumeAtomic failed: %v", err)
	}
	if !store.IsConsumed(plan.ApprovalID) {
		t.Fatalf("expected IsConsumed=true")
	}
	if err := store.ConsumeAtomic(appr, appr, now); err == nil || !strings.Contains(err.Error(), "APPROVAL_REPLAY_REJECTED") {
		t.Fatalf("expected APPROVAL_REPLAY_REJECTED, got %v", err)
	}

	// 3. Config mutation after approval invalidates approval
	mutated := appr
	mutated.ApprovalID = "appr-mut"
	mutated.VMConfigDigest = "changed"
	if err := store.ConsumeAtomic(mutated, appr, now); err == nil || !strings.Contains(err.Error(), "APPROVAL_CONFIG_DIGEST_MISMATCH") {
		t.Fatalf("expected APPROVAL_CONFIG_DIGEST_MISMATCH, got %v", err)
	}

	// 4. Mock runner NEVER sets live_validated=true
	apprMock := appr
	apprMock.ApprovalID = "appr-mock"
	rep := acceptance.EvaluateStage36_3(ctx, cfg, mPath, "C1", "R1", acceptance.RAGModeLive, true, &apprMock, store, fakeStage36_3Runner{})
	if rep.LiveValidated || rep.ValidationMode != acceptance.ModeMock || !rep.ApprovalConsumed {
		t.Fatalf("expected mock run with live_validated=false and approval_consumed=true, got %+v", rep)
	}
}

func TestStage36_3SerialCaptureAndCLI(t *testing.T) {
	ctx := context.Background()

	// Oversized serial & unsupported event type rejected
	if _, err := acceptance.CaptureBoundedSerialHealth(bytes.Repeat([]byte("a"), 200), 100, 5, "C", "R", "V"); err == nil {
		t.Fatalf("expected SERIAL_OUTPUT_EXCEEDED")
	}
	if _, err := acceptance.CaptureBoundedSerialHealth([]byte(`{"event_type":"exec_shell","status":"ok"}`), 1024, 5, "C", "R", "V"); err == nil {
		t.Fatalf("expected UNSUPPORTED_SERIAL_EVENT_TYPE")
	}

	// CLI checks (zero Firecracker launch)
	var stdout, stderr bytes.Buffer
	for _, args := range [][]string{{"stage36.3", "--help"}, {"stage36.3", "plan"}, {"stage36.3", "acceptance", "--offline", "--human"}, {"stage36.3", "report"}} {
		stdout.Reset()
		stderr.Reset()
		if code := cli.Execute(ctx, args, &stdout, &stderr, os.Getenv, app.BuildInfo{Version: "36.3-test"}); code != 0 {
			t.Fatalf("%v exited %d: %s", args, code, stderr.String())
		}
	}
	stdout.Reset()
	stderr.Reset()
	if code := cli.Execute(ctx, []string{"stage36.3", "acceptance", "--live"}, &stdout, &stderr, os.Getenv, app.BuildInfo{Version: "36.3-test"}); code != 1 {
		t.Fatalf("expected stage36.3 acceptance --live exit 1 without approval, got %d", code)
	}
}
