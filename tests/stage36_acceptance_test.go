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
	"github.com/GAURAVVV30/Mantis/internal/sandbox"
)

func TestStage36ImmutableStagingAndMicroVMConfig(t *testing.T) {
	dir := t.TempDir()
	srcPath := filepath.Join(dir, "vmlinux")
	stageDir := filepath.Join(dir, "staged")
	orig := []byte("ORIGINAL_STAGE36_KERNEL_BYTES")
	if err := os.WriteFile(srcPath, orig, 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	sum := sha256.Sum256(orig)
	sumHex := hex.EncodeToString(sum[:])

	staged, err := sandbox.StageImmutableArtifact(srcPath, sumHex, stageDir, 1024*1024)
	if err != nil {
		t.Fatalf("StageImmutableArtifact: %v", err)
	}
	// Mutating source in-place after staging does NOT mutate staged 0400 copy
	_ = os.WriteFile(srcPath, []byte("TAMPERED_AFTER_STAGING"), 0o600)
	gotStaged, _ := os.ReadFile(staged.StagedPath)
	if string(gotStaged) != string(orig) {
		t.Fatalf("staged artifact mutated when source changed")
	}

	// Digest mismatch, symlink, traversal rejected
	if _, err := sandbox.StageImmutableArtifact(srcPath, sumHex, stageDir, 1024*1024); err == nil {
		t.Fatalf("expected DIGEST_MISMATCH on tampered source")
	}
	link := filepath.Join(dir, "sym")
	_ = os.Symlink(srcPath, link)
	if _, err := sandbox.StageImmutableArtifact(link, sumHex, stageDir, 1024*1024); err == nil {
		t.Fatalf("expected symlink rejection")
	}

	// Deterministic MicroVMConfig & isolation bounds
	base := sandbox.MicroVMConfig{
		VMID: "vm-1", CaseID: "CASE-1", RunID: "RUN-1",
		VCPUs: 1, MemoryMB: 256,
		KernelDigest: sumHex, RootfsDigest: sumHex,
		NetworkMode: sandbox.NetModeOffline, ApprovalRef: "appr-1",
	}
	c1, err := sandbox.BuildMicroVMConfig(base)
	if err != nil {
		t.Fatalf("BuildMicroVMConfig: %v", err)
	}
	c2, _ := sandbox.BuildMicroVMConfig(base)
	if c1.ConfigDigest == "" || c1.ConfigDigest != c2.ConfigDigest {
		t.Fatalf("expected deterministic ConfigDigest, got %q vs %q", c1.ConfigDigest, c2.ConfigDigest)
	}

	badFS := base
	badFS.HostFSExposed = true
	if _, err := sandbox.BuildMicroVMConfig(badFS); err == nil {
		t.Fatalf("expected HostFSExposed rejection")
	}
	badNet := base
	badNet.PublicEgress = true
	if _, err := sandbox.BuildMicroVMConfig(badNet); err == nil {
		t.Fatalf("expected PublicEgress rejection")
	}
	badMem := base
	badMem.MemoryMB = 65536
	if _, err := sandbox.BuildMicroVMConfig(badMem); err == nil {
		t.Fatalf("expected unbounded MemoryMB rejection")
	}
	noAppr := base
	noAppr.ApprovalRef = ""
	if _, err := sandbox.BuildMicroVMConfig(noAppr); err == nil {
		t.Fatalf("expected missing ApprovalRef rejection")
	}
}

func TestStage36RunScopedApprovalAndCleanup(t *testing.T) {
	now := time.Now().UTC()
	appr := acceptance.RunScopedApproval{
		ApprovalID: "appr-1", Operator: "op", CaseID: "C1", RunID: "R1",
		Action: "boot_vm", TargetDigest: "abc", IssuedAt: now, ExpiresAt: now.Add(time.Hour), Granted: true,
	}
	if err := acceptance.ValidateRunApproval(appr, "C1", "R1", "boot_vm", "abc", now); err != nil {
		t.Fatalf("expected valid approval, got %v", err)
	}
	if err := acceptance.ValidateRunApproval(appr, "C2", "R1", "boot_vm", "abc", now); err == nil {
		t.Fatalf("expected cross-case approval rejection")
	}
	if err := acceptance.ValidateRunApproval(appr, "C1", "R2", "boot_vm", "abc", now); err == nil {
		t.Fatalf("expected cross-run approval rejection")
	}
	if err := acceptance.ValidateRunApproval(appr, "C1", "R1", "boot_vm", "abc", now.Add(2*time.Hour)); err == nil {
		t.Fatalf("expected expired approval rejection")
	}
	rev := appr
	rev.Revoked = true
	if err := acceptance.ValidateRunApproval(rev, "C1", "R1", "boot_vm", "abc", now); err == nil {
		t.Fatalf("expected revoked approval rejection")
	}

	// Ownership-checked cleanup refuses directory without .mantis-run-owner.json
	root := t.TempDir()
	unowned := filepath.Join(root, "run-R99")
	_ = os.MkdirAll(unowned, 0o700)
	if err := acceptance.CleanupStage36Run(root, "R99"); err == nil {
		t.Fatalf("expected refusal to delete directory without ownership marker")
	}
	if err := acceptance.CleanupStage36Run(root, "../R99"); err == nil {
		t.Fatalf("expected path traversal rejection")
	}
	owned := filepath.Join(root, "run-R1")
	_ = os.MkdirAll(owned, 0o700)
	_ = os.WriteFile(filepath.Join(owned, ".mantis-run-owner.json"), []byte(`{"run_id":"R1"}`), 0o600)
	if err := acceptance.CleanupStage36Run(root, "R1"); err != nil {
		t.Fatalf("CleanupStage36Run R1 failed: %v", err)
	}
	if _, err := os.Stat(owned); !os.IsNotExist(err) {
		t.Fatalf("expected owned run dir to be removed")
	}
}

func TestStage36CLIReadinessPlanAcceptanceAndReport(t *testing.T) {
	ctx := context.Background()
	var stdout, stderr bytes.Buffer

	for _, args := range [][]string{{"stage36", "--help"}, {"stage36", "readiness"}, {"stage36", "plan"}, {"stage36", "acceptance", "--offline"}} {
		stdout.Reset()
		stderr.Reset()
		if code := cli.Execute(ctx, args, &stdout, &stderr, os.Getenv, app.BuildInfo{Version: "36.0-test"}); code != 0 {
			t.Fatalf("%v exited %d: %s", args, code, stderr.String())
		}
	}

	var rep acceptance.Stage36Report
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
		t.Fatalf("decode stage36 report: %v", err)
	}
	if rep.SchemaVersion != "mantis.stage36.acceptance/v1" || rep.Stage != 36 || rep.LiveValidated {
		t.Fatalf("unexpected stage36 offline report: %+v", rep)
	}

	// --live must fail closed (exit 1) when Firecracker/Jailer are absent
	stdout.Reset()
	stderr.Reset()
	if code := cli.Execute(ctx, []string{"stage36", "acceptance", "--live"}, &stdout, &stderr, os.Getenv, app.BuildInfo{Version: "36.0-test"}); code != 1 {
		t.Fatalf("expected stage36 acceptance --live exit 1 when runtime absent, got %d", code)
	}

	// Save & Load report roundtrip
	repDir := t.TempDir()
	if err := acceptance.SaveStage36Report(repDir, rep); err != nil {
		t.Fatalf("SaveStage36Report: %v", err)
	}
	loaded, err := acceptance.LoadStage36Report(repDir, rep.RunID)
	if err != nil || loaded.ConfigDigest != rep.ConfigDigest {
		t.Fatalf("LoadStage36Report mismatch: err=%v loaded=%+v", err, loaded)
	}
}

func FuzzStage36MicroVMConfig(f *testing.F) {
	f.Add("vm-1", "C1", "R1", 1, 256, "offline", "appr-1")
	f.Add("", "C1", "R1", 99, -1, "bad", "")

	f.Fuzz(func(t *testing.T, vm, c, r string, vcpu, mem int, netMode, appr string) {
		_, _ = sandbox.BuildMicroVMConfig(sandbox.MicroVMConfig{
			VMID: vm, CaseID: c, RunID: r, VCPUs: vcpu, MemoryMB: mem,
			KernelDigest: strings.Repeat("a", 64), RootfsDigest: strings.Repeat("b", 64),
			NetworkMode: sandbox.NetworkMode(netMode), ApprovalRef: appr,
		})
	})
}
