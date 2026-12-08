package mantis_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/acceptance"
	"github.com/GAURAVVV30/Mantis/internal/app"
	"github.com/GAURAVVV30/Mantis/internal/cli"
	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/sandbox"
	"github.com/GAURAVVV30/Mantis/internal/telemetry"
)

func TestStage36_1PreflightManifestExt4AndConfigAudit(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	stageDir := filepath.Join(dir, "staged")

	// Synthetic invalid ELF (not ELF64) + valid ext4 superblock magic at 1024+0x38
	kPath := filepath.Join(dir, "vmlinux")
	kBytes := []byte("NOT_AN_ELF_KERNEL")
	_ = os.WriteFile(kPath, kBytes, 0o400)
	kSum := sha256.Sum256(kBytes)

	rPath := filepath.Join(dir, "rootfs.ext4")
	rBytes := make([]byte, 2048)
	binary.LittleEndian.PutUint16(rBytes[1024+0x38:], 0xEF53)
	_ = os.WriteFile(rPath, rBytes, 0o400)
	rSum := sha256.Sum256(rBytes)

	mPath := filepath.Join(dir, "manifest.json")
	m := sandbox.GuestManifestFile{
		Schema: sandbox.GuestManifestSchema,
		Arch:   "amd64",
		Kernel: sandbox.GuestManifestArtifact{Path: kPath, SHA256: hex.EncodeToString(kSum[:])},
		Rootfs: sandbox.GuestManifestArtifact{Path: rPath, SHA256: hex.EncodeToString(rSum[:])},
	}
	rawM, _ := json.Marshal(m)
	_ = os.WriteFile(mPath, rawM, 0o400)

	// 1. Valid manifest + ext4 magic; VirtIO remains UNKNOWN
	pre := sandbox.RunGuestPreflight(ctx, config.Default(), mPath, stageDir)
	if pre.ManifestIntegrity != sandbox.AuditPass || pre.ImmutableStaging != sandbox.AuditPass || !pre.Ext4MagicValid || pre.RootfsIntegrity != sandbox.AuditPass {
		t.Fatalf("unexpected preflight result: %+v", pre)
	}
	if pre.KernelCompatibility != sandbox.AuditUnknown {
		t.Fatalf("expected KernelCompatibility UNKNOWN, got %s", pre.KernelCompatibility)
	}

	// 2. Invalid manifest schema & symlink manifest rejected
	badMPath := filepath.Join(dir, "bad_manifest.json")
	_ = os.WriteFile(badMPath, []byte(`{"schema":"bad","arch":"amd64"}`), 0o400)
	if _, err := sandbox.LoadAndVerifyGuestManifest(badMPath); err == nil {
		t.Fatalf("expected invalid schema rejection")
	}
	symM := filepath.Join(dir, "sym_manifest.json")
	_ = os.Symlink(mPath, symM)
	if _, err := sandbox.LoadAndVerifyGuestManifest(symM); err == nil {
		t.Fatalf("expected symlink manifest rejection")
	}

	// 3. Config audit catches missing serial console and missing root=/dev/vda, and never marks network_isolation PASS
	cfg := config.Default()
	aud := sandbox.AuditFirecrackerConfig(cfg.Sandbox, cfg.Network, sandbox.BootAssets{
		KernelPath: kPath, RootfsPath: rPath, KernelArgs: "quiet",
	})
	if aud["serial_console"] != sandbox.AuditFail || aud["boot_arguments"] != sandbox.AuditFail {
		t.Fatalf("expected serial_console and boot_arguments FAIL when omitted, got %+v", aud)
	}
	if aud["network_isolation"] == sandbox.AuditPass {
		t.Fatalf("network_isolation must never report PASS solely from config")
	}
}

func TestStage36_1SerialHealthAndApprovalBoundaries(t *testing.T) {
	// 1. Valid serial health bound strictly to host case/run/VM (guest_identity spoofing cannot override host context)
	line := []byte(`{"event_type":"agent_health","status":"boot_ok","guest_identity":"spoofed-case-99","case_id":"EVIL-CASE"}`)
	ev, err := telemetry.ParseSerialHealthLine(line, "HOST-CASE", "HOST-RUN", "HOST-VM", 1)
	if err != nil {
		t.Fatalf("ParseSerialHealthLine: %v", err)
	}
	if ev.HostCaseID != "HOST-CASE" || ev.HostRunID != "HOST-RUN" || ev.HostVMID != "HOST-VM" || ev.TrustNote != "untrusted_serial_diagnostic_only" {
		t.Fatalf("unexpected serial health binding: %+v", ev)
	}

	// 2. Malformed JSON, oversized, invalid UTF-8 rejected
	if _, err := telemetry.ParseSerialHealthLine([]byte(`{bad`), "C", "R", "V", 1); err == nil {
		t.Fatalf("expected malformed serial JSON rejection")
	}
	if _, err := telemetry.ParseSerialHealthLine(bytes.Repeat([]byte("a"), telemetry.MaxSerialLineBytes+1), "C", "R", "V", 1); err == nil {
		t.Fatalf("expected oversized serial line rejection")
	}
	if _, err := telemetry.ParseSerialHealthLine([]byte{0xff, 0xfe}, "C", "R", "V", 1); err == nil {
		t.Fatalf("expected invalid UTF-8 serial rejection")
	}

	// 3. Live acceptance without operator approval fails closed with BLOCKED and live_validated=false
	rep := acceptance.EvaluateStage36_1(context.Background(), config.Default(), "/nonexistent/manifest.json", "C1", "R1", acceptance.RAGModeLive, nil)
	if rep.OverallStatus != acceptance.StatusBlocked || rep.LiveValidated || rep.ApprovalValidation != acceptance.StatusApprovalRequired {
		t.Fatalf("expected BLOCKED + APPROVAL_REQUIRED + live_validated=false, got %+v", rep)
	}

	// 4. Expired approval rejected
	past := time.Now().UTC().Add(-time.Hour)
	expAppr := acceptance.RunScopedApproval{
		ApprovalID: "a1", Operator: "op", CaseID: "C1", RunID: "R1",
		Action: "stage36_1_benign_boot", IssuedAt: past.Add(-time.Hour), ExpiresAt: past, Granted: true,
	}
	repExp := acceptance.EvaluateStage36_1(context.Background(), config.Default(), "/nonexistent/manifest.json", "C1", "R1", acceptance.RAGModeLive, &expAppr)
	if repExp.OverallStatus != acceptance.StatusBlocked || repExp.LiveValidated {
		t.Fatalf("expected BLOCKED on expired approval, got %+v", repExp)
	}
}

func TestStage36_1CLIHelpAndSubcommands(t *testing.T) {
	ctx := context.Background()
	var stdout, stderr bytes.Buffer

	for _, args := range [][]string{{"stage36.1", "--help"}, {"stage36.1", "plan"}, {"stage36.1", "audit"}, {"stage36.1", "acceptance", "--offline", "--human"}} {
		stdout.Reset()
		stderr.Reset()
		if code := cli.Execute(ctx, args, &stdout, &stderr, os.Getenv, app.BuildInfo{Version: "36.1-test"}); code != 0 {
			t.Fatalf("%v exited %d: %s", args, code, stderr.String())
		}
	}
	stdout.Reset()
	stderr.Reset()
	if code := cli.Execute(ctx, []string{"stage36.1", "acceptance", "--live"}, &stdout, &stderr, os.Getenv, app.BuildInfo{Version: "36.1-test"}); code != 1 {
		t.Fatalf("expected stage36.1 acceptance --live exit 1 without approval, got %d", code)
	}
}
