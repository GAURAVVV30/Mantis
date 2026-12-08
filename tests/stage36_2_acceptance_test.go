package mantis_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/acceptance"
	"github.com/GAURAVVV30/Mantis/internal/app"
	"github.com/GAURAVVV30/Mantis/internal/cli"
	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/sandbox"
)

func TestStage36_2LiveSecurityProfileAndResourcePolicy(t *testing.T) {
	// 1. Default config has require_jailer=false -> LiveSecurityProfile MUST block
	cfg := config.Default()
	if _, err := sandbox.BuildLiveSecurityProfile(cfg.Sandbox, cfg.Network); err == nil || !strings.Contains(err.Error(), "LIVE_PROFILE_BLOCKED") {
		t.Fatalf("expected LIVE_PROFILE_BLOCKED when require_jailer=false, got %v", err)
	}

	// 2. Missing jailer / UID=0 / permissive network all fail closed
	cfg.Sandbox.RequireJailer = true
	cfg.Sandbox.JailerUID = 0
	if _, err := sandbox.BuildLiveSecurityProfile(cfg.Sandbox, cfg.Network); err == nil {
		t.Fatalf("expected failure when JailerUID=0")
	}
	cfg.Sandbox.JailerUID = 1000
	cfg.Sandbox.JailerGID = 1000
	cfg.Network.IsolationRequired = false
	if _, err := sandbox.BuildLiveSecurityProfile(cfg.Sandbox, cfg.Network); err == nil {
		t.Fatalf("expected failure when network.isolation_required=false")
	}
	cfg.Network.IsolationRequired = true
	if p, err := sandbox.BuildLiveSecurityProfile(cfg.Sandbox, cfg.Network); err != nil || p.ProfileDigest == "" {
		t.Fatalf("expected valid LiveSecurityProfile, got err=%v p=%+v", err, p)
	}

	// 3. ResourcePolicy rejects zero, negative, and overflow values
	badRP := sandbox.DefaultStrictResourcePolicy()
	badRP.VCPUs = 0
	if _, err := sandbox.ValidateResourcePolicy(badRP); err == nil {
		t.Fatalf("expected VCPUs=0 rejection")
	}
	badRP = sandbox.DefaultStrictResourcePolicy()
	badRP.MemoryMB = 999999
	if _, err := sandbox.ValidateResourcePolicy(badRP); err == nil {
		t.Fatalf("expected MemoryMB overflow rejection")
	}
}

func TestStage36_2ApprovalReplayConcurrencyAndDigests(t *testing.T) {
	now := time.Now().UTC()
	base := acceptance.HardenedApproval{
		ApprovalID: "appr-s36-2", Operator: "op", CaseID: "C1", RunID: "R1", Action: "boot",
		KernelSHA256: strings.Repeat("a", 64), RootfsSHA256: strings.Repeat("b", 64),
		FirecrackerIdentity: "/usr/local/bin/firecracker", FirecrackerVersion: "v1.18.0",
		JailerIdentity: "/usr/local/bin/jailer", JailerVersion: "v1.18.0",
		VMConfigDigest: "vm-d", JailerConfigDigest: "jl-d", NetworkConfigDigest: "net-d", ResourcePolicyDigest: "res-d",
		IssuedAt: now, ExpiresAt: now.Add(time.Hour), Granted: true,
	}

	// 1. Concurrent replay: only 1 of 8 goroutines may consume the approval
	store := acceptance.NewApprovalStore()
	var okCount int32
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := store.Consume(base, base, now); err == nil {
				atomic.AddInt32(&okCount, 1)
			}
		}()
	}
	wg.Wait()
	if okCount != 1 {
		t.Fatalf("expected exactly 1 concurrent approval consumption, got %d", okCount)
	}

	// 2. Expired, revoked, and digest-mismatched approvals rejected
	exp := base
	exp.ApprovalID = "appr-exp"
	exp.ExpiresAt = now.Add(-time.Minute)
	if err := store.Consume(exp, exp, now); err == nil {
		t.Fatalf("expected expired approval rejection")
	}
	rev := base
	rev.ApprovalID = "appr-rev"
	rev.Revoked = true
	if err := store.Consume(rev, rev, now); err == nil {
		t.Fatalf("expected revoked approval rejection")
	}
	alt := base
	alt.ApprovalID = "appr-dig"
	alt.KernelSHA256 = strings.Repeat("f", 64)
	if err := store.Consume(alt, base, now); err == nil {
		t.Fatalf("expected digest mismatch rejection")
	}
}

func TestStage36_2OwnershipMarkerSymlinkStaleAndConcurrentCleanup(t *testing.T) {
	now := time.Now().UTC()
	root := t.TempDir()

	// 1. Tampered / mismatched ownership marker rejected
	runDir := filepath.Join(root, "run-R1")
	_ = os.MkdirAll(runDir, 0o700)
	_ = acceptance.WriteOwnershipMarkerAtomic(runDir, acceptance.HardenedOwnershipMarker{
		CaseID: "C1", RunID: "R1", VMID: "vm-1", ResourceType: "workspace",
		ConfigDigest: "cfg-1", CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	})
	if err := acceptance.HardenedCleanup(root, "C1", "R1", "vm-1", "WRONG-DIGEST", now); err == nil {
		t.Fatalf("expected config digest mismatch rejection on cleanup")
	}

	// 2. Stale marker rejected
	if err := acceptance.HardenedCleanup(root, "C1", "R1", "vm-1", "cfg-1", now.Add(2*time.Hour)); err == nil || !strings.Contains(err.Error(), "STALE_OWNERSHIP_MARKER") {
		t.Fatalf("expected STALE_OWNERSHIP_MARKER, got %v", err)
	}

	// 3. Symlink runDir rejected
	symDir := filepath.Join(root, "run-SYM")
	_ = os.Symlink(runDir, symDir)
	if err := acceptance.HardenedCleanup(root, "C1", "SYM", "vm-1", "cfg-1", now); err == nil || !strings.Contains(err.Error(), "SYMLINK_CLEANUP_REJECTED") {
		t.Fatalf("expected SYMLINK_CLEANUP_REJECTED, got %v", err)
	}

	// 4. Path traversal rejected
	if err := acceptance.HardenedCleanup(root, "C1", "../R1", "vm-1", "cfg-1", now); err == nil {
		t.Fatalf("expected path traversal rejection")
	}

	// 5. Concurrent idempotent valid cleanup succeeds
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := acceptance.HardenedCleanup(root, "C1", "R1", "vm-1", "cfg-1", now); err != nil {
				t.Errorf("concurrent HardenedCleanup failed: %v", err)
			}
		}()
	}
	wg.Wait()
	if _, err := os.Stat(runDir); !os.IsNotExist(err) {
		t.Fatalf("expected runDir removed after cleanup")
	}
}

func TestStage36_2AcceptanceSeparationAndCLI(t *testing.T) {
	ctx := context.Background()
	var stdout, stderr bytes.Buffer

	for _, args := range [][]string{{"stage36.2", "--help"}, {"stage36.2", "plan"}, {"stage36.2", "audit"}, {"stage36.2", "acceptance", "--offline"}, {"stage36.2", "report", "--human"}} {
		stdout.Reset()
		stderr.Reset()
		if code := cli.Execute(ctx, args, &stdout, &stderr, os.Getenv, app.BuildInfo{Version: "36.2-test"}); code != 0 {
			t.Fatalf("%v exited %d: %s", args, code, stderr.String())
		}
	}

	// Verify separated config vs runtime evidence and live_validated=false
	stdout.Reset()
	_ = cli.Execute(ctx, []string{"stage36.2", "acceptance", "--offline"}, &stdout, &stderr, os.Getenv, app.BuildInfo{Version: "36.2-test"})
	var rep acceptance.Stage36_2Report
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
		t.Fatalf("decode stage36.2 report: %v", err)
	}
	if rep.SchemaVersion != "mantis.stage36_2.acceptance/v1" || rep.LiveValidated {
		t.Fatalf("unexpected stage36.2 report: %+v", rep)
	}
	byKey := map[string]acceptance.SeparatedEvidenceItem{}
	for _, e := range rep.SeparatedEvidence {
		byKey[e.Key] = e
	}
	for _, rtKey := range []string{"jailer_runtime", "host_fs_runtime", "network_runtime", "resource_runtime"} {
		if byKey[rtKey].Status != "NOT_CHECKED" {
			t.Fatalf("expected %s=NOT_CHECKED in Stage 36.2, got %+v", rtKey, byKey[rtKey])
		}
	}
}
