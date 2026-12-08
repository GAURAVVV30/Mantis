package mantis_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/GAURAVVV30/Mantis/internal/acceptance"
	"github.com/GAURAVVV30/Mantis/internal/ai"
	"github.com/GAURAVVV30/Mantis/internal/app"
	"github.com/GAURAVVV30/Mantis/internal/cli"
	"github.com/GAURAVVV30/Mantis/internal/config"
)

func TestStage31ApprovalBoundariesAndRollback(t *testing.T) {
	ops := acceptance.DefaultStage31Approvals()
	if len(ops) < 4 {
		t.Fatalf("expected 4 default Stage 31 approval operations, got %d", len(ops))
	}

	// 1. Approval bypass & scope confusion: approving ollama does NOT approve firecracker.
	manifest := acceptance.ApprovalManifest{
		ApprovedOps: map[string]bool{"stage31-ollama-activate": true},
	}
	if err := acceptance.ValidateScopedApproval(manifest, ops[2], "/usr/local/bin/firecracker", "abc", "abc"); err == nil {
		t.Fatalf("expected scoped approval failure for unapproved firecracker op")
	}

	// 2. Shell injection rejected
	badCmdOp := ops[0]
	badCmdOp.Command = "ollama serve; rm -rf /tmp/x"
	if err := acceptance.ValidateScopedApproval(manifest, badCmdOp, "", "", ""); err == nil || !strings.Contains(err.Error(), "UNSAFE_COMMAND") {
		t.Fatalf("expected UNSAFE_COMMAND, got: %v", err)
	}

	// 3. Unsafe install path rejected
	fcManifest := acceptance.ApprovalManifest{ApprovedOps: map[string]bool{"stage31-firecracker-install": true}}
	if err := acceptance.ValidateScopedApproval(fcManifest, ops[2], "/etc/passwd", "abc", "abc"); err == nil || !strings.Contains(err.Error(), "UNSAFE_INSTALL_PATH") {
		t.Fatalf("expected UNSAFE_INSTALL_PATH for /etc/passwd, got: %v", err)
	}
	if err := acceptance.ValidateScopedApproval(fcManifest, ops[2], "/usr/local/../etc/shadow", "abc", "abc"); err == nil {
		t.Fatalf("expected traversal rejection")
	}

	// 4. Download source spoofing rejected
	spoofOp := ops[2]
	spoofOp.DownloadSource = "https://evil-mirror.example.com/firecracker"
	if err := acceptance.ValidateScopedApproval(fcManifest, spoofOp, "/usr/local/bin/firecracker", "abc", "abc"); err == nil || !strings.Contains(err.Error(), "UNTRUSTED_SOURCE") {
		t.Fatalf("expected UNTRUSTED_SOURCE, got: %v", err)
	}

	// 5. Checksum mismatch rejected
	if err := acceptance.ValidateScopedApproval(fcManifest, ops[2], "/usr/local/bin/firecracker", "deadbeef", "cafebabe"); err == nil || !strings.Contains(err.Error(), "CHECKSUM_MISMATCH") {
		t.Fatalf("expected CHECKSUM_MISMATCH, got: %v", err)
	}

	// 6. Valid scoped approval succeeds
	if err := acceptance.ValidateScopedApproval(fcManifest, ops[2], "/usr/local/bin/firecracker", "deadbeef", "deadbeef"); err != nil {
		t.Fatalf("expected valid scoped approval to pass, got: %v", err)
	}

	// 7. Rollback ownership confusion: pre-existing or foreign resources require manual review
	rb := acceptance.PlanRollback([]acceptance.OwnedResource{
		{ID: "pre-existing-ollama", Kind: "binary", Target: "/usr/local/bin/ollama", CreatedBy: "mantis-stage31", PreExisting: true},
		{ID: "unknown-owner", Kind: "netns", Target: "mantis-ns", CreatedBy: "unknown", PreExisting: false},
		{ID: "stage31-owned", Kind: "asset", Target: "/var/lib/mantis/guest/vmlinux", CreatedBy: "mantis-stage31", PreExisting: false},
	})
	if !rb.DryRun || len(rb.Actions) != 3 {
		t.Fatalf("unexpected rollback report: %+v", rb)
	}
	if rb.Actions[0].Action != "MANUAL_REVIEW_REQUIRED" || rb.Actions[1].Action != "MANUAL_REVIEW_REQUIRED" {
		t.Fatalf("expected MANUAL_REVIEW_REQUIRED for pre-existing/unowned resources: %+v", rb.Actions)
	}
	if rb.Actions[2].Action != "DRY_RUN_REMOVE" {
		t.Fatalf("expected DRY_RUN_REMOVE for stage31-owned resource: %+v", rb.Actions[2])
	}

	// 8. Unexpected non-loopback Ollama bind rejected when AllowNonLoopback is false
	badCfg := config.Default()
	badCfg.AI.Endpoint = "http://0.0.0.0:11434"
	if _, err := ai.NewBackend(badCfg.AI); err == nil {
		t.Fatalf("expected non-loopback Ollama endpoint to be rejected")
	}
}

func TestStage31CLIAndMockedLiveGranite(t *testing.T) {
	ctx := context.Background()

	// 1. CLI subcommands + backward compatibility
	var stdout, stderr bytes.Buffer
	for _, sub := range []string{"acceptance", "diagnostics", "ollama", "granite", "sandbox", "network", "e2e", "rollback"} {
		stdout.Reset()
		stderr.Reset()
		if code := cli.Execute(ctx, []string{"stage31", sub}, &stdout, &stderr, os.Getenv, app.BuildInfo{Version: "31.0-test"}); code != 0 {
			t.Fatalf("stage31 %s exited %d: %s", sub, code, stderr.String())
		}
	}
	stdout.Reset()
	if code := cli.Execute(ctx, []string{"stage31", "acceptance", "--human"}, &stdout, &stderr, os.Getenv, app.BuildInfo{Version: "31.0-test"}); code != 0 {
		t.Fatalf("stage31 acceptance --human exited %d: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "MANTIS Stage 31 Acceptance") {
		t.Fatalf("expected Stage 31 human header, got: %s", stdout.String())
	}
	for _, prev := range []string{"stage28", "stage29", "stage30"} {
		stdout.Reset()
		if code := cli.Execute(ctx, []string{prev, "acceptance"}, &stdout, &stderr, os.Getenv, app.BuildInfo{Version: "test"}); code != 0 {
			t.Fatalf("%s acceptance regression failed: %s", prev, stderr.String())
		}
	}

	// 2. Mocked live granite4.1:3b server drives Milestones A-C & G to PASS while keeping sandbox/network APPROVAL_REQUIRED
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/version":
			_ = json.NewEncoder(w).Encode(map[string]any{"version": "0.40.21"})
		case "/api/tags":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"models": []map[string]any{{"name": config.ApprovedGraniteModel, "digest": "sha256:s31verified"}},
			})
		case "/api/chat":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"model":       config.ApprovedGraniteModel,
				"done_reason": "stop",
				"message":     map[string]any{"content": `{"status":"ok"}`},
			})
		}
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.AI.Endpoint = srv.URL
	rep := acceptance.EvaluateStage31(ctx, cfg, os.Getenv, "31.0-test")
	byName := map[string]acceptance.Stage30Component{}
	for _, c := range rep.Components {
		byName[c.Component] = c
	}
	for _, comp := range []string{"ollama_activation", "granite_installation", "model_identity_and_inference", "live_rag"} {
		if byName[comp].Status != acceptance.StatusPass || !byName[comp].LiveValidated {
			t.Fatalf("expected %s PASS+LiveValidated under mock granite4.1:3b, got %+v", comp, byName[comp])
		}
	}
}
