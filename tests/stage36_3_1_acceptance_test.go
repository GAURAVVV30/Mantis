package mantis_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/GAURAVVV30/Mantis/internal/acceptance"
	"github.com/GAURAVVV30/Mantis/internal/app"
	"github.com/GAURAVVV30/Mantis/internal/cli"
	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/sandbox"
)

func TestStage36_3_1INetSimConfigAndAudit(t *testing.T) {
	ctx := context.Background()

	// 1. Missing binary & missing config -> FAIL
	missing := acceptance.AuditINetSimReadOnly(ctx, "/nonexistent/inetsim", "/nonexistent/inetsim.conf")
	if missing.INetSimBinary != sandbox.AuditFail || missing.INetSimConfig != sandbox.AuditFail {
		t.Fatalf("expected FAIL for missing inetsim binary/config, got %+v", missing)
	}

	// 2. Wildcard listener config warning
	wild := acceptance.ParseINetSimConfig("/etc/inetsim/inetsim.conf", []byte("service_bind_address 0.0.0.0\nstart_service dns\n"))
	if wild.ExposureAssessment != "wildcard_exposure" || len(wild.Warnings) == 0 {
		t.Fatalf("expected wildcard_exposure warning, got %+v", wild)
	}

	// 3. Commented/default config -> local_loopback_default + warning
	def := acceptance.ParseINetSimConfig("/etc/inetsim/inetsim.conf", []byte("#service_bind_address 10.0.0.1\n"))
	if def.ExposureAssessment != "local_loopback_default" || len(def.Warnings) == 0 {
		t.Fatalf("expected local_loopback_default with warning, got %+v", def)
	}

	// 4. EvaluateStage36_3_1 never sets live_validated=true and keeps RuntimeEvidenceStatus=NOT_CHECKED
	rep := acceptance.EvaluateStage36_3_1(ctx, config.Default(), "/nonexistent/manifest.json", "C1", "R1")
	if rep.SchemaVersion != "mantis.stage36_3_1.acceptance/v1" || rep.LiveValidated {
		t.Fatalf("unexpected stage36.3.1 report: %+v", rep)
	}
	if rep.RuntimeEvidenceStatus != sandbox.AuditNotChecked || rep.JailerConfigStatus != sandbox.AuditFail {
		t.Fatalf("expected RuntimeEvidence=NOT_CHECKED and JailerConfig=FAIL under default config, got %+v", rep)
	}
	if rep.HostNetwork.NetworkIsolationStatus != sandbox.AuditUnknown || rep.HostNetwork.PublicEgressBlocked != sandbox.AuditUnknown {
		t.Fatalf("expected network isolation & egress blocked UNKNOWN, got %+v", rep.HostNetwork)
	}
}

func TestStage36_3_1CLIReadOnlySubcommands(t *testing.T) {
	ctx := context.Background()
	var stdout, stderr bytes.Buffer

	for _, args := range [][]string{
		{"stage36.3.1", "--help"},
		{"stage36.3.1", "audit", "--human"},
		{"stage36.3.1", "inetsim"},
		{"stage36.3.1", "network"},
		{"stage36.3.1", "plan"},
		{"stage36.3.1", "acceptance", "--offline"},
		{"stage36.3.1", "report"},
	} {
		stdout.Reset()
		stderr.Reset()
		if code := cli.Execute(ctx, args, &stdout, &stderr, os.Getenv, app.BuildInfo{Version: "36.3.1-test"}); code != 0 {
			t.Fatalf("%v exited %d: %s", args, code, stderr.String())
		}
	}

	var rep acceptance.Stage36_3_1Report
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
		t.Fatalf("decode stage36.3.1 report: %v", err)
	}
	if rep.LiveValidated || !strings.Contains(rep.ArchitectureModel, "netns") {
		t.Fatalf("unexpected report: %+v", rep)
	}
}
