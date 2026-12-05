package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/GAURAVVV30/Mantis/internal/ai"
	"github.com/GAURAVVV30/Mantis/internal/app"
	"github.com/GAURAVVV30/Mantis/internal/attack"
	"github.com/GAURAVVV30/Mantis/internal/cases"
	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/evidence"
	"github.com/GAURAVVV30/Mantis/internal/intel"
	"github.com/GAURAVVV30/Mantis/internal/report"
	"github.com/GAURAVVV30/Mantis/internal/risk"
)

func runReport(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string, globalCfgPath string, build app.BuildInfo) int {
	const reportUsage = `usage: mantis report <generate|list|inspect|validate|verify> [flags] [args]
`
	if len(args) == 0 {
		_, _ = io.WriteString(stderr, reportUsage)
		return 2
	}

	sub := args[0]
	subArgs := args[1:]

	fs := flag.NewFlagSet("mantis report "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	var cfgPath string
	var asJSON bool
	var execID string
	var outPath string
	fs.StringVar(&cfgPath, "config", globalCfgPath, "path to YAML configuration file")
	fs.BoolVar(&asJSON, "json", false, "output as JSON")
	if sub == "generate" {
		fs.StringVar(&execID, "execution", "", "optional execution ID to scope report")
		fs.StringVar(&outPath, "out", "", "optional output XML file path")
	}
	if err := fs.Parse(subArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	gen, err := openReportGenerator(cfgPath, getenv, build.Version)
	if err != nil {
		writeCLIError(stdout, stderr, asJSON, err)
		return 1
	}

	switch sub {
	case "generate":
		if fs.NArg() != 1 || strings.TrimSpace(fs.Arg(0)) == "" {
			_, _ = io.WriteString(stderr, "usage: mantis report generate [--execution EXEC-ID] [--out path] [--config path] [--json] <case-id>\n")
			return 2
		}
		meta, _, err := gen.GenerateReport(ctx, report.GenerateRequest{
			CaseID:      fs.Arg(0),
			ExecutionID: execID,
			OutputPath:  outPath,
		})
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		if asJSON {
			return writeJSONOutput(stdout, stderr, meta)
		}
		_, _ = fmt.Fprintf(stdout, "report=%s case=%s completeness=%s validation=%s sha256=%s path=%s\n",
			meta.ReportID, meta.CaseID, meta.CompletenessStatus, meta.ValidationStatus, meta.ReportSHA256, meta.XMLPath)
		return 0

	case "list":
		caseFilter := ""
		if fs.NArg() == 1 {
			caseFilter = strings.TrimSpace(fs.Arg(0))
		} else if fs.NArg() > 1 {
			_, _ = io.WriteString(stderr, "usage: mantis report list [--config path] [--json] [case-id]\n")
			return 2
		}
		items, err := gen.ListReports(ctx, caseFilter)
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		if asJSON {
			return writeJSONOutput(stdout, stderr, map[string]any{"reports": items})
		}
		if len(items) == 0 {
			_, _ = io.WriteString(stdout, "no reports found\n")
			return 0
		}
		for _, item := range items {
			_, _ = fmt.Fprintf(stdout, "%s  case=%s  completeness=%s  sha256=%s\n",
				item.ReportID, item.CaseID, item.CompletenessStatus, item.ReportSHA256)
		}
		return 0

	case "inspect":
		if fs.NArg() != 1 || strings.TrimSpace(fs.Arg(0)) == "" {
			_, _ = io.WriteString(stderr, "usage: mantis report inspect [--config path] [--json] <report-id>\n")
			return 2
		}
		meta, err := gen.InspectReport(ctx, fs.Arg(0))
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		if asJSON {
			return writeJSONOutput(stdout, stderr, meta)
		}
		_, _ = fmt.Fprintf(stdout, "report=%s case=%s schema=%s completeness=%s validation=%s sha256=%s derived_evidence=%s\n",
			meta.ReportID, meta.CaseID, meta.SchemaVersion, meta.CompletenessStatus, meta.ValidationStatus, meta.ReportSHA256, meta.DerivedEvidenceID)
		return 0

	case "validate":
		if fs.NArg() != 1 || strings.TrimSpace(fs.Arg(0)) == "" {
			_, _ = io.WriteString(stderr, "usage: mantis report validate [--config path] [--json] <path>\n")
			return 2
		}
		if err := gen.ValidateXMLFile(fs.Arg(0)); err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		if asJSON {
			return writeJSONOutput(stdout, stderr, map[string]any{"valid": true, "path": fs.Arg(0)})
		}
		_, _ = fmt.Fprintf(stdout, "valid XML against %s: %s\n", report.DefaultSchemaVersion, fs.Arg(0))
		return 0

	case "verify":
		if fs.NArg() != 1 || strings.TrimSpace(fs.Arg(0)) == "" {
			_, _ = io.WriteString(stderr, "usage: mantis report verify [--config path] [--json] <report-id>\n")
			return 2
		}
		res, err := gen.VerifyReport(ctx, fs.Arg(0))
		if err != nil {
			if asJSON && res != nil {
				_ = writeJSONOutput(stdout, stderr, res)
				return 1
			}
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		if asJSON {
			return writeJSONOutput(stdout, stderr, res)
		}
		_, _ = fmt.Fprintf(stdout, "verified report=%s valid_xsd=%t digest_valid=%t sha256=%s\n",
			res.ReportID, res.ValidXSD, res.DigestValid, res.ReportSHA256)
		return 0

	default:
		_, _ = fmt.Fprintf(stderr, "unknown report subcommand %q\n%s", sub, reportUsage)
		return 2
	}
}

func openReportGenerator(cfgPath string, getenv func(string) string, version string) (*report.Generator, error) {
	cfg, err := config.Load(cfgPath, getenv)
	if err != nil {
		return nil, err
	}
	caseMgr, err := cases.NewManager(cfg.Storage.CasesDir)
	if err != nil {
		return nil, err
	}
	evStore, err := evidence.NewStore(
		cfg.Storage.EvidenceDir,
		cfg.Storage.TempDir,
		cfg.Evidence.MaxEvidenceBytes,
		cfg.Evidence.RetentionDays,
		caseMgr,
	)
	if err != nil {
		return nil, err
	}
	intelStore, err := intel.NewStore(cfg)
	if err != nil {
		return nil, err
	}
	aiAnalyzer, err := ai.NewAnalyzer(cfg, nil, evStore, intelStore)
	if err != nil {
		return nil, err
	}
	dsStore, err := attack.NewDatasetStore(cfg)
	if err != nil {
		return nil, err
	}
	attackMapper := attack.NewMapper(cfg, dsStore, evStore)
	riskAssessor, err := risk.NewAssessor(cfg, evStore, intelStore, attackMapper)
	if err != nil {
		return nil, err
	}
	return report.NewGenerator(cfg, version, caseMgr, evStore, intelStore, aiAnalyzer, attackMapper, riskAssessor)
}
