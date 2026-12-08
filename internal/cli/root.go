package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/app"
	"github.com/GAURAVVV30/Mantis/internal/cases"
	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/correlation"
	"github.com/GAURAVVV30/Mantis/internal/evidence"
	"github.com/GAURAVVV30/Mantis/internal/execution"
	"github.com/GAURAVVV30/Mantis/internal/ingest"
	"github.com/GAURAVVV30/Mantis/internal/interfaces"
	"github.com/GAURAVVV30/Mantis/internal/logger"
	"github.com/GAURAVVV30/Mantis/internal/network"
	"github.com/GAURAVVV30/Mantis/internal/platform"
	"github.com/GAURAVVV30/Mantis/internal/sandbox"
	"github.com/GAURAVVV30/Mantis/internal/telemetry"
)

const usageText = `mantis - Malware Analysis & Network Threat Investigation System

Usage:
  mantis [global flags] <command> [command flags]

Commands:
  version            Print build and runtime version information
  config validate    Load and validate configuration (YAML + MANTIS_* env)
  doctor             Run passive Stage 1 environment and configuration diagnostics
  serve              Start the Stage 1 orchestrator with /healthz and /readyz
  sample ingest      Safely ingest a local sample and register a forensic case
  case list          List registered forensic cases
  case get           Inspect a registered forensic case by ID
  evidence list      List evidence records (optionally filtered by --case)
  evidence inspect   Inspect an evidence record and its chain of custody
  evidence verify    Verify SHA-256 and custody integrity for an evidence ID or --case
  evidence manifest  Generate a live-verified evidence manifest for a case
  evidence finalize  Seal a verified evidence record as immutable
  sandbox check      Check host KVM, Firecracker, and VM asset prerequisites
  sandbox status     Report configured sandbox runtime status and readiness
  network check      Check host iproute2, nftables, INetSim, and CAP_NET_ADMIN prerequisites
  network status     Report configured network isolation backend and readiness
  execution start    Validate preconditions and start a controlled execution job
  execution status   Inspect an execution job state and transitions
  execution cancel   Cancel an active execution job
  execution list     List persisted execution jobs
  telemetry status   Report telemetry collector readiness and sessions
  telemetry sources           List supported telemetry sources and trust boundaries
  telemetry inspect           Inspect telemetry session status and loss counters for an execution
  telemetry process           Normalize and correlate collected telemetry for an execution
  telemetry correlations      Show correlated behavioral relationships for an execution
  telemetry behavior          Show factual behavioral records for an execution
  telemetry processing-status Show Stage 8 processing completeness and provenance status
  intel import                Import a local threat intelligence feed (MANTIS JSON or STIX 2.1)
  intel lookup                Query the local threat intelligence knowledge base for an IOC
  intel sources               List imported local threat intelligence sources and provenance
  intel status                Report local knowledge base status and freshness counts
  intel verify                Verify integrity digests of local knowledge base records
  intel enrich                Enrich Stage 8 observations for an execution using local intel
  ai status                   Report local AI backend and model readiness
  ai models                   List models available in the local AI backend
  ai analyze                  Run evidence-grounded local AI + RAG analysis on a case or execution
  ai analysis                 Inspect a persisted AI analysis report and citations
  attack status               Report local MITRE ATT&CK dataset status and version
  attack dataset validate     Validate a local ATT&CK dataset file without importing
  attack dataset import       Import a local versioned ATT&CK dataset file
  attack map                  Map execution observations to local ATT&CK techniques
  attack mappings             List persisted ATT&CK mapping sets for an execution
  attack techniques           Show mapped ATT&CK techniques for an execution
  risk assess                 Compute explainable risk assessment for an execution
  risk show                   Show a persisted risk assessment by ID
  risk history                Show risk assessment history for an execution
  report generate             Generate an XSD-validated XML forensic report for a case
  report list                 List persisted XML forensic reports
  report inspect              Inspect persisted XML report metadata
  report validate             Validate an XML report file against the Stage 12 XSD
  report verify               Verify XSD schema and canonical SHA-256 of a stored report
  investigate                 Run bounded Granite agentic investigation on an artifact
  investigation               Inspect or cancel an agentic investigation
  analyze                     Run bounded static, memory, or PCAP forensic analysis
  knowledge                   Manage local threat intelligence acquisition & hybrid RAG
  stage27 acceptance          Run passive Stage 27 operational acceptance diagnostics
  stage28 acceptance          Run passive Stage 28 operational acceptance & model policy diagnostics
  stage29 acceptance          Run passive Stage 29 operational acceptance diagnostics
  stage30 acceptance          Run passive Stage 30 live-readiness & reproducible acceptance
  stage31 acceptance          Run passive Stage 31 approval-gated provisioning & live acceptance
  stage32 acceptance          Run Stage 32 acceptance & live/offline RAG validation
  stage33 acceptance          Run Stage 33 RAG-to-Agent & evidence provenance acceptance
  stage34 acceptance          Run Stage 34 Evidence Graph & Cross-Source Correlation acceptance
  stage35 acceptance          Run Stage 35 Firecracker runtime & guest telemetry acceptance
  stage36 acceptance          Run Stage 36 approval-gated provisioning & benign microVM acceptance
  stage36.1 acceptance        Run Stage 36.1 Firecracker guest boot preflight & isolation audit
  stage36.2 acceptance        Run Stage 36.2 runtime isolation & approval hardening acceptance
  stage36.3 acceptance        Run Stage 36.3 approved benign Firecracker boot acceptance
  stage36.3.1 audit           Run Stage 36.3.1 read-only INetSim & isolation readiness audit

Global Flags:
  --config string      Path to YAML configuration file
  --log-level string   Override log level (debug, info, warn, error)
  --log-format string  Override log format (json, text)
  -h, --help           Show help
`

// Execute runs the MANTIS CLI and returns an OS exit code.
func Execute(
	ctx context.Context,
	args []string,
	stdout io.Writer,
	stderr io.Writer,
	getenv func(string) string,
	build app.BuildInfo,
) int {
	if ctx == nil {
		ctx = context.Background()
	}

	globalFlags := flag.NewFlagSet("mantis", flag.ContinueOnError)
	globalFlags.SetOutput(stderr)

	var cfgPath string
	var logLevel string
	var logFormat string
	globalFlags.StringVar(&cfgPath, "config", "", "path to YAML configuration file")
	globalFlags.StringVar(&logLevel, "log-level", "", "override log level (debug, info, warn, error)")
	globalFlags.StringVar(&logFormat, "log-format", "", "override log format (json, text)")
	globalFlags.Usage = func() {
		_, _ = io.WriteString(stderr, usageText)
	}

	if err := globalFlags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	rest := globalFlags.Args()
	if len(rest) == 0 {
		_, _ = io.WriteString(stderr, usageText)
		return 2
	}

	cmd := rest[0]
	cmdArgs := rest[1:]

	switch cmd {
	case "help":
		_, _ = io.WriteString(stdout, usageText)
		return 0
	case "version":
		return runVersion(cmdArgs, stdout, stderr, build)
	case "config":
		return runConfig(cmdArgs, stdout, stderr, getenv, cfgPath)
	case "doctor":
		return runDoctor(ctx, cmdArgs, stdout, stderr, getenv, cfgPath)
	case "serve":
		return runServe(ctx, cmdArgs, stdout, stderr, getenv, build, cfgPath, logLevel, logFormat)
	case "sample":
		return runSample(ctx, cmdArgs, stdout, stderr, getenv, cfgPath, logLevel, logFormat)
	case "case":
		return runCase(ctx, cmdArgs, stdout, stderr, getenv, cfgPath)
	case "evidence":
		return runEvidence(ctx, cmdArgs, stdout, stderr, getenv, cfgPath)
	case "sandbox":
		return runSandbox(ctx, cmdArgs, stdout, stderr, getenv, cfgPath)
	case "network":
		return runNetwork(ctx, cmdArgs, stdout, stderr, getenv, cfgPath)
	case "execution":
		return runExecution(ctx, cmdArgs, stdout, stderr, getenv, cfgPath)
	case "telemetry":
		return runTelemetry(ctx, cmdArgs, stdout, stderr, getenv, cfgPath)
	case "intel":
		return runIntel(ctx, cmdArgs, stdout, stderr, getenv, cfgPath)
	case "ai":
		return runAI(ctx, cmdArgs, stdout, stderr, getenv, cfgPath)
	case "attack":
		return runAttack(ctx, cmdArgs, stdout, stderr, getenv, cfgPath)
	case "risk":
		return runRisk(ctx, cmdArgs, stdout, stderr, getenv, cfgPath)
	case "report":
		return runReport(ctx, cmdArgs, stdout, stderr, getenv, cfgPath, build)
	case "investigate":
		return runInvestigate(ctx, cmdArgs, stdout, stderr, getenv, cfgPath)
	case "investigation":
		return runInvestigationCmd(ctx, cmdArgs, stdout, stderr, getenv, cfgPath)
	case "analyze":
		return runAnalyze(ctx, cmdArgs, stdout, stderr, getenv, cfgPath)
	case "knowledge":
		return runKnowledge(ctx, cmdArgs, stdout, stderr, getenv, cfgPath)
	case "stage27":
		return runStage27(ctx, cmdArgs, stdout, stderr, getenv, cfgPath)
	case "stage28":
		return runStage28(ctx, cmdArgs, stdout, stderr, getenv, cfgPath)
	case "stage29":
		return runStage29(ctx, cmdArgs, stdout, stderr, getenv, cfgPath)
	case "stage30":
		return runStage30(ctx, cmdArgs, stdout, stderr, getenv, cfgPath, build.Version)
	case "stage31":
		return runStage31(ctx, cmdArgs, stdout, stderr, getenv, cfgPath, build.Version)
	case "stage32":
		return runStage32(ctx, cmdArgs, stdout, stderr, getenv, cfgPath, build.Version)
	case "stage33":
		return runStage33(ctx, cmdArgs, stdout, stderr, getenv, cfgPath, build.Version)
	case "stage34":
		return runStage34(ctx, cmdArgs, stdout, stderr, getenv, cfgPath, build.Version)
	case "stage35":
		return runStage35(ctx, cmdArgs, stdout, stderr, getenv, cfgPath, build.Version)
	case "stage36":
		return runStage36(ctx, cmdArgs, stdout, stderr, getenv, cfgPath, build.Version)
	case "stage36.1":
		return runStage36_1(ctx, cmdArgs, stdout, stderr, getenv, cfgPath)
	case "stage36.2":
		return runStage36_2(ctx, cmdArgs, stdout, stderr, getenv, cfgPath)
	case "stage36.3":
		return runStage36_3(ctx, cmdArgs, stdout, stderr, getenv, cfgPath)
	case "stage36.3.1":
		return runStage36_3_1(ctx, cmdArgs, stdout, stderr, getenv, cfgPath)
	default:
		_, _ = fmt.Fprintf(stderr, "unknown command %q\n\n%s", cmd, usageText)
		return 2
	}
}

func runVersion(args []string, stdout, stderr io.Writer, build app.BuildInfo) int {
	fs := flag.NewFlagSet("mantis version", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var asJSON bool
	fs.BoolVar(&asJSON, "json", false, "output version information as JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(build); err != nil {
			_, _ = fmt.Fprintf(stderr, "encode version json: %v\n", err)
			return 1
		}
		return 0
	}

	_, _ = fmt.Fprintf(stdout, "mantis version %s (commit=%s, built=%s, go=%s, platform=%s)\n",
		build.Version, build.Commit, build.Date, build.GoVersion, build.Platform)
	return 0
}

func runConfig(args []string, stdout, stderr io.Writer, getenv func(string) string, globalCfgPath string) int {
	if len(args) == 0 {
		_, _ = io.WriteString(stderr, "usage: mantis config validate [--config path] [--json]\n")
		return 2
	}

	sub := args[0]
	subArgs := args[1:]
	if sub != "validate" {
		_, _ = fmt.Fprintf(stderr, "unknown config subcommand %q\nusage: mantis config validate [--config path] [--json]\n", sub)
		return 2
	}

	fs := flag.NewFlagSet("mantis config validate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := globalCfgPath
	var asJSON bool
	fs.StringVar(&cfgPath, "config", globalCfgPath, "path to YAML configuration file")
	fs.BoolVar(&asJSON, "json", false, "output validation result as JSON")
	if err := fs.Parse(subArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	cfg, err := config.Load(cfgPath, getenv)
	if err != nil {
		if asJSON {
			_ = json.NewEncoder(stdout).Encode(map[string]any{
				"valid": false,
				"error": err.Error(),
			})
		} else {
			_, _ = fmt.Fprintf(stderr, "configuration invalid: %v\n", err)
		}
		return 1
	}

	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{
			"valid":  true,
			"config": cfg,
		})
		return 0
	}

	source := "defaults + env"
	if cfgPath != "" {
		source = cfgPath
	}
	_, _ = fmt.Fprintf(stdout, "configuration valid (%s)\n", source)
	return 0
}

func runDoctor(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string, globalCfgPath string) int {
	fs := flag.NewFlagSet("mantis doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := globalCfgPath
	var asJSON bool
	fs.StringVar(&cfgPath, "config", globalCfgPath, "path to YAML configuration file")
	fs.BoolVar(&asJSON, "json", false, "output diagnostics as JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	cfg, loadErr := config.Load(cfgPath, getenv)
	report := app.RunDoctor(ctx, cfg, cfgPath, loadErr)

	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
	} else {
		for _, chk := range report.Checks {
			stageTag := ""
			if chk.FutureStage != "" {
				stageTag = " [" + chk.FutureStage + "]"
			}
			_, _ = fmt.Fprintf(stdout, "[%s] %s%s: %s\n", strings.ToUpper(chk.Status), chk.Name, stageTag, chk.Detail)
		}
	}

	if !report.Healthy {
		return 1
	}
	return 0
}

func runServe(
	ctx context.Context,
	args []string,
	stdout io.Writer,
	stderr io.Writer,
	getenv func(string) string,
	build app.BuildInfo,
	globalCfgPath string,
	globalLogLevel string,
	globalLogFormat string,
) int {
	fs := flag.NewFlagSet("mantis serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := globalCfgPath
	logLevel := globalLogLevel
	logFormat := globalLogFormat
	fs.StringVar(&cfgPath, "config", globalCfgPath, "path to YAML configuration file")
	fs.StringVar(&logLevel, "log-level", globalLogLevel, "override log level (debug, info, warn, error)")
	fs.StringVar(&logFormat, "log-format", globalLogFormat, "override log format (json, text)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	cfg, err := config.Load(cfgPath, getenv)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "load config: %v\n", err)
		return 1
	}

	if logLevel != "" {
		cfg.Logging.Level = logLevel
	}
	if logFormat != "" {
		cfg.Logging.Format = logFormat
	}
	if err := cfg.Validate(); err != nil {
		_, _ = fmt.Fprintf(stderr, "invalid config: %v\n", err)
		return 1
	}

	log, err := logger.New(cfg.Logging, stdout)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "init logger: %v\n", err)
		return 1
	}

	application, err := app.New(cfg, log, build)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "init app: %v\n", err)
		return 1
	}

	sigCtx, cancel := platform.SignalContext(ctx)
	defer cancel()

	if err := application.Run(sigCtx); err != nil {
		_, _ = fmt.Fprintf(stderr, "serve failed: %v\n", err)
		return 1
	}

	return 0
}

func runSample(
	ctx context.Context,
	args []string,
	stdout io.Writer,
	stderr io.Writer,
	getenv func(string) string,
	globalCfgPath string,
	globalLogLevel string,
	globalLogFormat string,
) int {
	if len(args) == 0 {
		_, _ = io.WriteString(stderr, "usage: mantis sample ingest [--config path] [--json] <path>\n")
		return 2
	}

	sub := args[0]
	subArgs := args[1:]
	if sub != "ingest" {
		_, _ = fmt.Fprintf(stderr, "unknown sample subcommand %q\nusage: mantis sample ingest [--config path] [--json] <path>\n", sub)
		return 2
	}

	fs := flag.NewFlagSet("mantis sample ingest", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := globalCfgPath
	logLevel := globalLogLevel
	logFormat := globalLogFormat
	var asJSON bool
	fs.StringVar(&cfgPath, "config", globalCfgPath, "path to YAML configuration file")
	fs.StringVar(&logLevel, "log-level", globalLogLevel, "override log level (debug, info, warn, error)")
	fs.StringVar(&logFormat, "log-format", globalLogFormat, "override log format (json, text)")
	fs.BoolVar(&asJSON, "json", false, "output ingestion result as JSON")
	if err := fs.Parse(subArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	rest := fs.Args()
	if len(rest) != 1 {
		_, _ = io.WriteString(stderr, "usage: mantis sample ingest [--config path] [--json] <path>\n")
		return 2
	}
	samplePath := rest[0]

	cfg, err := config.Load(cfgPath, getenv)
	if err != nil {
		writeCLIError(stdout, stderr, asJSON, err)
		return 1
	}
	if logLevel != "" {
		cfg.Logging.Level = logLevel
	}
	if logFormat != "" {
		cfg.Logging.Format = logFormat
	}
	if err := cfg.Validate(); err != nil {
		writeCLIError(stdout, stderr, asJSON, err)
		return 1
	}

	// Audit logs go to stderr so stdout remains clean for human or --json output.
	log, err := logger.New(cfg.Logging, stderr)
	if err != nil {
		writeCLIError(stdout, stderr, asJSON, err)
		return 1
	}

	svc, err := ingest.NewService(cfg, log)
	if err != nil {
		writeCLIError(stdout, stderr, asJSON, err)
		return 1
	}

	res, err := svc.IngestFile(ctx, samplePath)
	if err != nil {
		writeCLIError(stdout, stderr, asJSON, err)
		return 1
	}

	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res); err != nil {
			_, _ = fmt.Fprintf(stderr, "encode ingestion json: %v\n", err)
			return 1
		}
		return 0
	}

	_, _ = fmt.Fprintf(stdout, "case_id: %s\n", res.Case.ID)
	if res.EvidenceID != "" {
		_, _ = fmt.Fprintf(stdout, "evidence_id: %s\n", res.EvidenceID)
	}
	_, _ = fmt.Fprintf(stdout, "state: %s\n", res.Case.State)
	_, _ = fmt.Fprintf(stdout, "sha256: %s\n", res.Case.SampleSHA256)
	_, _ = fmt.Fprintf(stdout, "filename: %s\n", res.Case.OriginalFilename)
	_, _ = fmt.Fprintf(stdout, "size_bytes: %d\n", res.Case.SizeBytes)
	_, _ = fmt.Fprintf(stdout, "detected_type: %s (%s)\n", res.Case.DetectedType, res.Case.DetectedMIME)
	_, _ = fmt.Fprintf(stdout, "duplicate: %t\n", res.Duplicate)
	if res.Duplicate {
		_, _ = fmt.Fprintf(stdout, "canonical_case_id: %s\n", res.CanonicalCaseID)
	}
	_, _ = fmt.Fprintf(stdout, "storage_path: %s\n", res.Case.StoragePath)
	return 0
}

func runCase(
	ctx context.Context,
	args []string,
	stdout io.Writer,
	stderr io.Writer,
	getenv func(string) string,
	globalCfgPath string,
) int {
	if len(args) == 0 {
		_, _ = io.WriteString(stderr, "usage: mantis case <list|get> [flags]\n")
		return 2
	}

	sub := args[0]
	subArgs := args[1:]

	switch sub {
	case "list":
		fs := flag.NewFlagSet("mantis case list", flag.ContinueOnError)
		fs.SetOutput(stderr)
		cfgPath := globalCfgPath
		var asJSON bool
		fs.StringVar(&cfgPath, "config", globalCfgPath, "path to YAML configuration file")
		fs.BoolVar(&asJSON, "json", false, "output case list as JSON")
		if err := fs.Parse(subArgs); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}

		cfg, err := config.Load(cfgPath, getenv)
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		mgr, err := cases.NewManager(cfg.Storage.CasesDir)
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		recs, err := mgr.ListCases(ctx)
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}

		if asJSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(map[string]any{"cases": recs})
			return 0
		}
		if len(recs) == 0 {
			_, _ = io.WriteString(stdout, "no cases registered\n")
			return 0
		}
		for _, r := range recs {
			_, _ = fmt.Fprintf(stdout, "%s  state=%s  sha256=%s  type=%s  size=%d  file=%s\n",
				r.ID, r.State, r.SampleSHA256, r.DetectedType, r.SizeBytes, r.OriginalFilename)
		}
		return 0

	case "get":
		fs := flag.NewFlagSet("mantis case get", flag.ContinueOnError)
		fs.SetOutput(stderr)
		cfgPath := globalCfgPath
		var asJSON bool
		fs.StringVar(&cfgPath, "config", globalCfgPath, "path to YAML configuration file")
		fs.BoolVar(&asJSON, "json", false, "output case record as JSON")
		if err := fs.Parse(subArgs); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		rest := fs.Args()
		if len(rest) != 1 {
			_, _ = io.WriteString(stderr, "usage: mantis case get [--config path] [--json] <case-id>\n")
			return 2
		}

		cfg, err := config.Load(cfgPath, getenv)
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		mgr, err := cases.NewManager(cfg.Storage.CasesDir)
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		rec, err := mgr.GetCaseRecord(ctx, interfaces.CaseID(rest[0]))
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}

		if asJSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(rec)
			return 0
		}
		_, _ = fmt.Fprintf(stdout, "case_id: %s\nstate: %s\nsha256: %s\nfilename: %s\nsize_bytes: %d\ndetected_type: %s (%s)\nduplicate: %t\nstorage_path: %s\n",
			rec.ID, rec.State, rec.SampleSHA256, rec.OriginalFilename, rec.SizeBytes, rec.DetectedType, rec.DetectedMIME, rec.Duplicate, rec.StoragePath)
		return 0

	default:
		_, _ = fmt.Fprintf(stderr, "unknown case subcommand %q\nusage: mantis case <list|get> [flags]\n", sub)
		return 2
	}
}

func writeCLIError(stdout, stderr io.Writer, asJSON bool, err error) {
	if asJSON {
		_ = json.NewEncoder(stdout).Encode(map[string]any{
			"error": err.Error(),
		})
		return
	}
	_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
}

func runEvidence(
	ctx context.Context,
	args []string,
	stdout io.Writer,
	stderr io.Writer,
	getenv func(string) string,
	globalCfgPath string,
) int {
	const evUsage = "usage: mantis evidence <list|inspect|verify|manifest|finalize> [flags] [args]\n"
	if len(args) == 0 {
		_, _ = io.WriteString(stderr, evUsage)
		return 2
	}

	sub := args[0]
	subArgs := args[1:]

	switch sub {
	case "list":
		fs := flag.NewFlagSet("mantis evidence list", flag.ContinueOnError)
		fs.SetOutput(stderr)
		cfgPath := globalCfgPath
		var caseID string
		var asJSON bool
		fs.StringVar(&cfgPath, "config", globalCfgPath, "path to YAML configuration file")
		fs.StringVar(&caseID, "case", "", "filter evidence by case ID")
		fs.BoolVar(&asJSON, "json", false, "output evidence list as JSON")
		if err := fs.Parse(subArgs); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}

		store, err := openEvidenceStore(cfgPath, getenv)
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}

		var recs []evidence.Record
		if strings.TrimSpace(caseID) != "" {
			recs, err = store.ListByCase(ctx, interfaces.CaseID(strings.TrimSpace(caseID)))
		} else {
			recs, err = store.ListAll(ctx)
		}
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}

		if asJSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(map[string]any{"evidence": recs})
			return 0
		}
		if len(recs) == 0 {
			_, _ = io.WriteString(stdout, "no evidence records found\n")
			return 0
		}
		for _, r := range recs {
			_, _ = fmt.Fprintf(stdout, "%s  case=%s  class=%s  type=%s  state=%s  verified=%s  sha256=%s  size=%d\n",
				r.ID, r.CaseID, r.Class, r.Type, r.State, r.VerificationStatus, r.SHA256, r.SizeBytes)
		}
		return 0

	case "inspect":
		fs := flag.NewFlagSet("mantis evidence inspect", flag.ContinueOnError)
		fs.SetOutput(stderr)
		cfgPath := globalCfgPath
		var asJSON bool
		fs.StringVar(&cfgPath, "config", globalCfgPath, "path to YAML configuration file")
		fs.BoolVar(&asJSON, "json", false, "output evidence inspection as JSON")
		if err := fs.Parse(subArgs); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		rest := fs.Args()
		if len(rest) != 1 {
			_, _ = io.WriteString(stderr, "usage: mantis evidence inspect [--config path] [--json] <evidence-id>\n")
			return 2
		}

		store, err := openEvidenceStore(cfgPath, getenv)
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		res, err := store.Inspect(ctx, interfaces.EvidenceID(rest[0]))
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}

		if asJSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(res)
			return 0
		}
		r := res.Record
		_, _ = fmt.Fprintf(stdout, "evidence_id: %s\ncase_id: %s\nclass: %s\ntype: %s\nstate: %s\nverification_status: %s\nsha256: %s\nsize_bytes: %d\nstorage_ref: %s\nsource: %s\ncustody_valid: %t\ncustody_events: %d\n",
			r.ID, r.CaseID, r.Class, r.Type, r.State, r.VerificationStatus, r.SHA256, r.SizeBytes, r.StorageRef, r.Source, res.CustodyValid, len(res.Custody))
		for _, evt := range res.Custody {
			_, _ = fmt.Fprintf(stdout, "  [%d] %s  type=%s  actor=%s  result=%s  hash=%s\n",
				evt.Sequence, evt.Timestamp.Format("2006-01-02T15:04:05Z"), evt.EventType, evt.Actor, evt.Result, evt.EventHash)
		}
		return 0

	case "verify":
		fs := flag.NewFlagSet("mantis evidence verify", flag.ContinueOnError)
		fs.SetOutput(stderr)
		cfgPath := globalCfgPath
		var caseID string
		var asJSON bool
		fs.StringVar(&cfgPath, "config", globalCfgPath, "path to YAML configuration file")
		fs.StringVar(&caseID, "case", "", "verify all evidence belonging to a case ID")
		fs.BoolVar(&asJSON, "json", false, "output verification report as JSON")
		if err := fs.Parse(subArgs); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}

		store, err := openEvidenceStore(cfgPath, getenv)
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}

		rest := fs.Args()
		if strings.TrimSpace(caseID) != "" && len(rest) == 0 {
			recs, err := store.ListByCase(ctx, interfaces.CaseID(strings.TrimSpace(caseID)))
			if err != nil {
				writeCLIError(stdout, stderr, asJSON, err)
				return 1
			}
			if len(recs) == 0 {
				writeCLIError(stdout, stderr, asJSON, fmt.Errorf("no evidence found for case %s", caseID))
				return 1
			}
			reports := make([]evidence.VerificationReport, 0, len(recs))
			allOK := true
			for _, rec := range recs {
				rep, repErr := store.VerifyReport(ctx, rec.ID, "cli-verify")
				if repErr != nil {
					writeCLIError(stdout, stderr, asJSON, repErr)
					return 1
				}
				if !rep.BlobValid || !rep.CustodyValid {
					allOK = false
				}
				reports = append(reports, rep)
			}
			if asJSON {
				enc := json.NewEncoder(stdout)
				enc.SetIndent("", "  ")
				_ = enc.Encode(map[string]any{"all_verified": allOK, "reports": reports})
			} else {
				for _, rep := range reports {
					_, _ = fmt.Fprintf(stdout, "%s  status=%s  blob_valid=%t  custody_valid=%t\n",
						rep.EvidenceID, rep.Status, rep.BlobValid, rep.CustodyValid)
				}
			}
			if !allOK {
				return 1
			}
			return 0
		}

		if len(rest) != 1 {
			_, _ = io.WriteString(stderr, "usage: mantis evidence verify [--config path] [--json] (<evidence-id> | --case <case-id>)\n")
			return 2
		}

		rep, err := store.VerifyReport(ctx, interfaces.EvidenceID(rest[0]), "cli-verify")
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		if asJSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(rep)
		} else {
			_, _ = fmt.Fprintf(stdout, "evidence_id: %s\nstatus: %s\nblob_valid: %t\ncustody_valid: %t\nexpected_sha256: %s\nactual_sha256: %s\n",
				rep.EvidenceID, rep.Status, rep.BlobValid, rep.CustodyValid, rep.ExpectedSHA256, rep.ActualSHA256)
			if rep.Error != "" {
				_, _ = fmt.Fprintf(stderr, "verification_error: %s\n", rep.Error)
			}
		}
		if !rep.BlobValid || !rep.CustodyValid {
			return 1
		}
		return 0

	case "manifest":
		fs := flag.NewFlagSet("mantis evidence manifest", flag.ContinueOnError)
		fs.SetOutput(stderr)
		cfgPath := globalCfgPath
		var asJSON bool
		fs.StringVar(&cfgPath, "config", globalCfgPath, "path to YAML configuration file")
		fs.BoolVar(&asJSON, "json", false, "output manifest as JSON")
		if err := fs.Parse(subArgs); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		rest := fs.Args()
		if len(rest) != 1 {
			_, _ = io.WriteString(stderr, "usage: mantis evidence manifest [--config path] [--json] <case-id>\n")
			return 2
		}

		store, err := openEvidenceStore(cfgPath, getenv)
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		m, err := store.Manifest(ctx, interfaces.CaseID(rest[0]))
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		if asJSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(m)
			return 0
		}
		_, _ = fmt.Fprintf(stdout, "case_id: %s\ntotal_items: %d (raw=%d, derived=%d)\nall_verified: %t\nmanifest_sha256: %s\n",
			m.CaseID, m.TotalItems, m.RawItems, m.DerivedItems, m.AllVerified, m.ManifestSHA256)
		for _, item := range m.Items {
			_, _ = fmt.Fprintf(stdout, "  %s  class=%s  type=%s  live_verified=%t  sha256=%s\n",
				item.EvidenceID, item.Class, item.Type, item.LiveVerified, item.SHA256)
		}
		return 0

	case "finalize":
		fs := flag.NewFlagSet("mantis evidence finalize", flag.ContinueOnError)
		fs.SetOutput(stderr)
		cfgPath := globalCfgPath
		var asJSON bool
		fs.StringVar(&cfgPath, "config", globalCfgPath, "path to YAML configuration file")
		fs.BoolVar(&asJSON, "json", false, "output finalized evidence record as JSON")
		if err := fs.Parse(subArgs); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		rest := fs.Args()
		if len(rest) != 1 {
			_, _ = io.WriteString(stderr, "usage: mantis evidence finalize [--config path] [--json] <evidence-id>\n")
			return 2
		}

		store, err := openEvidenceStore(cfgPath, getenv)
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		rec, err := store.Finalize(ctx, interfaces.EvidenceID(rest[0]), "cli-finalize")
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		if asJSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(rec)
			return 0
		}
		_, _ = fmt.Fprintf(stdout, "evidence_id: %s\nstate: %s\nfinalized_at: %s\n",
			rec.ID, rec.State, rec.FinalizedAt.Format("2006-01-02T15:04:05Z"))
		return 0

	default:
		_, _ = fmt.Fprintf(stderr, "unknown evidence subcommand %q\n%s", sub, evUsage)
		return 2
	}
}

func openEvidenceStore(cfgPath string, getenv func(string) string) (*evidence.Store, error) {
	cfg, err := config.Load(cfgPath, getenv)
	if err != nil {
		return nil, err
	}
	caseMgr, err := cases.NewManager(cfg.Storage.CasesDir)
	if err != nil {
		return nil, err
	}
	return evidence.NewStore(
		cfg.Storage.EvidenceDir,
		cfg.Storage.TempDir,
		cfg.Evidence.MaxEvidenceBytes,
		cfg.Evidence.RetentionDays,
		caseMgr,
	)
}

func runSandbox(
	ctx context.Context,
	args []string,
	stdout io.Writer,
	stderr io.Writer,
	getenv func(string) string,
	globalCfgPath string,
) int {
	const sbUsage = "usage: mantis sandbox <check|status> [--config path] [--json]\n"
	if len(args) == 0 {
		_, _ = io.WriteString(stderr, sbUsage)
		return 2
	}

	sub := args[0]
	subArgs := args[1:]
	if sub != "check" && sub != "status" {
		_, _ = fmt.Fprintf(stderr, "unknown sandbox subcommand %q\n%s", sub, sbUsage)
		return 2
	}

	fs := flag.NewFlagSet("mantis sandbox "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := globalCfgPath
	var asJSON bool
	fs.StringVar(&cfgPath, "config", globalCfgPath, "path to YAML configuration file")
	fs.BoolVar(&asJSON, "json", false, "output sandbox diagnostics as JSON")
	if err := fs.Parse(subArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	cfg, err := config.Load(cfgPath, getenv)
	if err != nil {
		writeCLIError(stdout, stderr, asJSON, err)
		return 1
	}

	log, err := logger.New(cfg.Logging, stderr)
	if err != nil {
		writeCLIError(stdout, stderr, asJSON, err)
		return 1
	}

	rt, err := sandbox.NewFirecrackerRuntime(cfg, log)
	if err != nil {
		writeCLIError(stdout, stderr, asJSON, err)
		return 1
	}

	if sub == "check" {
		rep := rt.CheckPrerequisites(ctx)
		if asJSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(rep)
		} else {
			_, _ = fmt.Fprintf(stdout, "runtime: %s\nready: %t\n", rep.Runtime, rep.Ready)
			for _, chk := range rep.Checks {
				_, _ = fmt.Fprintf(stdout, "[%s] %s: %s\n", strings.ToUpper(chk.Status), chk.Name, chk.Detail)
			}
		}
		if !rep.Ready {
			return 1
		}
		return 0
	}

	st := rt.Status(ctx)
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(st)
	} else {
		_, _ = fmt.Fprintf(stdout, "runtime: %s\nready: %t\nactive_instances: %d\n", st.Runtime, st.Ready, st.ActiveInstances)
		for _, chk := range st.Prerequisites.Checks {
			_, _ = fmt.Fprintf(stdout, "[%s] %s: %s\n", strings.ToUpper(chk.Status), chk.Name, chk.Detail)
		}
	}
	return 0
}

func runNetwork(
	ctx context.Context,
	args []string,
	stdout io.Writer,
	stderr io.Writer,
	getenv func(string) string,
	globalCfgPath string,
) int {
	const netUsage = "usage: mantis network <check|status> [--config path] [--json]\n"
	if len(args) == 0 {
		_, _ = io.WriteString(stderr, netUsage)
		return 2
	}

	sub := args[0]
	subArgs := args[1:]
	if sub != "check" && sub != "status" {
		_, _ = fmt.Fprintf(stderr, "unknown network subcommand %q\n%s", sub, netUsage)
		return 2
	}

	fs := flag.NewFlagSet("mantis network "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := globalCfgPath
	var asJSON bool
	fs.StringVar(&cfgPath, "config", globalCfgPath, "path to YAML configuration file")
	fs.BoolVar(&asJSON, "json", false, "output network diagnostics as JSON")
	if err := fs.Parse(subArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	cfg, err := config.Load(cfgPath, getenv)
	if err != nil {
		writeCLIError(stdout, stderr, asJSON, err)
		return 1
	}

	log, err := logger.New(cfg.Logging, stderr)
	if err != nil {
		writeCLIError(stdout, stderr, asJSON, err)
		return 1
	}

	mgr, err := network.NewIsolationManager(cfg, log)
	if err != nil {
		writeCLIError(stdout, stderr, asJSON, err)
		return 1
	}

	if sub == "check" {
		rep := mgr.CheckPrerequisites(ctx)
		if asJSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(rep)
		} else {
			_, _ = fmt.Fprintf(stdout, "backend: %s\nready: %t\n", rep.Backend, rep.Ready)
			for _, chk := range rep.Checks {
				_, _ = fmt.Fprintf(stdout, "[%s] %s: %s\n", strings.ToUpper(chk.Status), chk.Name, chk.Detail)
			}
		}
		if !rep.Ready {
			return 1
		}
		return 0
	}

	st := mgr.Status(ctx)
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(st)
	} else {
		_, _ = fmt.Fprintf(stdout, "backend: %s\nready: %t\nactive_instances: %d\n", st.Backend, st.Ready, st.ActiveInstances)
		for _, chk := range st.Prerequisites.Checks {
			_, _ = fmt.Fprintf(stdout, "[%s] %s: %s\n", strings.ToUpper(chk.Status), chk.Name, chk.Detail)
		}
	}
	return 0
}

func runTelemetry(
	ctx context.Context,
	args []string,
	stdout io.Writer,
	stderr io.Writer,
	getenv func(string) string,
	globalCfgPath string,
) int {
	const telUsage = "usage: mantis telemetry <status|sources|inspect|process|correlations|behavior|processing-status> [flags] [args]\n"
	if len(args) == 0 {
		_, _ = io.WriteString(stderr, telUsage)
		return 2
	}

	sub := args[0]
	subArgs := args[1:]

	switch sub {
	case "status", "sources":
		fs := flag.NewFlagSet("mantis telemetry "+sub, flag.ContinueOnError)
		fs.SetOutput(stderr)
		cfgPath := globalCfgPath
		var asJSON bool
		fs.StringVar(&cfgPath, "config", globalCfgPath, "path to YAML configuration file")
		fs.BoolVar(&asJSON, "json", false, "output telemetry diagnostics as JSON")
		if err := fs.Parse(subArgs); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}

		mgr, err := openTelemetryManager(cfgPath, getenv, stderr)
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}

		if sub == "sources" {
			srcs := mgr.Sources()
			if asJSON {
				enc := json.NewEncoder(stdout)
				enc.SetIndent("", "  ")
				_ = enc.Encode(map[string]any{"sources": srcs})
				return 0
			}
			for _, s := range srcs {
				_, _ = fmt.Fprintf(stdout, "%s  enabled=%t  trust=%s  guest_tamperable=%t  mechanism=%s\n",
					s.Name, s.Enabled, s.TrustLevel, s.GuestTamperable, s.CollectionMechanism)
			}
			return 0
		}

		st := mgr.Status(ctx)
		if asJSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(st)
			return 0
		}
		_, _ = fmt.Fprintf(stdout, "enabled: %t\nactive_sessions: %d\ntotal_sessions: %d\n",
			st.Enabled, st.ActiveSessions, len(st.Sessions))
		for _, s := range st.Sources {
			_, _ = fmt.Fprintf(stdout, "  source=%s  enabled=%t  trust=%s\n", s.Name, s.Enabled, s.TrustLevel)
		}
		return 0

	case "inspect":
		fs := flag.NewFlagSet("mantis telemetry inspect", flag.ContinueOnError)
		fs.SetOutput(stderr)
		cfgPath := globalCfgPath
		var asJSON bool
		fs.StringVar(&cfgPath, "config", globalCfgPath, "path to YAML configuration file")
		fs.BoolVar(&asJSON, "json", false, "output telemetry session as JSON")
		if err := fs.Parse(subArgs); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		rest := fs.Args()
		if len(rest) != 1 {
			_, _ = io.WriteString(stderr, "usage: mantis telemetry inspect [--config path] [--json] <execution-id>\n")
			return 2
		}

		mgr, err := openTelemetryManager(cfgPath, getenv, stderr)
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		sess, err := mgr.InspectSession(ctx, interfaces.ExecutionID(rest[0]))
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		if asJSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(sess)
			return 0
		}
		_, _ = fmt.Fprintf(stdout, "execution_id: %s\ncase_id: %s\nstate: %s\naccepted_events: %d\ncomplete: %t\ndropped_buffer_full: %d\ndropped_rate_limit: %d\nrejected_auth: %d\nrejected_malformed: %d\nrejected_oversized: %d\n",
			sess.ExecutionID, sess.CaseID, sess.State, sess.AcceptedEvents, sess.Loss.Complete,
			sess.Loss.DroppedBufferFull, sess.Loss.DroppedRateLimit, sess.Loss.RejectedAuth,
			sess.Loss.RejectedMalformed, sess.Loss.RejectedOversized)
		return 0

	case "process", "correlations", "behavior", "processing-status":
		fs := flag.NewFlagSet("mantis telemetry "+sub, flag.ContinueOnError)
		fs.SetOutput(stderr)
		cfgPath := globalCfgPath
		var asJSON bool
		fs.StringVar(&cfgPath, "config", globalCfgPath, "path to YAML configuration file")
		fs.BoolVar(&asJSON, "json", false, "output result as JSON")
		if err := fs.Parse(subArgs); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		rest := fs.Args()
		if len(rest) != 1 {
			_, _ = fmt.Fprintf(stderr, "usage: mantis telemetry %s [--config path] [--json] <execution-id>\n", sub)
			return 2
		}
		execID := interfaces.ExecutionID(rest[0])

		proc, err := openTelemetryProcessor(cfgPath, getenv, stderr)
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}

		switch sub {
		case "process":
			res, err := proc.ProcessExecution(ctx, execID)
			if err != nil {
				writeCLIError(stdout, stderr, asJSON, err)
				return 1
			}
			if asJSON {
				enc := json.NewEncoder(stdout)
				enc.SetIndent("", "  ")
				_ = enc.Encode(res)
				return 0
			}
			_, _ = fmt.Fprintf(stdout, "execution_id: %s\nstate: %s\nsource_evidence_id: %s\nnormalized: %d\nduplicates: %d\nmalformed: %d\ncorrelations: %d\nbehaviors: %d\n",
				res.Status.ExecutionID, res.Status.State, res.Status.SourceEvidenceID,
				res.Status.NormalizedCount, res.Status.DuplicateCount, res.Status.MalformedCount,
				res.Status.CorrelationCount, res.Status.BehavioralRecordCount)
			return 0

		case "correlations":
			cors, err := proc.Correlations(ctx, execID)
			if err != nil {
				writeCLIError(stdout, stderr, asJSON, err)
				return 1
			}
			if asJSON {
				enc := json.NewEncoder(stdout)
				enc.SetIndent("", "  ")
				_ = enc.Encode(map[string]any{"correlations": cors})
				return 0
			}
			if len(cors) == 0 {
				_, _ = io.WriteString(stdout, "no correlations found\n")
				return 0
			}
			for _, c := range cors {
				_, _ = fmt.Fprintf(stdout, "%s  rule=%s  kind=%s  confidence=%s  events=%d  %s\n",
					c.CorrelationID, c.RuleID, c.RelationshipKind, c.Confidence, len(c.SourceEventIDs), c.Explanation)
			}
			return 0

		case "behavior":
			behs, err := proc.Behaviors(ctx, execID)
			if err != nil {
				writeCLIError(stdout, stderr, asJSON, err)
				return 1
			}
			if asJSON {
				enc := json.NewEncoder(stdout)
				enc.SetIndent("", "  ")
				_ = enc.Encode(map[string]any{"behaviors": behs})
				return 0
			}
			if len(behs) == 0 {
				_, _ = io.WriteString(stdout, "no behavioral records found\n")
				return 0
			}
			for _, b := range behs {
				_, _ = fmt.Fprintf(stdout, "%s  rules=%v  %s\n", b.RecordID, b.RuleIDs, b.Summary)
			}
			return 0

		case "processing-status":
			st, err := proc.Status(ctx, execID)
			if err != nil {
				writeCLIError(stdout, stderr, asJSON, err)
				return 1
			}
			if asJSON {
				enc := json.NewEncoder(stdout)
				enc.SetIndent("", "  ")
				_ = enc.Encode(st)
				return 0
			}
			_, _ = fmt.Fprintf(stdout, "execution_id: %s\nstate: %s\nsource_evidence_id: %s\nnormalized: %d\nduplicates: %d\nmalformed: %d\nsequence_gaps: %d\nclock_skew: %d\ncorrelations: %d\nbehaviors: %d\n",
				st.ExecutionID, st.State, st.SourceEvidenceID, st.NormalizedCount, st.DuplicateCount,
				st.MalformedCount, st.SequenceGaps, st.ClockSkewCount, st.CorrelationCount, st.BehavioralRecordCount)
			return 0
		}
		return 0

	default:
		_, _ = fmt.Fprintf(stderr, "unknown telemetry subcommand %q\n%s", sub, telUsage)
		return 2
	}
}

func openTelemetryManager(cfgPath string, getenv func(string) string, logOut io.Writer) (*telemetry.Manager, error) {
	cfg, err := config.Load(cfgPath, getenv)
	if err != nil {
		return nil, err
	}
	log, err := logger.New(cfg.Logging, logOut)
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
	return telemetry.NewManager(cfg, log, evStore)
}

func openTelemetryProcessor(cfgPath string, getenv func(string) string, logOut io.Writer) (*correlation.Processor, error) {
	cfg, err := config.Load(cfgPath, getenv)
	if err != nil {
		return nil, err
	}
	log, err := logger.New(cfg.Logging, logOut)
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
	telMgr, err := telemetry.NewManager(cfg, log, evStore)
	if err != nil {
		return nil, err
	}
	sbRt, err := sandbox.NewFirecrackerRuntime(cfg, log)
	if err != nil {
		return nil, err
	}
	netCtrl, err := network.NewIsolationManager(cfg, log)
	if err != nil {
		return nil, err
	}
	execCtrl, err := execution.NewController(cfg, log, caseMgr, evStore, sbRt, netCtrl, execution.WithTelemetry(telMgr))
	if err != nil {
		return nil, err
	}
	return correlation.NewProcessor(cfg, log, evStore, execCtrl, telMgr)
}

func runExecution(
	ctx context.Context,
	args []string,
	stdout io.Writer,
	stderr io.Writer,
	getenv func(string) string,
	globalCfgPath string,
) int {
	const exUsage = "usage: mantis execution <start|status|cancel|list> [flags] [args]\n"
	if len(args) == 0 {
		_, _ = io.WriteString(stderr, exUsage)
		return 2
	}

	sub := args[0]
	subArgs := args[1:]

	switch sub {
	case "start":
		fs := flag.NewFlagSet("mantis execution start", flag.ContinueOnError)
		fs.SetOutput(stderr)
		cfgPath := globalCfgPath
		var caseID, evidenceID, timeoutStr string
		var vcpus, memMB int
		var asJSON bool
		fs.StringVar(&cfgPath, "config", globalCfgPath, "path to YAML configuration file")
		fs.StringVar(&caseID, "case", "", "registered case ID")
		fs.StringVar(&evidenceID, "evidence", "", "source sample evidence ID")
		fs.StringVar(&timeoutStr, "timeout", "", "bounded execution timeout (e.g. 30s)")
		fs.IntVar(&vcpus, "vcpus", 0, "requested vCPUs")
		fs.IntVar(&memMB, "memory-mb", 0, "requested memory in MiB")
		fs.BoolVar(&asJSON, "json", false, "output job as JSON")
		if err := fs.Parse(subArgs); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		if strings.TrimSpace(caseID) == "" || strings.TrimSpace(evidenceID) == "" {
			_, _ = io.WriteString(stderr, "usage: mantis execution start --case <case-id> --evidence <evidence-id> [--timeout 30s] [--json]\n")
			return 2
		}

		ctrl, err := openExecutionController(cfgPath, getenv, stderr)
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}

		req := execution.Request{
			CaseID:     interfaces.CaseID(strings.TrimSpace(caseID)),
			EvidenceID: interfaces.EvidenceID(strings.TrimSpace(evidenceID)),
			VCPUs:      vcpus,
			MemoryMB:   memMB,
			Actor:      "cli-operator",
		}
		if timeoutStr != "" {
			d, parseErr := time.ParseDuration(timeoutStr)
			if parseErr != nil {
				writeCLIError(stdout, stderr, asJSON, fmt.Errorf("invalid --timeout %q: %w", timeoutStr, parseErr))
				return 2
			}
			req.Timeout = d
		}

		job, err := ctrl.StartJob(ctx, req)
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		if asJSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(job)
			return 0
		}
		_, _ = fmt.Fprintf(stdout, "execution_id: %s\ncase_id: %s\nstate: %s\n", job.ExecutionID, job.CaseID, job.State)
		return 0

	case "status":
		fs := flag.NewFlagSet("mantis execution status", flag.ContinueOnError)
		fs.SetOutput(stderr)
		cfgPath := globalCfgPath
		var asJSON bool
		fs.StringVar(&cfgPath, "config", globalCfgPath, "path to YAML configuration file")
		fs.BoolVar(&asJSON, "json", false, "output job status as JSON")
		if err := fs.Parse(subArgs); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		rest := fs.Args()
		if len(rest) != 1 {
			_, _ = io.WriteString(stderr, "usage: mantis execution status [--config path] [--json] <execution-id>\n")
			return 2
		}

		ctrl, err := openExecutionController(cfgPath, getenv, stderr)
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		job, err := ctrl.Status(ctx, interfaces.ExecutionID(rest[0]))
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		if asJSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(job)
			return 0
		}
		_, _ = fmt.Fprintf(stdout, "execution_id: %s\ncase_id: %s\nevidence_id: %s\nstate: %s\n",
			job.ExecutionID, job.CaseID, job.SourceEvidenceID, job.State)
		if job.Error != "" {
			_, _ = fmt.Fprintf(stdout, "error: %s\n", job.Error)
		}
		if job.CleanupError != "" {
			_, _ = fmt.Fprintf(stdout, "cleanup_error: %s\n", job.CleanupError)
		}
		return 0

	case "cancel":
		fs := flag.NewFlagSet("mantis execution cancel", flag.ContinueOnError)
		fs.SetOutput(stderr)
		cfgPath := globalCfgPath
		var asJSON bool
		fs.StringVar(&cfgPath, "config", globalCfgPath, "path to YAML configuration file")
		fs.BoolVar(&asJSON, "json", false, "output cancel result as JSON")
		if err := fs.Parse(subArgs); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		rest := fs.Args()
		if len(rest) != 1 {
			_, _ = io.WriteString(stderr, "usage: mantis execution cancel [--config path] [--json] <execution-id>\n")
			return 2
		}

		ctrl, err := openExecutionController(cfgPath, getenv, stderr)
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		id := interfaces.ExecutionID(rest[0])
		if err := ctrl.Cancel(ctx, id); err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		if asJSON {
			_ = json.NewEncoder(stdout).Encode(map[string]any{"execution_id": id, "cancelled": true})
			return 0
		}
		_, _ = fmt.Fprintf(stdout, "execution_id: %s\ncancelled: true\n", id)
		return 0

	case "list":
		fs := flag.NewFlagSet("mantis execution list", flag.ContinueOnError)
		fs.SetOutput(stderr)
		cfgPath := globalCfgPath
		var asJSON bool
		fs.StringVar(&cfgPath, "config", globalCfgPath, "path to YAML configuration file")
		fs.BoolVar(&asJSON, "json", false, "output execution list as JSON")
		if err := fs.Parse(subArgs); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}

		ctrl, err := openExecutionController(cfgPath, getenv, stderr)
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		jobs, err := ctrl.List(ctx)
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		if asJSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(map[string]any{"executions": jobs})
			return 0
		}
		if len(jobs) == 0 {
			_, _ = io.WriteString(stdout, "no execution jobs found\n")
			return 0
		}
		for _, j := range jobs {
			_, _ = fmt.Fprintf(stdout, "%s  case=%s  evidence=%s  state=%s\n",
				j.ExecutionID, j.CaseID, j.SourceEvidenceID, j.State)
		}
		return 0

	default:
		_, _ = fmt.Fprintf(stderr, "unknown execution subcommand %q\n%s", sub, exUsage)
		return 2
	}
}

func openExecutionController(cfgPath string, getenv func(string) string, logOut io.Writer) (*execution.Controller, error) {
	cfg, err := config.Load(cfgPath, getenv)
	if err != nil {
		return nil, err
	}
	log, err := logger.New(cfg.Logging, logOut)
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
	sbRt, err := sandbox.NewFirecrackerRuntime(cfg, log)
	if err != nil {
		return nil, err
	}
	netCtrl, err := network.NewIsolationManager(cfg, log)
	if err != nil {
		return nil, err
	}
	telMgr, err := telemetry.NewManager(cfg, log, evStore)
	if err != nil {
		return nil, err
	}
	return execution.NewController(cfg, log, caseMgr, evStore, sbRt, netCtrl, execution.WithTelemetry(telMgr))
}
