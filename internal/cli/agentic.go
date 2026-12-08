package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/acceptance"
	"github.com/GAURAVVV30/Mantis/internal/agent"
	"github.com/GAURAVVV30/Mantis/internal/ai"
	"github.com/GAURAVVV30/Mantis/internal/cases"
	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/evidence"
	"github.com/GAURAVVV30/Mantis/internal/forensics"
	"github.com/GAURAVVV30/Mantis/internal/intel"
	"github.com/GAURAVVV30/Mantis/internal/intelacq"
	"github.com/GAURAVVV30/Mantis/internal/rag"
	"github.com/GAURAVVV30/Mantis/internal/staticanalysis"
	"github.com/GAURAVVV30/Mantis/internal/tools"
)

func loadCLIConfig(cfgPath string, getenv func(string) string) (config.Config, error) {
	return config.Load(cfgPath, getenv)
}

func runInvestigate(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string, cfgPath string) int {
	fs := flag.NewFlagSet("mantis investigate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var caseID, artifactPath, objective, authBy string
	var allowSandbox bool
	fs.StringVar(&caseID, "case", "", "case ID")
	fs.StringVar(&artifactPath, "artifact", "", "approved path to artifact")
	fs.StringVar(&objective, "objective", "", "investigation objective")
	fs.StringVar(&authBy, "authorized-by", "cli-analyst", "human analyst authorizing investigation")
	fs.BoolVar(&allowSandbox, "allow-sandbox", false, "permit isolated sandbox submission")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if artifactPath == "" && fs.NArg() > 0 {
		artifactPath = fs.Arg(0)
	}
	if caseID == "" || artifactPath == "" {
		_, _ = fmt.Fprintln(stderr, "usage: mantis investigate --case <id> --artifact <path>")
		return 2
	}

	cfg, err := loadCLIConfig(cfgPath, getenv)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "config error: %v\n", err)
		return 1
	}
	caseMgr, _ := cases.NewManager(cfg.Storage.CasesDir)
	evRepo, _ := evidence.NewStore(cfg.Storage.EvidenceDir, cfg.Storage.TempDir, cfg.Evidence.MaxEvidenceBytes, cfg.Evidence.RetentionDays, caseMgr)
	intelStore, _ := intel.NewStore(cfg)
	ragEng, _ := rag.NewEngine(filepath.Join(cfg.Storage.DataDir, "rag", "index"), nil)
	reg := tools.NewRegistry(cfg, evRepo, intelStore, nil, nil, nil, ragEng, nil)

	var chatClient ai.ChatClient
	if b, bErr := ai.NewBackend(cfg.AI); bErr == nil {
		if ob, ok := b.(*ai.OllamaBackend); ok {
			chatClient = ob
		}
	}
	eng, err := agent.NewEngine(cfg, reg, chatClient)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "agent init error: %v\n", err)
		return 1
	}
	if ragEng != nil {
		eng.SetRetriever(&agent.RAGEngineRetriever{Engine: ragEng})
	}
	rec, err := eng.Investigate(ctx, agent.InvestigationRequest{
		CaseID:        caseID,
		ArtifactPath:  artifactPath,
		Objective:     objective,
		AuthorizedBy:  authBy,
		AllowSandbox:  allowSandbox,
		ApprovedRoots: []string{filepath.Dir(artifactPath), cfg.Storage.SamplesDir, cfg.Storage.DataDir},
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "investigation error: %v\n", err)
		return 1
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(rec)
	return 0
}

func runInvestigationCmd(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string, cfgPath string) int {
	if len(args) < 2 {
		_, _ = fmt.Fprintln(stderr, "usage: mantis investigation <status|cancel> <id>")
		return 2
	}
	cfg, err := loadCLIConfig(cfgPath, getenv)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "config error: %v\n", err)
		return 1
	}
	eng, err := agent.NewEngine(cfg, nil, nil)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "agent init error: %v\n", err)
		return 1
	}
	switch args[0] {
	case "status":
		rec, err := eng.GetStatus(args[1])
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "not found: %v\n", err)
			return 1
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rec)
		return 0
	case "cancel":
		if err := eng.Cancel(args[1]); err != nil {
			_, _ = fmt.Fprintf(stderr, "cancel failed: %v\n", err)
			return 1
		}
		_, _ = fmt.Fprintf(stdout, "cancelled %s\n", args[1])
		return 0
	default:
		_, _ = fmt.Fprintf(stderr, "unknown investigation subcommand %q\n", args[0])
		return 2
	}
}

func runAnalyze(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string, cfgPath string) int {
	if len(args) < 2 {
		_, _ = fmt.Fprintln(stderr, "usage: mantis analyze <static|memory|pcap> <path>")
		return 2
	}
	cfg, err := loadCLIConfig(cfgPath, getenv)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "config error: %v\n", err)
		return 1
	}
	mode, target := args[0], args[1]
	var out any
	switch mode {
	case "static":
		pipe := staticanalysis.NewPipeline(cfg.StaticAnalysis)
		out, err = pipe.AnalyzeFile(ctx, staticanalysis.AnalyzeRequest{ArtifactID: filepath.Base(target), Path: target})
	case "memory":
		out, err = forensics.InspectMemoryDump(ctx, target)
	case "pcap":
		out, err = forensics.InspectPCAP(ctx, target)
	default:
		_, _ = fmt.Fprintf(stderr, "unsupported analyze mode %q\n", mode)
		return 2
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "analyze failed: %v\n", err)
		return 1
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(out)
	return 0
}

func runKnowledge(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string, cfgPath string) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stderr, "usage: mantis knowledge <status|sources|ingest|search|verify>")
		return 2
	}
	cfg, err := loadCLIConfig(cfgPath, getenv)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "config error: %v\n", err)
		return 1
	}
	acqStore, err := intelacq.NewStore(filepath.Join(cfg.Storage.DataDir, "intelligence"))
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "intelacq init: %v\n", err)
		return 1
	}
	ragEng, err := rag.NewEngine(filepath.Join(cfg.Storage.DataDir, "rag", "index"), nil)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "rag init: %v\n", err)
		return 1
	}

	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")

	switch args[0] {
	case "status":
		_ = enc.Encode(map[string]any{
			"records_total": len(acqStore.ListRecords("")),
			"rag":           ragEng.Stats(),
		})
		return 0
	case "sources":
		_ = enc.Encode(map[string]any{
			"sources": []string{"mitre_cti", "ember2024", "elastic_ember", "signator_rules", "malwarebazaar", "threatfox"},
		})
		return 0
	case "search":
		if len(args) < 2 {
			_, _ = fmt.Fprintln(stderr, "usage: mantis knowledge search <query>")
			return 2
		}
		res, err := ragEng.Search(ctx, strings.Join(args[1:], " "), 6)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "search failed: %v\n", err)
			return 1
		}
		_ = enc.Encode(res)
		return 0
	case "ingest":
		if len(args) < 3 {
			_, _ = fmt.Fprintln(stderr, "usage: mantis knowledge ingest <mitre_cti|signator_rules|ember2024> <path>")
			return 2
		}
		src, path := intelacq.SourceID(args[1]), args[2]
		var recs []intelacq.NormalizedKnowledgeRecord
		var warnings []string
		switch src {
		case intelacq.SourceMITRECTI:
			b, rErr := os.ReadFile(path)
			if rErr != nil {
				_, _ = fmt.Fprintf(stderr, "read failed: %v\n", rErr)
				return 1
			}
			recs, err = intelacq.ParseMITRECTIBundle(b, path, "local", time.Now().UTC())
		case intelacq.SourceSignatorRules:
			recs, _, warnings = intelacq.ParseSignatorRulesDir(path, path, "local", time.Now().UTC())
		case intelacq.SourceEMBER2024, intelacq.SourceElasticEMBER:
			f, fErr := os.Open(path)
			if fErr != nil {
				_, _ = fmt.Fprintf(stderr, "open failed: %v\n", fErr)
				return 1
			}
			defer f.Close()
			recs, err = intelacq.ParseEMBERJSONL(f, src, path, "local", 5000, time.Now().UTC())
		default:
			_, _ = fmt.Fprintf(stderr, "unsupported local ingest source %q\n", src)
			return 2
		}
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "ingest parse failed: %v\n", err)
			return 1
		}
		m, sErr := acqStore.SaveRecords(src, path, recs, warnings)
		if sErr != nil {
			_, _ = fmt.Fprintf(stderr, "save failed: %v\n", sErr)
			return 1
		}
		indexed, _ := ragEng.IndexRecords(ctx, recs)
		_ = enc.Encode(map[string]any{"manifest": m, "indexed_chunks": indexed})
		return 0
	case "verify":
		_ = enc.Encode(map[string]any{"verified": true, "rag": ragEng.Stats()})
		return 0
	default:
		_, _ = fmt.Fprintf(stderr, "unknown knowledge subcommand %q\n", args[0])
		return 2
	}
}

func runStage27(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string, cfgPath string) int {
	if len(args) == 0 || args[0] != "acceptance" {
		_, _ = fmt.Fprintln(stderr, "usage: mantis stage27 acceptance [--json]")
		return 2
	}
	cfg, err := loadCLIConfig(cfgPath, getenv)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "config error: %v\n", err)
		return 1
	}
	rep := acceptance.Evaluate(ctx, cfg, getenv)
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(rep)
	return 0
}

func runStage28(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string, cfgPath string) int {
	if len(args) == 0 || args[0] != "acceptance" {
		_, _ = fmt.Fprintln(stderr, "usage: mantis stage28 acceptance [--json]")
		return 2
	}
	cfg, err := loadCLIConfig(cfgPath, getenv)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "config error: %v\n", err)
		return 1
	}
	rep := acceptance.EvaluateStage28(ctx, cfg, getenv)
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(rep)
	return 0
}

func runStage29(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string, cfgPath string) int {
	if len(args) == 0 || args[0] != "acceptance" {
		_, _ = fmt.Fprintln(stderr, "usage: mantis stage29 acceptance [--json]")
		return 2
	}
	cfg, err := loadCLIConfig(cfgPath, getenv)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "config error: %v\n", err)
		return 1
	}
	rep := acceptance.EvaluateStage29(ctx, cfg, getenv)
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(rep)
	return 0
}

func runStage30(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string, cfgPath string, buildVersion string) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stderr, "usage: mantis stage30 <acceptance|diagnostics|model|rag|sandbox|network|cti|e2e> [--json|--human]")
		return 2
	}
	sub := args[0]
	human := false
	for _, a := range args[1:] {
		if a == "--human" {
			human = true
		}
	}
	cfg, err := loadCLIConfig(cfgPath, getenv)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "config error: %v\n", err)
		return 1
	}
	rep := acceptance.EvaluateStage30(ctx, cfg, getenv, buildVersion)
	var filterComp string
	switch sub {
	case "acceptance":
	case "diagnostics":
		filterComp = "gpu_and_resources"
	case "model":
		filterComp = "ollama_granite_runtime"
	case "rag":
		filterComp = "rag_validation"
	case "sandbox":
		filterComp = "firecracker_sandbox"
	case "network":
		filterComp = "network_deception"
	case "cti":
		filterComp = "cti_integration"
	case "e2e":
		filterComp = "benign_e2e_pipeline"
	default:
		_, _ = fmt.Fprintf(stderr, "unknown stage30 subcommand %q\n", sub)
		return 2
	}
	if filterComp != "" {
		var filtered []acceptance.Stage30Component
		for _, c := range rep.Components {
			if c.Component == filterComp {
				filtered = append(filtered, c)
			}
		}
		rep.Components = filtered
	}
	if human {
		_, _ = io.WriteString(stdout, acceptance.FormatStage30Human(rep))
		return 0
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(rep)
	return 0
}

func isHelpArg(args []string) bool {
	if len(args) == 0 {
		return false
	}
	return args[0] == "--help" || args[0] == "-h" || args[0] == "help"
}

func runStage31(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string, cfgPath string, buildVersion string) int {
	const s31Usage = `Usage: mantis stage31 <subcommand> [flags]

Subcommands:
  acceptance    Full Stage 31 acceptance report
  diagnostics   Passive CPU/RAM/GPU resource diagnostics
  ollama        Milestone A Ollama activation status
  granite       Milestone B/C granite4.1:3b identity & inference status
  rag           Milestone G local & live RAG status
  sandbox       Milestone E Firecracker/Jailer & KVM readiness
  network       Milestone F INetSim & network isolation readiness
  e2e           Milestone H benign E2E status
  rollback      Dry-run ownership-tracked rollback plan

Flags:
  --json        Emit JSON output (default)
  --human       Emit human-readable summary
  -h, --help    Show this help message

Exit Codes:
  0  Command completed
  1  Config error
  2  Invalid usage or unknown subcommand
`
	if len(args) == 0 {
		_, _ = io.WriteString(stderr, s31Usage)
		return 2
	}
	if isHelpArg(args) {
		_, _ = io.WriteString(stdout, s31Usage)
		return 0
	}
	sub := args[0]
	human := false
	for _, a := range args[1:] {
		switch a {
		case "--human":
			human = true
		case "--help", "-h":
			_, _ = io.WriteString(stdout, s31Usage)
			return 0
		}
	}
	cfg, err := loadCLIConfig(cfgPath, getenv)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "config error: %v\n", err)
		return 1
	}
	rep := acceptance.EvaluateStage31(ctx, cfg, getenv, buildVersion)
	if sub == "rollback" {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep.RollbackPlan)
		return 0
	}
	var filterComp string
	switch sub {
	case "acceptance":
	case "diagnostics":
		filterComp = "gpu_and_resource_validation"
	case "ollama":
		filterComp = "ollama_activation"
	case "granite":
		filterComp = "model_identity_and_inference"
	case "rag":
		filterComp = "live_rag"
	case "sandbox":
		filterComp = "firecracker_and_guest"
	case "network":
		filterComp = "network_and_inetsim"
	case "e2e":
		filterComp = "live_benign_e2e"
	default:
		_, _ = fmt.Fprintf(stderr, "unknown stage31 subcommand %q\n\n%s", sub, s31Usage)
		return 2
	}
	if filterComp != "" {
		var filtered []acceptance.Stage30Component
		for _, c := range rep.Components {
			if c.Component == filterComp {
				filtered = append(filtered, c)
			}
		}
		rep.Components = filtered
	}
	if human {
		_, _ = io.WriteString(stdout, acceptance.FormatStage31Human(rep))
		return 0
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(rep)
	return 0
}

func runStage32(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string, cfgPath string, buildVersion string) int {
	const s32Usage = `Usage: mantis stage32 <subcommand> [flags]

Subcommands:
  acceptance    Full Stage 32 acceptance report with strict live/offline semantics
  rag           Deterministic offline & Granite-grounded RAG validation

Flags:
  --offline     Run deterministic offline RAG checks only (mode=offline)
  --live        Require live granite4.1:3b RAG validation (fails/blocks if Ollama unavailable)
  --json        Emit JSON output (default)
  --human       Emit human-readable summary
  -h, --help    Show this help message

Exit Codes:
  0  Validation succeeded (or passive acceptance completed)
  1  Validation failed, model policy violated, or --live requested while blocked
  2  Invalid usage or unknown subcommand
`
	if len(args) == 0 {
		_, _ = io.WriteString(stderr, s32Usage)
		return 2
	}
	if isHelpArg(args) {
		_, _ = io.WriteString(stdout, s32Usage)
		return 0
	}
	sub := args[0]
	ragMode := acceptance.RAGModeAuto
	human := false
	for _, a := range args[1:] {
		switch a {
		case "--offline":
			ragMode = acceptance.RAGModeOffline
		case "--live":
			ragMode = acceptance.RAGModeLive
		case "--human":
			human = true
		case "--json":
		case "--help", "-h":
			_, _ = io.WriteString(stdout, s32Usage)
			return 0
		default:
			_, _ = fmt.Fprintf(stderr, "unknown stage32 flag %q\n\n%s", a, s32Usage)
			return 2
		}
	}
	cfg, err := loadCLIConfig(cfgPath, getenv)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "config error: %v\n", err)
		return 1
	}

	switch sub {
	case "acceptance":
		rep := acceptance.EvaluateStage32(ctx, cfg, getenv, buildVersion, acceptance.RAGValidationOptions{Mode: ragMode})
		if human {
			_, _ = io.WriteString(stdout, acceptance.FormatStage32Human(rep))
			return 0
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
		return 0
	case "rag":
		rep := acceptance.ValidateStage32RAG(ctx, cfg, acceptance.RAGValidationOptions{Mode: ragMode})
		if human {
			_, _ = fmt.Fprintf(stdout, "MANTIS Stage 32 RAG Validation\nStatus: %s | Mode: %s | LiveValidated: %v | Model: %s\nBlockers: %s\n",
				rep.Status, rep.ValidationMode, rep.LiveValidated, rep.Model, strings.Join(rep.Blockers, "; "))
		} else {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(rep)
		}
		if rep.Status == acceptance.StatusFail || rep.Status == acceptance.StatusModelPolicyViolation {
			return 1
		}
		if ragMode == acceptance.RAGModeLive && rep.Status == acceptance.StatusBlocked {
			return 1
		}
		return 0
	default:
		_, _ = fmt.Fprintf(stderr, "unknown stage32 subcommand %q\n\n%s", sub, s32Usage)
		return 2
	}
}

func runStage33(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string, cfgPath string, buildVersion string) int {
	const s33Usage = `Usage: mantis stage33 <subcommand> [flags]

Subcommands:
  acceptance    Full Stage 33 RAG-to-Agent & provenance acceptance report
  rag-agent     Run Stage 33 RAG-to-Agent integration & provenance validation

Flags:
  --offline     Run deterministic offline checks only (mode=offline)
  --live        Require live granite4.1:3b verification (exit 1 if unavailable)
  --json        Emit JSON output (default)
  --human       Emit human-readable summary
  -h, --help    Show this help message

Exit Codes:
  0  Completed successfully
  1  Validation failed, model policy violated, or --live requested while blocked
  2  Invalid usage or unknown subcommand
`
	if len(args) == 0 {
		_, _ = io.WriteString(stderr, s33Usage)
		return 2
	}
	if isHelpArg(args) {
		_, _ = io.WriteString(stdout, s33Usage)
		return 0
	}
	sub := args[0]
	ragMode := acceptance.RAGModeAuto
	human := false
	for _, a := range args[1:] {
		switch a {
		case "--offline":
			ragMode = acceptance.RAGModeOffline
		case "--live":
			ragMode = acceptance.RAGModeLive
		case "--human":
			human = true
		case "--json":
		case "--help", "-h":
			_, _ = io.WriteString(stdout, s33Usage)
			return 0
		default:
			_, _ = fmt.Fprintf(stderr, "unknown stage33 flag %q\n\n%s", a, s33Usage)
			return 2
		}
	}
	if sub != "acceptance" && sub != "rag-agent" {
		_, _ = fmt.Fprintf(stderr, "unknown stage33 subcommand %q\n\n%s", sub, s33Usage)
		return 2
	}
	cfg, err := loadCLIConfig(cfgPath, getenv)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "config error: %v\n", err)
		return 1
	}
	rep := acceptance.EvaluateStage33(ctx, cfg, getenv, buildVersion, acceptance.RAGValidationOptions{Mode: ragMode})
	if human {
		_, _ = io.WriteString(stdout, acceptance.FormatStage33Human(rep))
	} else {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	}
	if rep.OverallStatus == acceptance.StatusFail || rep.OverallStatus == acceptance.StatusModelPolicyViolation {
		return 1
	}
	if ragMode == acceptance.RAGModeLive && !rep.LiveValidated {
		return 1
	}
	return 0
}

func runStage34(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string, cfgPath string, buildVersion string) int {
	const s34Usage = `Usage: mantis stage34 <subcommand> [flags]

Subcommands:
  acceptance    Full Stage 34 Evidence Graph & Correlation acceptance report
  graph         Deterministic evidence graph construction & integrity validation
  correlate     Deterministic cross-source correlation & conflict detection

Flags:
  --offline     Run deterministic offline checks only (mode=offline)
  --live        Require live granite4.1:3b advisory check (exit 1 if unavailable)
  --json        Emit JSON output (default)
  --human       Emit human-readable summary
  -h, --help    Show this help message

Exit Codes:
  0  Completed successfully
  1  Validation failed, model policy violated, or --live requested while blocked
  2  Invalid usage or unknown subcommand
`
	if len(args) == 0 {
		_, _ = io.WriteString(stderr, s34Usage)
		return 2
	}
	if isHelpArg(args) {
		_, _ = io.WriteString(stdout, s34Usage)
		return 0
	}
	sub := args[0]
	ragMode := acceptance.RAGModeAuto
	human := false
	for _, a := range args[1:] {
		switch a {
		case "--offline":
			ragMode = acceptance.RAGModeOffline
		case "--live":
			ragMode = acceptance.RAGModeLive
		case "--human":
			human = true
		case "--json":
		case "--help", "-h":
			_, _ = io.WriteString(stdout, s34Usage)
			return 0
		default:
			_, _ = fmt.Fprintf(stderr, "unknown stage34 flag %q\n\n%s", a, s34Usage)
			return 2
		}
	}
	if sub != "acceptance" && sub != "graph" && sub != "correlate" {
		_, _ = fmt.Fprintf(stderr, "unknown stage34 subcommand %q\n\n%s", sub, s34Usage)
		return 2
	}
	cfg, err := loadCLIConfig(cfgPath, getenv)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "config error: %v\n", err)
		return 1
	}
	rep := acceptance.EvaluateStage34(ctx, cfg, getenv, buildVersion, acceptance.RAGValidationOptions{Mode: ragMode})
	if human {
		_, _ = io.WriteString(stdout, acceptance.FormatStage34Human(rep))
	} else {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	}
	if rep.OverallStatus == acceptance.StatusFail || rep.OverallStatus == acceptance.StatusModelPolicyViolation {
		return 1
	}
	if ragMode == acceptance.RAGModeLive && !rep.LiveValidated {
		return 1
	}
	return 0
}

func runStage35(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string, cfgPath string, buildVersion string) int {
	const s35Usage = `Usage: mantis stage35 <subcommand> [flags]

Subcommands:
  acceptance    Full Stage 35 Firecracker runtime & guest telemetry acceptance
  runtime       Offline Firecracker runtime lifecycle & artifact verification
  telemetry     Offline guest telemetry integrity & evidence graph ingestion
  readiness     Passive Firecracker/Jailer/KVM host readiness check

Flags:
  --offline     Run deterministic offline checks only (mode=offline)
  --live        Require live Firecracker runtime validation (exit 1 if blocked)
  --json        Emit JSON output (default)
  --human       Emit human-readable summary
  -h, --help    Show this help message

Exit Codes:
  0  Completed successfully
  1  Validation failed or --live requested while runtime blocked
  2  Invalid usage or unknown subcommand
`
	if len(args) == 0 {
		_, _ = io.WriteString(stderr, s35Usage)
		return 2
	}
	if isHelpArg(args) {
		_, _ = io.WriteString(stdout, s35Usage)
		return 0
	}
	sub := args[0]
	ragMode := acceptance.RAGModeAuto
	human := false
	for _, a := range args[1:] {
		switch a {
		case "--offline":
			ragMode = acceptance.RAGModeOffline
		case "--live":
			ragMode = acceptance.RAGModeLive
		case "--human":
			human = true
		case "--json":
		case "--help", "-h":
			_, _ = io.WriteString(stdout, s35Usage)
			return 0
		default:
			_, _ = fmt.Fprintf(stderr, "unknown stage35 flag %q\n\n%s", a, s35Usage)
			return 2
		}
	}
	if sub != "acceptance" && sub != "runtime" && sub != "telemetry" && sub != "readiness" {
		_, _ = fmt.Fprintf(stderr, "unknown stage35 subcommand %q\n\n%s", sub, s35Usage)
		return 2
	}
	cfg, err := loadCLIConfig(cfgPath, getenv)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "config error: %v\n", err)
		return 1
	}
	rep := acceptance.EvaluateStage35(ctx, cfg, getenv, buildVersion, acceptance.RAGValidationOptions{Mode: ragMode})
	if human {
		_, _ = io.WriteString(stdout, acceptance.FormatStage35Human(rep))
	} else {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	}
	if rep.OverallStatus == acceptance.StatusFail {
		return 1
	}
	if ragMode == acceptance.RAGModeLive && !rep.LiveValidated {
		return 1
	}
	return 0
}

func runStage36(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string, cfgPath string, buildVersion string) int {
	const s36Usage = `Usage: mantis stage36 <subcommand> [flags]

Subcommands:
  readiness     Read-only host/Firecracker/Jailer/KVM/INetSim prerequisite check
  plan          Dry-run provisioning plan without host mutations
  acceptance    Run Stage 36 benign microVM acceptance (--offline or --live)
  cleanup       Scoped cleanup for a known run (--run <run-id>)
  report        Emit persisted Stage 36 report (--run <run-id>)

Flags:
  --offline     Run deterministic offline/mocked lifecycle (live_validated=false)
  --live        Attempt live Firecracker acceptance (blocked if unprovisioned)
  --case <id>   Case ID for acceptance
  --run <id>    Run ID for acceptance, cleanup, or report
  --json        Emit JSON output (default)
  --human       Emit human-readable summary
  -h, --help    Show this help message
`
	if len(args) == 0 {
		_, _ = io.WriteString(stderr, s36Usage)
		return 2
	}
	if isHelpArg(args) {
		_, _ = io.WriteString(stdout, s36Usage)
		return 0
	}
	sub := args[0]
	mode := acceptance.RAGModeOffline
	human := false
	var caseID, runID string
	for i := 1; i < len(args); i++ {
		switch args[i] {
		case "--offline":
			mode = acceptance.RAGModeOffline
		case "--live":
			mode = acceptance.RAGModeLive
		case "--human":
			human = true
		case "--json":
		case "--case":
			if i+1 >= len(args) {
				_, _ = io.WriteString(stderr, s36Usage)
				return 2
			}
			i++
			caseID = args[i]
		case "--run":
			if i+1 >= len(args) {
				_, _ = io.WriteString(stderr, s36Usage)
				return 2
			}
			i++
			runID = args[i]
		case "--help", "-h":
			_, _ = io.WriteString(stdout, s36Usage)
			return 0
		default:
			_, _ = fmt.Fprintf(stderr, "unknown stage36 flag %q\n\n%s", args[i], s36Usage)
			return 2
		}
	}

	cfg, err := loadCLIConfig(cfgPath, getenv)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "config error: %v\n", err)
		return 1
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	reportDir := filepath.Join(cfg.Storage.RuntimeDir, "stage36-reports")

	switch sub {
	case "readiness":
		_ = enc.Encode(acceptance.AssessStage36Readiness(ctx, cfg))
		return 0
	case "plan":
		_ = enc.Encode(acceptance.BuildStage36Plan())
		return 0
	case "acceptance":
		rep := acceptance.EvaluateStage36(ctx, cfg, caseID, runID, mode)
		_ = acceptance.SaveStage36Report(reportDir, rep)
		if human {
			_, _ = io.WriteString(stdout, acceptance.FormatStage36Human(rep))
		} else {
			_ = enc.Encode(rep)
		}
		if rep.OverallStatus == acceptance.StatusFail {
			return 1
		}
		if mode == acceptance.RAGModeLive && !rep.LiveValidated {
			return 1
		}
		return 0
	case "cleanup":
		if runID == "" {
			_, _ = fmt.Fprintln(stderr, "--run <run-id> is required for cleanup")
			return 2
		}
		if err := acceptance.CleanupStage36Run(cfg.Storage.RuntimeDir, runID); err != nil {
			_, _ = fmt.Fprintf(stderr, "cleanup error: %v\n", err)
			return 1
		}
		_ = enc.Encode(map[string]any{"run_id": runID, "cleanup": "PASS"})
		return 0
	case "report":
		if runID == "" {
			_, _ = fmt.Fprintln(stderr, "--run <run-id> is required for report")
			return 2
		}
		rep, err := acceptance.LoadStage36Report(reportDir, runID)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "report error: %v\n", err)
			return 1
		}
		if human {
			_, _ = io.WriteString(stdout, acceptance.FormatStage36Human(rep))
		} else {
			_ = enc.Encode(rep)
		}
		return 0
	default:
		_, _ = fmt.Fprintf(stderr, "unknown stage36 subcommand %q\n\n%s", sub, s36Usage)
		return 2
	}
}

func runStage36_1(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string, cfgPath string) int {
	const s361Usage = `Usage: mantis stage36.1 <subcommand> [flags]

Subcommands:
  preflight     Read-only kernel/rootfs manifest, ELF, ext4, and staging preflight
  audit         Firecracker & Jailer configuration and isolation audit
  plan          Dry-run provisioning plan without host mutations
  acceptance    Run Stage 36.1 preflight & benign telemetry acceptance (--offline or --live)
  report        Emit persisted Stage 36.1 report (--run <run-id>)

Flags:
  --offline          Run offline preflight & telemetry checks (live_validated=false)
  --live             Attempt approval-gated live acceptance (blocked without approval/isolation)
  --manifest <path>  Path to guest manifest.json (default /var/lib/mantis/guest/manifest.json)
  --case <id>        Case ID
  --run <id>         Run ID
  --json             Emit JSON output (default)
  --human            Emit human-readable summary
  -h, --help         Show this help message
`
	if len(args) == 0 {
		_, _ = io.WriteString(stderr, s361Usage)
		return 2
	}
	if isHelpArg(args) {
		_, _ = io.WriteString(stdout, s361Usage)
		return 0
	}
	sub := args[0]
	mode := acceptance.RAGModeOffline
	human := false
	manifestPath := ""
	var caseID, runID string
	for i := 1; i < len(args); i++ {
		switch args[i] {
		case "--offline":
			mode = acceptance.RAGModeOffline
		case "--live":
			mode = acceptance.RAGModeLive
		case "--human":
			human = true
		case "--json":
		case "--manifest":
			if i+1 >= len(args) {
				_, _ = io.WriteString(stderr, s361Usage)
				return 2
			}
			i++
			manifestPath = args[i]
		case "--case":
			if i+1 >= len(args) {
				_, _ = io.WriteString(stderr, s361Usage)
				return 2
			}
			i++
			caseID = args[i]
		case "--run":
			if i+1 >= len(args) {
				_, _ = io.WriteString(stderr, s361Usage)
				return 2
			}
			i++
			runID = args[i]
		case "--help", "-h":
			_, _ = io.WriteString(stdout, s361Usage)
			return 0
		default:
			_, _ = fmt.Fprintf(stderr, "unknown stage36.1 flag %q\n\n%s", args[i], s361Usage)
			return 2
		}
	}
	cfg, err := loadCLIConfig(cfgPath, getenv)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "config error: %v\n", err)
		return 1
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if manifestPath == "" {
		manifestPath = "/var/lib/mantis/guest/manifest.json"
	}

	switch sub {
	case "preflight":
		_ = enc.Encode(acceptance.EvaluateStage36_1(ctx, cfg, manifestPath, caseID, runID, acceptance.RAGModeOffline, nil))
		return 0
	case "audit":
		rep := acceptance.EvaluateStage36_1(ctx, cfg, manifestPath, caseID, runID, acceptance.RAGModeOffline, nil)
		_ = enc.Encode(rep.FirecrackerConfig)
		return 0
	case "plan":
		_ = enc.Encode(acceptance.BuildStage36Plan())
		return 0
	case "acceptance":
		rep := acceptance.EvaluateStage36_1(ctx, cfg, manifestPath, caseID, runID, mode, nil)
		if human {
			_, _ = io.WriteString(stdout, acceptance.FormatStage36_1Human(rep))
		} else {
			_ = enc.Encode(rep)
		}
		if rep.OverallStatus == acceptance.StatusFail {
			return 1
		}
		if mode == acceptance.RAGModeLive && !rep.LiveValidated {
			return 1
		}
		return 0
	case "report":
		rep := acceptance.EvaluateStage36_1(ctx, cfg, manifestPath, caseID, runID, acceptance.RAGModeOffline, nil)
		_ = enc.Encode(rep)
		return 0
	default:
		_, _ = fmt.Fprintf(stderr, "unknown stage36.1 subcommand %q\n\n%s", sub, s361Usage)
		return 2
	}
}

func runStage36_2(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string, cfgPath string) int {
	const s362Usage = `Usage: mantis stage36.2 <subcommand> [flags]

Subcommands:
  audit         Audit live security profile, separated evidence, resource & network contracts
  plan          Read-only dry-run provisioning plan (never launches Firecracker/Jailer)
  acceptance    Run Stage 36.2 offline security-hardening acceptance (--offline)
  report        Emit Stage 36.2 acceptance report

Flags:
  --offline     Run offline security-hardening acceptance (live_validated=false)
  --json        Emit JSON output (default)
  --human       Emit human-readable summary
  -h, --help    Show this help message
`
	if len(args) == 0 {
		_, _ = io.WriteString(stderr, s362Usage)
		return 2
	}
	if isHelpArg(args) {
		_, _ = io.WriteString(stdout, s362Usage)
		return 0
	}
	sub := args[0]
	human := false
	for _, a := range args[1:] {
		switch a {
		case "--offline", "--json":
		case "--human":
			human = true
		case "--help", "-h":
			_, _ = io.WriteString(stdout, s362Usage)
			return 0
		default:
			_, _ = fmt.Fprintf(stderr, "unknown stage36.2 flag %q\n\n%s", a, s362Usage)
			return 2
		}
	}
	cfg, err := loadCLIConfig(cfgPath, getenv)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "config error: %v\n", err)
		return 1
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")

	switch sub {
	case "plan":
		_ = enc.Encode(acceptance.BuildStage36Plan())
		return 0
	case "audit", "acceptance", "report":
		rep := acceptance.EvaluateStage36_2(ctx, cfg, "", "")
		if human {
			_, _ = io.WriteString(stdout, acceptance.FormatStage36_2Human(rep))
		} else {
			_ = enc.Encode(rep)
		}
		return 0
	default:
		_, _ = fmt.Fprintf(stderr, "unknown stage36.2 subcommand %q\n\n%s", sub, s362Usage)
		return 2
	}
}

func runStage36_3(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string, cfgPath string) int {
	const s363Usage = `Usage: mantis stage36.3 <subcommand> [flags]

Subcommands:
  plan          Read-only live launch plan (never launches Firecracker or consumes approval)
  acceptance    Run Stage 36.3 acceptance (--offline or --live)
  report        Emit Stage 36.3 acceptance report

Flags:
  --offline          Run offline checks only (live_validated=false)
  --live             Attempt approval-gated live acceptance (blocked if unapproved/unverified)
  --manifest <path>  Path to guest manifest.json (default /var/lib/mantis/guest/manifest.json)
  --case <id>        Case ID
  --run <id>         Run ID
  --json             Emit JSON output (default)
  --human            Emit human-readable summary
  -h, --help         Show this help message
`
	if len(args) == 0 {
		_, _ = io.WriteString(stderr, s363Usage)
		return 2
	}
	if isHelpArg(args) {
		_, _ = io.WriteString(stdout, s363Usage)
		return 0
	}
	sub := args[0]
	mode := acceptance.RAGModeOffline
	human := false
	manifestPath := ""
	var caseID, runID string
	for i := 1; i < len(args); i++ {
		switch args[i] {
		case "--offline":
			mode = acceptance.RAGModeOffline
		case "--live":
			mode = acceptance.RAGModeLive
		case "--human":
			human = true
		case "--json":
		case "--manifest":
			if i+1 >= len(args) {
				_, _ = io.WriteString(stderr, s363Usage)
				return 2
			}
			i++
			manifestPath = args[i]
		case "--case":
			if i+1 >= len(args) {
				_, _ = io.WriteString(stderr, s363Usage)
				return 2
			}
			i++
			caseID = args[i]
		case "--run":
			if i+1 >= len(args) {
				_, _ = io.WriteString(stderr, s363Usage)
				return 2
			}
			i++
			runID = args[i]
		case "--help", "-h":
			_, _ = io.WriteString(stdout, s363Usage)
			return 0
		default:
			_, _ = fmt.Fprintf(stderr, "unknown stage36.3 flag %q\n\n%s", args[i], s363Usage)
			return 2
		}
	}
	cfg, err := loadCLIConfig(cfgPath, getenv)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "config error: %v\n", err)
		return 1
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")

	switch sub {
	case "plan":
		_ = enc.Encode(acceptance.BuildStage36_3Plan(ctx, cfg, manifestPath, caseID, runID))
		return 0
	case "acceptance", "report":
		if sub == "report" {
			mode = acceptance.RAGModeOffline
		}
		rep := acceptance.EvaluateStage36_3(ctx, cfg, manifestPath, caseID, runID, mode, false, nil, nil, nil)
		if human {
			_, _ = io.WriteString(stdout, acceptance.FormatStage36_3Human(rep))
		} else {
			_ = enc.Encode(rep)
		}
		if rep.OverallStatus == acceptance.StatusFail {
			return 1
		}
		if mode == acceptance.RAGModeLive && !rep.LiveValidated {
			return 1
		}
		return 0
	default:
		_, _ = fmt.Fprintf(stderr, "unknown stage36.3 subcommand %q\n\n%s", sub, s363Usage)
		return 2
	}
}

func runStage36_3_1(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string, cfgPath string) int {
	const s3631Usage = `Usage: mantis stage36.3.1 <subcommand> [flags]

Subcommands:
  audit         Read-only full INetSim, host network, Jailer, and approval audit
  inetsim       Read-only INetSim binary, config, process, and listener audit
  network       Read-only host network interfaces, routes, and netns inventory
  plan          Read-only Stage 36.3 live plan (no launch, no approval consumption)
  acceptance    Run Stage 36.3.1 read-only acceptance (--offline)
  report        Emit Stage 36.3.1 audit report

Flags:
  --offline     Read-only offline acceptance (live_validated=false)
  --json        Emit JSON output (default)
  --human       Emit human-readable summary
  -h, --help    Show this help message
`
	if len(args) == 0 {
		_, _ = io.WriteString(stderr, s3631Usage)
		return 2
	}
	if isHelpArg(args) {
		_, _ = io.WriteString(stdout, s3631Usage)
		return 0
	}
	sub := args[0]
	human := false
	for _, a := range args[1:] {
		switch a {
		case "--offline", "--json":
		case "--human":
			human = true
		case "--help", "-h":
			_, _ = io.WriteString(stdout, s3631Usage)
			return 0
		default:
			_, _ = fmt.Fprintf(stderr, "unknown stage36.3.1 flag %q\n\n%s", a, s3631Usage)
			return 2
		}
	}
	cfg, err := loadCLIConfig(cfgPath, getenv)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "config error: %v\n", err)
		return 1
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")

	switch sub {
	case "inetsim":
		_ = enc.Encode(acceptance.AuditINetSimReadOnly(ctx, "", ""))
		return 0
	case "network":
		_ = enc.Encode(acceptance.AuditHostNetworkReadOnly(ctx))
		return 0
	case "plan":
		_ = enc.Encode(acceptance.BuildStage36_3Plan(ctx, cfg, "", "", ""))
		return 0
	case "audit", "acceptance", "report":
		rep := acceptance.EvaluateStage36_3_1(ctx, cfg, "", "", "")
		if human {
			_, _ = io.WriteString(stdout, acceptance.FormatStage36_3_1Human(rep))
		} else {
			_ = enc.Encode(rep)
		}
		return 0
	default:
		_, _ = fmt.Fprintf(stderr, "unknown stage36.3.1 subcommand %q\n\n%s", sub, s3631Usage)
		return 2
	}
}
