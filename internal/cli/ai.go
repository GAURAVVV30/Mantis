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

	"github.com/GAURAVVV30/Mantis/internal/ai"
	"github.com/GAURAVVV30/Mantis/internal/cases"
	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/evidence"
	"github.com/GAURAVVV30/Mantis/internal/execution"
	"github.com/GAURAVVV30/Mantis/internal/intel"
)

func runAI(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string, globalCfgPath string) int {
	const aiUsage = `usage: mantis ai <status|models|analyze|analysis> [flags] [args]
`
	if len(args) == 0 {
		_, _ = io.WriteString(stderr, aiUsage)
		return 2
	}

	sub := args[0]
	subArgs := args[1:]

	fs := flag.NewFlagSet("mantis ai "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	var cfgPath string
	var asJSON bool
	var caseID string
	var execID string
	fs.StringVar(&cfgPath, "config", globalCfgPath, "path to YAML configuration file")
	fs.BoolVar(&asJSON, "json", false, "output as JSON")
	if sub == "analyze" {
		fs.StringVar(&caseID, "case", "", "case ID to analyze")
		fs.StringVar(&execID, "execution", "", "optional execution ID to scope analysis")
	}
	if err := fs.Parse(subArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	switch sub {
	case "status":
		analyzer, _, err := openAIAnalyzer(cfgPath, getenv)
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		st, err := analyzer.Status(ctx)
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		if asJSON {
			return writeJSONOutput(stdout, stderr, st)
		}
		_, _ = fmt.Fprintf(stdout, "ai backend=%s endpoint=%s model=%s available=%t model_loaded=%t analyses=%d message=%q\n",
			st.Backend, st.Endpoint, st.Model, st.Available, st.ModelLoaded, st.AnalysesCount, st.Message)
		return 0

	case "models":
		analyzer, _, err := openAIAnalyzer(cfgPath, getenv)
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		models, err := analyzer.ListModels(ctx)
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		if asJSON {
			return writeJSONOutput(stdout, stderr, map[string]any{"models": models})
		}
		if len(models) == 0 {
			_, _ = io.WriteString(stdout, "no local models found\n")
			return 0
		}
		for _, m := range models {
			_, _ = fmt.Fprintf(stdout, "%s  version=%s  size=%d  family=%s\n", m.Name, m.Version, m.SizeBytes, m.Family)
		}
		return 0

	case "analyze":
		if execID == "" && fs.NArg() == 1 {
			execID = strings.TrimSpace(fs.Arg(0))
		} else if fs.NArg() > 1 {
			_, _ = io.WriteString(stderr, "usage: mantis ai analyze [--case CASE-ID] [--execution EXEC-ID] [--config path] [--json] [EXEC-ID]\n")
			return 2
		}
		analyzer, cfg, err := openAIAnalyzer(cfgPath, getenv)
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		if caseID == "" && execID != "" {
			resolved, resErr := resolveCaseIDFromExecution(cfg.Storage.ExecutionDir, execID)
			if resErr != nil {
				writeCLIError(stdout, stderr, asJSON, resErr)
				return 1
			}
			caseID = resolved
		}
		if strings.TrimSpace(caseID) == "" {
			_, _ = io.WriteString(stderr, "usage: mantis ai analyze --case <CASE-ID> [--execution EXEC-ID] [--config path] [--json]\n")
			return 2
		}
		rec, err := analyzer.Analyze(ctx, ai.RetrieveFilter{
			CaseID:      caseID,
			ExecutionID: execID,
		})
		if err != nil {
			if asJSON && rec != nil {
				_ = writeJSONOutput(stdout, stderr, rec)
				return 1
			}
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		if asJSON {
			return writeJSONOutput(stdout, stderr, rec)
		}
		_, _ = fmt.Fprintf(stdout, "analysis=%s status=%s case=%s model=%s findings=%d derived_evidence=%s\n",
			rec.AnalysisID, rec.Status, rec.CaseID, rec.Model, len(rec.Output.Findings), rec.DerivedEvidenceID)
		for _, f := range rec.Output.Findings {
			_, _ = fmt.Fprintf(stdout, "  [%s] %s (%s): refs=%v\n", f.FindingID, f.Title, f.Classification, f.SupportingEvidenceRefs)
		}
		return 0

	case "analysis":
		if fs.NArg() != 1 || strings.TrimSpace(fs.Arg(0)) == "" {
			_, _ = io.WriteString(stderr, "usage: mantis ai analysis [--config path] [--json] <analysis-id>\n")
			return 2
		}
		analyzer, _, err := openAIAnalyzer(cfgPath, getenv)
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		rec, err := analyzer.GetAnalysis(ctx, fs.Arg(0))
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		if asJSON {
			return writeJSONOutput(stdout, stderr, rec)
		}
		_, _ = fmt.Fprintf(stdout, "analysis=%s status=%s case=%s model=%s prompt_sha256=%s\n",
			rec.AnalysisID, rec.Status, rec.CaseID, rec.Model, rec.PromptSHA256)
		if rec.Output != nil {
			_, _ = fmt.Fprintf(stdout, "summary: %s\n", rec.Output.Summary)
			for _, f := range rec.Output.Findings {
				_, _ = fmt.Fprintf(stdout, "  [%s] %s (%s): refs=%v\n", f.FindingID, f.Title, f.Classification, f.SupportingEvidenceRefs)
			}
			if len(rec.Output.Limitations) > 0 {
				_, _ = fmt.Fprintf(stdout, "limitations: %s\n", strings.Join(rec.Output.Limitations, "; "))
			}
		}
		return 0

	default:
		_, _ = fmt.Fprintf(stderr, "unknown ai subcommand %q\n%s", sub, aiUsage)
		return 2
	}
}

func openAIAnalyzer(cfgPath string, getenv func(string) string) (*ai.Analyzer, config.Config, error) {
	cfg, err := config.Load(cfgPath, getenv)
	if err != nil {
		return nil, config.Config{}, err
	}
	caseMgr, err := cases.NewManager(cfg.Storage.CasesDir)
	if err != nil {
		return nil, config.Config{}, err
	}
	evStore, err := evidence.NewStore(
		cfg.Storage.EvidenceDir,
		cfg.Storage.TempDir,
		cfg.Evidence.MaxEvidenceBytes,
		cfg.Evidence.RetentionDays,
		caseMgr,
	)
	if err != nil {
		return nil, config.Config{}, err
	}
	intelStore, err := intel.NewStore(cfg)
	if err != nil {
		return nil, config.Config{}, err
	}
	analyzer, err := ai.NewAnalyzer(cfg, nil, evStore, intelStore)
	if err != nil {
		return nil, config.Config{}, err
	}
	return analyzer, cfg, nil
}

func resolveCaseIDFromExecution(executionDir, execID string) (string, error) {
	trimmed := strings.TrimSpace(execID)
	if trimmed == "" || strings.ContainsAny(trimmed, "/\\") || strings.Contains(trimmed, "..") {
		return "", fmt.Errorf("invalid execution_id %q", execID)
	}
	jobPath := filepath.Join(filepath.Clean(executionDir), "jobs", trimmed, "job.json")
	raw, err := os.ReadFile(jobPath)
	if err != nil {
		return "", fmt.Errorf("resolve case for execution %q: %w", trimmed, err)
	}
	var job execution.Job
	if err := json.Unmarshal(raw, &job); err != nil {
		return "", fmt.Errorf("decode job %q: %w", trimmed, err)
	}
	if strings.TrimSpace(string(job.CaseID)) == "" {
		return "", fmt.Errorf("execution %q has empty case_id", trimmed)
	}
	return string(job.CaseID), nil
}
