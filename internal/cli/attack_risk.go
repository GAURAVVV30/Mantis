package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/GAURAVVV30/Mantis/internal/attack"
	"github.com/GAURAVVV30/Mantis/internal/cases"
	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/evidence"
	"github.com/GAURAVVV30/Mantis/internal/intel"
	"github.com/GAURAVVV30/Mantis/internal/risk"
)

func runAttack(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string, globalCfgPath string) int {
	const attackUsage = `usage: mantis attack <status|dataset|map|mappings|techniques> [flags] [args]
`
	if len(args) == 0 {
		_, _ = io.WriteString(stderr, attackUsage)
		return 2
	}

	sub := args[0]
	subArgs := args[1:]

	if sub == "dataset" {
		if len(subArgs) == 0 {
			_, _ = io.WriteString(stderr, "usage: mantis attack dataset <validate|import> [--config path] [--json] <path>\n")
			return 2
		}
		dsSub := subArgs[0]
		dsArgs := subArgs[1:]
		fs := flag.NewFlagSet("mantis attack dataset "+dsSub, flag.ContinueOnError)
		fs.SetOutput(stderr)
		var cfgPath string
		var asJSON bool
		fs.StringVar(&cfgPath, "config", globalCfgPath, "path to YAML configuration file")
		fs.BoolVar(&asJSON, "json", false, "output as JSON")
		if err := fs.Parse(dsArgs); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		if fs.NArg() != 1 {
			_, _ = io.WriteString(stderr, "usage: mantis attack dataset <validate|import> [--config path] [--json] <path>\n")
			return 2
		}
		dsStore, _, _, err := openAttackDeps(cfgPath, getenv)
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		switch dsSub {
		case "validate":
			ds, err := dsStore.ValidateDatasetFile(fs.Arg(0))
			if err != nil {
				writeCLIError(stdout, stderr, asJSON, err)
				return 1
			}
			if asJSON {
				return writeJSONOutput(stdout, stderr, ds)
			}
			_, _ = fmt.Fprintf(stdout, "valid ATT&CK dataset domain=%s version=%s techniques=%d sub_techniques=%d sha256=%s\n",
				ds.Domain, ds.DatasetVersion, ds.TechniqueCount, ds.SubTechCount, ds.ContentSHA256)
			return 0
		case "import":
			ds, err := dsStore.ImportDatasetFile(ctx, fs.Arg(0))
			if err != nil {
				writeCLIError(stdout, stderr, asJSON, err)
				return 1
			}
			if asJSON {
				return writeJSONOutput(stdout, stderr, ds)
			}
			_, _ = fmt.Fprintf(stdout, "imported ATT&CK dataset domain=%s version=%s techniques=%d sub_techniques=%d sha256=%s\n",
				ds.Domain, ds.DatasetVersion, ds.TechniqueCount, ds.SubTechCount, ds.ContentSHA256)
			return 0
		default:
			_, _ = fmt.Fprintf(stderr, "unknown attack dataset subcommand %q\n", dsSub)
			return 2
		}
	}

	fs := flag.NewFlagSet("mantis attack "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	var cfgPath string
	var asJSON bool
	var caseID string
	fs.StringVar(&cfgPath, "config", globalCfgPath, "path to YAML configuration file")
	fs.BoolVar(&asJSON, "json", false, "output as JSON")
	if sub == "map" {
		fs.StringVar(&caseID, "case", "", "case ID (optional if resolvable from execution job)")
	}
	if err := fs.Parse(subArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	switch sub {
	case "status":
		dsStore, _, _, err := openAttackDeps(cfgPath, getenv)
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		st, err := dsStore.Status()
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		if asJSON {
			return writeJSONOutput(stdout, stderr, st)
		}
		_, _ = fmt.Fprintf(stdout, "attack loaded=%t version=%s domain=%s techniques=%d mappings=%d message=%q\n",
			st.Loaded, st.DatasetVersion, st.Domain, st.TechniqueCount, st.MappingsCount, st.Message)
		return 0

	case "map":
		if fs.NArg() != 1 || strings.TrimSpace(fs.Arg(0)) == "" {
			_, _ = io.WriteString(stderr, "usage: mantis attack map [--case CASE-ID] [--config path] [--json] <execution-id>\n")
			return 2
		}
		execID := strings.TrimSpace(fs.Arg(0))
		dsStore, evStore, cfg, err := openAttackDeps(cfgPath, getenv)
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		if caseID == "" {
			resolved, resErr := resolveCaseIDFromExecution(cfg.Storage.ExecutionDir, execID)
			if resErr != nil {
				writeCLIError(stdout, stderr, asJSON, resErr)
				return 1
			}
			caseID = resolved
		}
		mapper := attack.NewMapper(cfg, dsStore, evStore)
		ms, err := mapper.MapExecution(ctx, caseID, execID, nil)
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		if asJSON {
			return writeJSONOutput(stdout, stderr, ms)
		}
		_, _ = fmt.Fprintf(stdout, "mapping_set=%s case=%s execution=%s dataset=%s mappings=%d derived_evidence=%s\n",
			ms.MappingSetID, ms.CaseID, ms.ExecutionID, ms.DatasetVersion, len(ms.Mappings), ms.DerivedEvidenceID)
		for _, mp := range ms.Mappings {
			_, _ = fmt.Fprintf(stdout, "  %s (%s) class=%s conf=%s method=%s refs=%v\n",
				mp.TechniqueID, mp.TechniqueName, mp.Classification, mp.Confidence, mp.Method, mp.EvidenceRefs)
		}
		return 0

	case "mappings", "techniques":
		if fs.NArg() != 1 || strings.TrimSpace(fs.Arg(0)) == "" {
			_, _ = fmt.Fprintf(stderr, "usage: mantis attack %s [--config path] [--json] <execution-id>\n", sub)
			return 2
		}
		execID := strings.TrimSpace(fs.Arg(0))
		dsStore, evStore, cfg, err := openAttackDeps(cfgPath, getenv)
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		mapper := attack.NewMapper(cfg, dsStore, evStore)
		sets, err := mapper.ListMappings(ctx, execID)
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		if asJSON {
			return writeJSONOutput(stdout, stderr, map[string]any{"mapping_sets": sets})
		}
		if len(sets) == 0 {
			_, _ = fmt.Fprintf(stdout, "no ATT&CK mappings found for execution %s\n", execID)
			return 0
		}
		for _, s := range sets {
			_, _ = fmt.Fprintf(stdout, "%s  dataset=%s  mappings=%d  created=%s\n",
				s.MappingSetID, s.DatasetVersion, len(s.Mappings), s.CreatedAt.Format("2006-01-02T15:04:05Z"))
			for _, mp := range s.Mappings {
				_, _ = fmt.Fprintf(stdout, "  %s  %s  class=%s  conf=%s\n",
					mp.TechniqueID, mp.TechniqueName, mp.Classification, mp.Confidence)
			}
		}
		return 0

	default:
		_, _ = fmt.Fprintf(stderr, "unknown attack subcommand %q\n%s", sub, attackUsage)
		return 2
	}
}

func runRisk(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string, globalCfgPath string) int {
	const riskUsage = `usage: mantis risk <assess|show|history> [flags] [args]
`
	if len(args) == 0 {
		_, _ = io.WriteString(stderr, riskUsage)
		return 2
	}

	sub := args[0]
	subArgs := args[1:]

	fs := flag.NewFlagSet("mantis risk "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	var cfgPath string
	var asJSON bool
	var caseID string
	fs.StringVar(&cfgPath, "config", globalCfgPath, "path to YAML configuration file")
	fs.BoolVar(&asJSON, "json", false, "output as JSON")
	if sub == "assess" {
		fs.StringVar(&caseID, "case", "", "case ID (optional if resolvable from execution job)")
	}
	if err := fs.Parse(subArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	assessor, cfg, err := openRiskAssessor(cfgPath, getenv)
	if err != nil {
		writeCLIError(stdout, stderr, asJSON, err)
		return 1
	}

	switch sub {
	case "assess":
		if fs.NArg() != 1 || strings.TrimSpace(fs.Arg(0)) == "" {
			_, _ = io.WriteString(stderr, "usage: mantis risk assess [--case CASE-ID] [--config path] [--json] <execution-id>\n")
			return 2
		}
		execID := strings.TrimSpace(fs.Arg(0))
		if caseID == "" {
			resolved, resErr := resolveCaseIDFromExecution(cfg.Storage.ExecutionDir, execID)
			if resErr != nil {
				writeCLIError(stdout, stderr, asJSON, resErr)
				return 1
			}
			caseID = resolved
		}
		res, err := assessor.AssessExecution(ctx, caseID, execID)
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		if asJSON {
			return writeJSONOutput(stdout, stderr, res)
		}
		scoreStr := "n/a"
		if res.Score != nil {
			scoreStr = fmt.Sprintf("%.2f/100", *res.Score)
		}
		_, _ = fmt.Fprintf(stdout, "assessment=%s status=%s category=%s score=%s confidence=%s derived_evidence=%s\n",
			res.AssessmentID, res.Status, res.RiskCategory, scoreStr, res.Confidence, res.DerivedEvidenceID)
		return 0

	case "show":
		if fs.NArg() != 1 || strings.TrimSpace(fs.Arg(0)) == "" {
			_, _ = io.WriteString(stderr, "usage: mantis risk show [--config path] [--json] <assessment-id>\n")
			return 2
		}
		res, err := assessor.GetAssessment(ctx, fs.Arg(0))
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		if asJSON {
			return writeJSONOutput(stdout, stderr, res)
		}
		scoreStr := "n/a"
		if res.Score != nil {
			scoreStr = fmt.Sprintf("%.2f/100", *res.Score)
		}
		_, _ = fmt.Fprintf(stdout, "assessment=%s case=%s exec=%s status=%s category=%s score=%s confidence=%s superseded=%t\n",
			res.AssessmentID, res.CaseID, res.ExecutionID, res.Status, res.RiskCategory, scoreStr, res.Confidence, res.Superseded)
		for _, f := range res.Factors {
			_, _ = fmt.Fprintf(stdout, "  factor=%s weight=%.2f norm=%.2f contrib=%.2f\n",
				f.Name, f.Weight, f.NormalizedValue, f.Contribution)
		}
		return 0

	case "history":
		if fs.NArg() != 1 || strings.TrimSpace(fs.Arg(0)) == "" {
			_, _ = io.WriteString(stderr, "usage: mantis risk history [--config path] [--json] <execution-id>\n")
			return 2
		}
		items, err := assessor.History(ctx, fs.Arg(0))
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		if asJSON {
			return writeJSONOutput(stdout, stderr, map[string]any{"assessments": items})
		}
		if len(items) == 0 {
			_, _ = fmt.Fprintf(stdout, "no risk assessments found for execution %s\n", fs.Arg(0))
			return 0
		}
		for _, item := range items {
			scoreStr := "n/a"
			if item.Score != nil {
				scoreStr = fmt.Sprintf("%.2f", *item.Score)
			}
			_, _ = fmt.Fprintf(stdout, "%s  status=%s  category=%s  score=%s  confidence=%s  superseded=%t\n",
				item.AssessmentID, item.Status, item.RiskCategory, scoreStr, item.Confidence, item.Superseded)
		}
		return 0

	default:
		_, _ = fmt.Fprintf(stderr, "unknown risk subcommand %q\n%s", sub, riskUsage)
		return 2
	}
}

func openAttackDeps(cfgPath string, getenv func(string) string) (*attack.DatasetStore, evidence.Repository, config.Config, error) {
	cfg, err := config.Load(cfgPath, getenv)
	if err != nil {
		return nil, nil, config.Config{}, err
	}
	dsStore, err := attack.NewDatasetStore(cfg)
	if err != nil {
		return nil, nil, config.Config{}, err
	}
	caseMgr, err := cases.NewManager(cfg.Storage.CasesDir)
	if err != nil {
		return nil, nil, config.Config{}, err
	}
	evStore, err := evidence.NewStore(
		cfg.Storage.EvidenceDir,
		cfg.Storage.TempDir,
		cfg.Evidence.MaxEvidenceBytes,
		cfg.Evidence.RetentionDays,
		caseMgr,
	)
	if err != nil {
		return nil, nil, config.Config{}, err
	}
	return dsStore, evStore, cfg, nil
}

func openRiskAssessor(cfgPath string, getenv func(string) string) (*risk.Assessor, config.Config, error) {
	dsStore, evStore, cfg, err := openAttackDeps(cfgPath, getenv)
	if err != nil {
		return nil, config.Config{}, err
	}
	intelStore, err := intel.NewStore(cfg)
	if err != nil {
		return nil, config.Config{}, err
	}
	mapper := attack.NewMapper(cfg, dsStore, evStore)
	assessor, err := risk.NewAssessor(cfg, evStore, intelStore, mapper)
	if err != nil {
		return nil, config.Config{}, err
	}
	return assessor, cfg, nil
}
