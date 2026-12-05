package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/GAURAVVV30/Mantis/internal/cases"
	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/evidence"
	"github.com/GAURAVVV30/Mantis/internal/intel"
)

func runIntel(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string, globalCfgPath string) int {
	const intelUsage = `usage: mantis intel <import|lookup|sources|status|verify|enrich> [flags] [args]
`
	if len(args) == 0 {
		_, _ = io.WriteString(stderr, intelUsage)
		return 2
	}

	sub := args[0]
	subArgs := args[1:]

	fs := flag.NewFlagSet("mantis intel "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	var cfgPath string
	var asJSON bool
	var format string
	var indType string
	fs.StringVar(&cfgPath, "config", globalCfgPath, "path to YAML configuration file")
	fs.BoolVar(&asJSON, "json", false, "output as JSON")
	if sub == "import" {
		fs.StringVar(&format, "format", "auto", "feed format (auto, mantis-json, stix-2.1)")
	}
	if sub == "lookup" {
		fs.StringVar(&indType, "type", "", "indicator type (sha256, domain, ip, url)")
	}
	if err := fs.Parse(subArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	switch sub {
	case "import":
		if fs.NArg() != 1 {
			_, _ = io.WriteString(stderr, "usage: mantis intel import [--format auto|mantis-json|stix-2.1] [--config path] [--json] <file>\n")
			return 2
		}
		store, _, err := openIntelStore(cfgPath, getenv)
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		report, err := store.ImportFile(ctx, fs.Arg(0), format)
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		if asJSON {
			return writeJSONOutput(stdout, stderr, report)
		}
		_, _ = fmt.Fprintf(stdout, "imported %s (%s): source=%s trust=%s accepted=%d deduplicated=%d rejected=%d sha256=%s\n",
			report.ImportID, report.Format, report.SourceID, report.SourceTrust,
			report.Accepted, report.Deduplicated, report.Rejected, report.InputSHA256)
		return 0

	case "lookup":
		if fs.NArg() != 1 {
			_, _ = io.WriteString(stderr, "usage: mantis intel lookup [--type sha256|domain|ip|url] [--config path] [--json] <indicator>\n")
			return 2
		}
		store, _, err := openIntelStore(cfgPath, getenv)
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		res, err := store.Lookup(ctx, intel.IndicatorType(indType), fs.Arg(0))
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		if asJSON {
			return writeJSONOutput(stdout, stderr, res)
		}
		_, _ = fmt.Fprintf(stdout, "indicator=%s (%s) matched=%t message=%q\n",
			res.NormalizedValue, res.IndicatorType, res.Matched, res.Message)
		if res.Conflict != nil && res.Conflict.HasConflict {
			_, _ = fmt.Fprintf(stdout, "conflict: %s\n", res.Conflict.Summary)
		}
		for _, m := range res.Matches {
			_, _ = fmt.Fprintf(stdout, "  source=%s trust=%s class=%s confidence=%d(%s) freshness=%s\n",
				m.Record.SourceID, m.Record.SourceTrust, m.Record.Classification,
				m.Record.Confidence, m.Record.ConfidenceLabel, m.Freshness)
		}
		return 0

	case "sources":
		store, _, err := openIntelStore(cfgPath, getenv)
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		sources, err := store.ListSources(ctx)
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		if asJSON {
			return writeJSONOutput(stdout, stderr, map[string]any{"sources": sources})
		}
		if len(sources) == 0 {
			_, _ = io.WriteString(stdout, "no threat intelligence sources imported\n")
			return 0
		}
		for _, src := range sources {
			_, _ = fmt.Fprintf(stdout, "%s  name=%q  trust=%s  format=%s  records=%d  fresh=%d  expired=%d  revoked=%d\n",
				src.SourceID, src.SourceName, src.TrustState, src.FeedFormat,
				src.RecordCount, src.FreshCount, src.ExpiredCount, src.RevokedCount)
		}
		return 0

	case "status":
		store, _, err := openIntelStore(cfgPath, getenv)
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		st, err := store.Status(ctx)
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		if asJSON {
			return writeJSONOutput(stdout, stderr, st)
		}
		_, _ = fmt.Fprintf(stdout, "intel kb_schema=v%d offline_mode=%t allow_online_fetch=%t sources=%d records=%d fresh=%d expired=%d revoked=%d no_expiry=%d\n",
			st.KBSchemaVersion, st.OfflineMode, st.AllowOnlineFetch,
			st.TotalSources, st.TotalRecords, st.FreshRecords, st.ExpiredRecords, st.RevokedRecords, st.NoExpiryRecords)
		return 0

	case "verify":
		store, _, err := openIntelStore(cfgPath, getenv)
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		rep, err := store.VerifyIntegrity(ctx)
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		if asJSON {
			return writeJSONOutput(stdout, stderr, rep)
		}
		_, _ = fmt.Fprintf(stdout, "intel integrity verified=%t records_checked=%d corrupted=%d\n",
			rep.Verified, rep.RecordsChecked, len(rep.Corrupted))
		if !rep.Verified {
			for _, c := range rep.Corrupted {
				_, _ = fmt.Fprintf(stderr, "  corrupted: %s\n", c)
			}
			return 1
		}
		return 0

	case "enrich":
		if fs.NArg() != 1 || strings.TrimSpace(fs.Arg(0)) == "" {
			_, _ = io.WriteString(stderr, "usage: mantis intel enrich [--config path] [--json] <execution-id>\n")
			return 2
		}
		store, cfg, err := openIntelStore(cfgPath, getenv)
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		caseMgr, err := cases.NewManager(cfg.Storage.CasesDir)
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		evStore, err := evidence.NewStore(
			cfg.Storage.EvidenceDir,
			cfg.Storage.TempDir,
			cfg.Evidence.MaxEvidenceBytes,
			cfg.Evidence.RetentionDays,
			caseMgr,
		)
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		res, err := store.EnrichExecution(ctx, cfg.Storage.ProcessingDir, fs.Arg(0), evStore)
		if err != nil {
			writeCLIError(stdout, stderr, asJSON, err)
			return 1
		}
		if asJSON {
			return writeJSONOutput(stdout, stderr, res)
		}
		_, _ = fmt.Fprintf(stdout, "enriched execution=%s checked=%d matched=%d unmatched=%d conflicts=%d evidence=%s\n",
			res.ExecutionID, res.ObservationsChecked, res.MatchedCount, res.UnmatchedCount, res.ConflictCount, res.EvidenceID)
		return 0

	default:
		_, _ = fmt.Fprintf(stderr, "unknown intel subcommand %q\n%s", sub, intelUsage)
		return 2
	}
}

func openIntelStore(cfgPath string, getenv func(string) string) (*intel.Store, config.Config, error) {
	cfg, err := config.Load(cfgPath, getenv)
	if err != nil {
		return nil, config.Config{}, err
	}
	store, err := intel.NewStore(cfg)
	if err != nil {
		return nil, config.Config{}, err
	}
	return store, cfg, nil
}

func writeJSONOutput(stdout, stderr io.Writer, v any) int {
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		_, _ = fmt.Fprintf(stderr, "encode json: %v\n", err)
		return 1
	}
	return 0
}
