package staticanalysis

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/guestextract"
)

// AnalyzeRequest describes a bounded static analysis request for one extracted artifact.
type AnalyzeRequest struct {
	CaseID           string
	JobID            string
	ArtifactID       string
	ParentArtifactID string
	RelativePath     string
	Path             string
	ExpectedSHA256   string
}

// Pipeline orchestrates bounded, read-only Stage 19 static analysis inside a guest workspace.
type Pipeline struct {
	cfg   config.StaticAnalysisConfig
	rules []SignatureRule
	sem   chan struct{}
	now   func() time.Time
}

// NewPipeline constructs a Stage 19 static analysis orchestrator.
func NewPipeline(cfg config.StaticAnalysisConfig, customRules ...SignatureRule) *Pipeline {
	rules := BuiltinSignatureRules()
	rules = append(rules, customRules...)
	conc := cfg.MaxConcurrentAnalyzers
	if conc <= 0 {
		conc = 1
	}
	return &Pipeline{
		cfg:   cfg,
		rules: rules,
		sem:   make(chan struct{}, conc),
		now:   func() time.Time { return time.Now().UTC() },
	}
}

// AnalyzeFile runs read-only identification, hashing, PE/ELF parsing, string extraction,
// embedded-artifact scanning, and static signature matching for a single artifact.
func (p *Pipeline) AnalyzeFile(ctx context.Context, req AnalyzeRequest) (*ArtifactReport, error) {
	select {
	case p.sem <- struct{}{}:
		defer func() { <-p.sem }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	timeout := p.cfg.PerArtifactTimeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := p.now()
	rep := &ArtifactReport{
		SchemaVersion:    SchemaVersion,
		AnalyzerVersion:  AnalyzerVersion,
		CaseID:           req.CaseID,
		JobID:            req.JobID,
		ArtifactID:       req.ArtifactID,
		ParentArtifactID: req.ParentArtifactID,
		RelativePath:     req.RelativePath,
		Status:           "failed",
		AnalyzedAt:       start,
	}

	hashes, id, err := IdentifyAndHash(runCtx, req.Path, req.ExpectedSHA256, p.cfg.MaxArtifactBytes)
	if err != nil {
		rep.Errors = append(rep.Errors, err.Error())
		rep.DurationMS = p.now().Sub(start).Milliseconds()
		return rep, err
	}
	rep.Hashes = hashes
	rep.Identity = id

	if hashes.InconsistentWithExpect {
		rep.Limitations = append(rep.Limitations, "Recalculated SHA-256 differs from expected Stage 18 manifest SHA-256.")
	}
	if id.ExtensionConflict {
		rep.Findings = append(rep.Findings, newStructuralFinding(
			req.CaseID, req.JobID, req.ArtifactID, hashes.SHA256, "fileidentify", "ST-ID-EXT-CONFLICT",
			"format_mismatch", "low", ClassDirectlyObserved, ConfidenceHigh,
			fmt.Sprintf("File extension %q conflicts with detected content format %q", id.Extension, id.DetectedFormat),
			"header:0..512", id.DetectedFormat,
			"Mismatched extensions may indicate masquerading or misnamed files.",
			"Extension-content mismatches also occur with benign temporary files.", start,
		))
	}

	partial := false
	switch id.DetectedFormat {
	case "pe":
		peInfo, peFindings, peErr := AnalyzePE(runCtx, req.Path, id.SizeBytes, req.CaseID, req.JobID, req.ArtifactID, hashes.SHA256, start)
		rep.PE = peInfo
		rep.Findings = append(rep.Findings, peFindings...)
		if peErr != nil {
			partial = true
			rep.Errors = append(rep.Errors, "peanalysis: "+peErr.Error())
		}
	case "elf":
		elfInfo, elfFindings, elfErr := AnalyzeELF(runCtx, req.Path, id.SizeBytes, req.CaseID, req.JobID, req.ArtifactID, hashes.SHA256, start)
		rep.ELF = elfInfo
		rep.Findings = append(rep.Findings, elfFindings...)
		if elfErr != nil {
			partial = true
			rep.Errors = append(rep.Errors, "elfanalysis: "+elfErr.Error())
		}
	}

	strs, sErr := ExtractStrings(runCtx, req.Path, p.cfg.MaxArtifactBytes, p.cfg.MinStringLen, p.cfg.MaxStrings, p.cfg.MaxStringOutputBytes)
	if sErr != nil {
		partial = true
		rep.Errors = append(rep.Errors, "strings: "+sErr.Error())
	} else {
		rep.Strings = strs
	}

	emb, eErr := DetectEmbeddedArtifacts(runCtx, req.Path, p.cfg.MaxArtifactBytes)
	if eErr != nil {
		partial = true
		rep.Errors = append(rep.Errors, "embedded: "+eErr.Error())
	} else {
		rep.EmbeddedCandidates = emb
	}

	rep.SignatureMatches = EvaluateStaticSignatures(rep, p.rules)
	if partial {
		rep.Status = "partial"
	} else {
		rep.Status = "completed"
	}
	rep.DurationMS = p.now().Sub(start).Milliseconds()

	if err := ValidateReport(rep); err != nil {
		rep.Status = "failed"
		rep.Errors = append(rep.Errors, err.Error())
		return rep, err
	}
	return rep, nil
}

// AnalyzeExtractionManifest processes all extracted regular files from a Stage 18 ExtractionManifest,
// isolating per-artifact parser errors and preserving parent-child provenance.
func (p *Pipeline) AnalyzeExtractionManifest(
	ctx context.Context,
	manifest *guestextract.ExtractionManifest,
	extractRoot string,
) (*BatchReport, error) {
	if manifest == nil {
		return nil, errors.New("extraction manifest must not be nil")
	}
	batch := &BatchReport{
		SchemaVersion:   SchemaVersion,
		AnalyzerVersion: AnalyzerVersion,
		CaseID:          manifest.CaseID,
		JobID:           manifest.JobID,
		ManifestID:      manifest.ManifestID,
		GeneratedAt:     p.now(),
	}

	var targets []guestextract.ManifestEntry
	seen := make(map[string]struct{})
	for _, entry := range manifest.Entries {
		if entry.Status != guestextract.EntryExtracted || entry.IsNestedArchive {
			continue
		}
		if _, dup := seen[entry.DerivedArtifactID]; dup {
			continue
		}
		seen[entry.DerivedArtifactID] = struct{}{}
		targets = append(targets, entry)
	}
	batch.ArtifactsTotal = len(targets)

	results := make([]ArtifactReport, len(targets))
	var wg sync.WaitGroup
	for i, entry := range targets {
		wg.Add(1)
		go func(idx int, ent guestextract.ManifestEntry) {
			defer wg.Done()
			targetPath := resolveExtractedEntryPath(extractRoot, ent)
			rep, err := p.AnalyzeFile(ctx, AnalyzeRequest{
				CaseID:           manifest.CaseID,
				JobID:            manifest.JobID,
				ArtifactID:       ent.DerivedArtifactID,
				ParentArtifactID: ent.ParentArtifactID,
				RelativePath:     ent.GuestRelativePath,
				Path:             targetPath,
				ExpectedSHA256:   ent.SHA256,
			})
			if rep != nil {
				results[idx] = *rep
			} else if err != nil {
				results[idx] = ArtifactReport{
					SchemaVersion:   SchemaVersion,
					AnalyzerVersion: AnalyzerVersion,
					CaseID:          manifest.CaseID,
					JobID:           manifest.JobID,
					ArtifactID:      ent.DerivedArtifactID,
					Status:          "failed",
					Errors:          []string{err.Error()},
					AnalyzedAt:      p.now(),
				}
			}
		}(i, entry)
	}
	wg.Wait()

	for _, r := range results {
		switch r.Status {
		case "completed":
			batch.Succeeded++
		case "partial":
			batch.Partial++
		default:
			batch.Failed++
		}
	}
	batch.Reports = results
	return batch, nil
}

// MarshalBatchReportJSON validates and serializes a BatchReport to JSON bytes.
func MarshalBatchReportJSON(b *BatchReport) ([]byte, error) {
	if b == nil {
		return nil, errors.New("batch report must not be nil")
	}
	return json.MarshalIndent(b, "", "  ")
}

func resolveExtractedEntryPath(extractRoot string, ent guestextract.ManifestEntry) string {
	cleanRel := filepath.FromSlash(strings.TrimPrefix(ent.GuestRelativePath, "/"))
	if ent.NestedDepth > 0 && ent.ParentArtifactID != "" {
		nestedCandidate := filepath.Join(extractRoot, "_nested", ent.ParentArtifactID, cleanRel)
		if _, err := os.Lstat(nestedCandidate); err == nil {
			return nestedCandidate
		}
	}
	return filepath.Join(extractRoot, cleanRel)
}
