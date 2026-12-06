package analytics

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/GAURAVVV30/Mantis/internal/config"
)

var (
	safeIDRe = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	sqliRe   = regexp.MustCompile(`(?i)(;|--|/\*|\*/|\bunion\b\s+\bselect\b|\battach\b|\binstall\b|\bload\b|\bcopy\b\s+.*\bto\b|\bhttpfs\b|\bpragma\b)`)
)

// ValidateQueryRequest enforces allowlisted templates, parameter safety, and bounded limits.
func ValidateQueryRequest(cfg config.AnalyticsConfig, req QueryRequest) error {
	switch req.Template {
	case TemplateProcessActivity, TemplateFileActivity, TemplateNetworkSummary,
		TemplateBehavioralTimeline, TemplateCrossSourceCorrelations,
		TemplateFeatureSummary, TemplateDataQuality:
	default:
		return fmt.Errorf("%w: unsupported query template %q (arbitrary SQL prohibited)", ErrInvalidQuery, req.Template)
	}

	if req.CaseID != "" {
		if err := ValidateSafeToken("case_id", req.CaseID); err != nil {
			return err
		}
	}
	if req.AnalysisJobID != "" {
		if err := ValidateSafeToken("analysis_job_id", req.AnalysisJobID); err != nil {
			return err
		}
	}
	if req.ProfileID != "" {
		if err := ValidateSafeToken("profile_id", req.ProfileID); err != nil {
			return err
		}
	}
	for _, dsID := range req.DatasetIDs {
		if err := ValidateSafeToken("dataset_id", dsID); err != nil {
			return err
		}
	}
	if req.StartTime != nil && req.EndTime != nil && req.EndTime.Before(*req.StartTime) {
		return fmt.Errorf("%w: end_time must not be before start_time", ErrInvalidQuery)
	}
	if req.LimitRows < 0 || req.LimitRows > cfg.MaxResultRows {
		return fmt.Errorf("%w: limit_rows %d out of bounds [0,%d]", ErrResourceExhausted, req.LimitRows, cfg.MaxResultRows)
	}
	return nil
}

// ValidateSafeToken rejects unsafe characters, traversal, NUL bytes, and SQL injection patterns.
func ValidateSafeToken(field, val string) error {
	if val == "" || strings.Contains(val, "..") || strings.ContainsRune(val, '\x00') || !safeIDRe.MatchString(val) {
		return fmt.Errorf("%w: invalid %s", ErrInvalidQuery, field)
	}
	if sqliRe.MatchString(val) {
		return fmt.Errorf("%w: disallowed SQL token in %s", ErrInvalidQuery, field)
	}
	return nil
}

// ConfineDatasetPath canonicalizes candidate and verifies it resides strictly inside approvedRoot without symlinks.
func ConfineDatasetPath(approvedRoot, candidate string) (string, error) {
	if strings.ContainsRune(candidate, '\x00') {
		return "", fmt.Errorf("%w: NUL byte in path", ErrPathViolation)
	}
	norm := strings.ReplaceAll(candidate, "\\", "/")
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".." {
			return "", fmt.Errorf("%w: path traversal segment '..' rejected", ErrPathViolation)
		}
	}
	absRoot, err := filepath.Abs(approvedRoot)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrPathViolation, err)
	}
	absCand, err := filepath.Abs(candidate)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrPathViolation, err)
	}
	rel, err := filepath.Rel(absRoot, absCand)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("%w: %q escapes approved root %q", ErrPathViolation, absCand, absRoot)
	}
	if fi, err := os.Lstat(absCand); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%w: symlink rejected %q", ErrPathViolation, absCand)
	}
	return absCand, nil
}

// SanitizeLogField strips control characters/newlines to prevent log-injection via telemetry fields.
func SanitizeLogField(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == '\n' || r == '\r' || r == '\t' || r < 0x20 || r == 0x7f {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	if len(out) > 256 {
		return out[:256]
	}
	return out
}
