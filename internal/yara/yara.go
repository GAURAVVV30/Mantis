package yara

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

const maxScanBytes = 64 << 20

// RuleMetadata holds parsed YARA rule attribution and Signator metadata.
type RuleMetadata struct {
	RuleName    string            `json:"rule_name"`
	Source      string            `json:"source"`
	RuleVersion string            `json:"rule_version,omitempty"`
	Author      string            `json:"author,omitempty"`
	Description string            `json:"description,omitempty"`
	Reference   string            `json:"reference,omitempty"`
	Family      string            `json:"family,omitempty"`
	Tags        []string          `json:"tags,omitempty"`
	Meta        map[string]string `json:"meta,omitempty"`
	RuleSHA256  string            `json:"rule_sha256"`
}

// StringPattern represents a compiled YARA string or hex byte pattern.
type StringPattern struct {
	ID      string
	Literal []byte
	HexMask []int // -1 for wildcard ??
	Nocase  bool
	Wide    bool
}

// CompiledRule represents a validated YARA rule ready for bounded scanning.
type CompiledRule struct {
	Metadata  RuleMetadata
	Patterns  []StringPattern
	Condition string // "any", "all", or raw expression
}

// MatchResult records a YARA match without equating a match to definitive attribution.
type MatchResult struct {
	RuleName       string            `json:"rule_name"`
	Source         string            `json:"source"`
	RuleVersion    string            `json:"rule_version,omitempty"`
	Family         string            `json:"family,omitempty"`
	MatchedStrings []string          `json:"matched_strings"`
	Meta           map[string]string `json:"meta,omitempty"`
	Note           string            `json:"note"`
}

var ruleHeaderRe = regexp.MustCompile(`(?m)^\s*rule\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?::\s*([A-Za-z0-9_ \t]+))?\s*\{`)

// ValidateRule validates YARA rule syntax, balanced braces, and supported sections.
func ValidateRule(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return errors.New("yara rule must not be empty")
	}
	if !ruleHeaderRe.MatchString(trimmed) {
		return errors.New("missing valid 'rule <name> {' declaration")
	}
	depth := 0
	inQuote := false
	escaped := false
	for _, r := range trimmed {
		if escaped {
			escaped = false
			continue
		}
		if r == '\\' && inQuote {
			escaped = true
			continue
		}
		if r == '"' {
			inQuote = !inQuote
			continue
		}
		if inQuote {
			continue
		}
		if r == '{' {
			depth++
		} else if r == '}' {
			depth--
			if depth < 0 {
				return errors.New("unbalanced closing brace in yara rule")
			}
		}
	}
	if depth != 0 || inQuote {
		return errors.New("unterminated brace or string literal in yara rule")
	}
	if !strings.Contains(trimmed, "condition:") {
		return errors.New("yara rule must contain a 'condition:' section")
	}
	return nil
}

// ParseRule parses and compiles a single YARA rule with attribution metadata.
func ParseRule(raw, source, version string) (*CompiledRule, error) {
	if err := ValidateRule(raw); err != nil {
		return nil, err
	}
	m := ruleHeaderRe.FindStringSubmatch(raw)
	ruleName := m[1]
	var tags []string
	if len(m) > 2 && strings.TrimSpace(m[2]) != "" {
		tags = strings.Fields(m[2])
	}
	sum := sha256.Sum256([]byte(raw))
	cr := &CompiledRule{
		Metadata: RuleMetadata{
			RuleName:    ruleName,
			Source:      source,
			RuleVersion: version,
			Tags:        tags,
			Meta:        make(map[string]string),
			RuleSHA256:  hex.EncodeToString(sum[:]),
		},
		Condition: "any",
	}

	// Support both multi-line and single-line YARA rule formatting without breaking hex { ... }.
	normalized := strings.ReplaceAll(raw, "meta:", "\nmeta:\n")
	normalized = strings.ReplaceAll(normalized, "strings:", "\nstrings:\n")
	normalized = strings.ReplaceAll(normalized, "condition:", "\ncondition:\n")

	section := ""
	for _, line := range strings.Split(normalized, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "//") {
			continue
		}
		switch {
		case strings.HasPrefix(t, "meta:"):
			section = "meta"
			continue
		case strings.HasPrefix(t, "strings:"):
			section = "strings"
			continue
		case strings.HasPrefix(t, "condition:"):
			section = "condition"
			rest := strings.TrimSpace(strings.TrimPrefix(t, "condition:"))
			if rest != "" {
				cr.Condition = parseConditionHint(rest)
			}
			continue
		case t == "}":
			section = ""
			continue
		}

		switch section {
		case "meta":
			if k, v, ok := strings.Cut(t, "="); ok {
				key := strings.TrimSpace(k)
				val := strings.Trim(strings.TrimSpace(v), `"`)
				cr.Metadata.Meta[key] = val
				switch strings.ToLower(key) {
				case "author":
					cr.Metadata.Author = val
				case "description":
					cr.Metadata.Description = val
				case "reference":
					cr.Metadata.Reference = val
				case "family", "malpedia_family", "malware":
					cr.Metadata.Family = val
				}
			}
		case "strings":
			if pat, ok := parseStringLine(t); ok {
				cr.Patterns = append(cr.Patterns, pat)
			}
		case "condition":
			cr.Condition = parseConditionHint(t)
		}
	}
	return cr, nil
}

func parseConditionHint(cond string) string {
	low := strings.ToLower(cond)
	if strings.Contains(low, "all of") {
		return "all"
	}
	return "any"
}

func parseStringLine(line string) (StringPattern, bool) {
	id, rhs, ok := strings.Cut(line, "=")
	if !ok {
		return StringPattern{}, false
	}
	id = strings.TrimSpace(id)
	rhs = strings.TrimSpace(rhs)
	if !strings.HasPrefix(id, "$") {
		return StringPattern{}, false
	}
	if strings.HasPrefix(rhs, `"`) {
		end := strings.LastIndex(rhs, `"`)
		if end <= 0 {
			return StringPattern{}, false
		}
		lit := rhs[1:end]
		mods := strings.ToLower(rhs[end+1:])
		return StringPattern{
			ID:      id,
			Literal: []byte(lit),
			Nocase:  strings.Contains(mods, "nocase"),
			Wide:    strings.Contains(mods, "wide"),
		}, true
	}
	if strings.HasPrefix(rhs, "{") {
		end := strings.Index(rhs, "}")
		if end <= 1 {
			return StringPattern{}, false
		}
		toks := strings.Fields(rhs[1:end])
		var mask []int
		for _, tok := range toks {
			if tok == "??" || tok == "?" {
				mask = append(mask, -1)
				continue
			}
			b, err := hex.DecodeString(tok)
			if err != nil || len(b) != 1 {
				return StringPattern{}, false
			}
			mask = append(mask, int(b[0]))
		}
		return StringPattern{ID: id, HexMask: mask}, len(mask) > 0
	}
	return StringPattern{}, false
}

// ScanBytes executes compiled YARA rules against a bounded byte buffer.
func ScanBytes(ctx context.Context, data []byte, rules []*CompiledRule) ([]MatchResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(data) > maxScanBytes {
		return nil, fmt.Errorf("artifact exceeds max YARA scan size %d bytes", maxScanBytes)
	}
	lowerData := bytes.ToLower(data)
	var matches []MatchResult
	for _, r := range rules {
		if ctx.Err() != nil {
			return matches, ctx.Err()
		}
		if len(r.Patterns) == 0 {
			continue
		}
		var matchedIDs []string
		for _, p := range r.Patterns {
			if matchPattern(data, lowerData, p) {
				matchedIDs = append(matchedIDs, p.ID)
			}
		}
		hit := false
		if r.Condition == "all" {
			hit = len(matchedIDs) == len(r.Patterns)
		} else {
			hit = len(matchedIDs) > 0
		}
		if hit {
			matches = append(matches, MatchResult{
				RuleName:       r.Metadata.RuleName,
				Source:         r.Metadata.Source,
				RuleVersion:    r.Metadata.RuleVersion,
				Family:         r.Metadata.Family,
				MatchedStrings: matchedIDs,
				Meta:           r.Metadata.Meta,
				Note:           "YARA pattern match is an indicator requiring corroboration, not definitive attribution.",
			})
		}
	}
	return matches, nil
}

// ScanFile safely reads a non-symlink regular file up to 64 MiB and runs ScanBytes.
func ScanFile(ctx context.Context, path string, rules []*CompiledRule) ([]MatchResult, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > maxScanBytes {
		return nil, fmt.Errorf("unsupported or oversized file for YARA scan")
	}
	data := make([]byte, st.Size())
	if _, err := f.Read(data); err != nil {
		return nil, err
	}
	return ScanBytes(ctx, data, rules)
}

// LoadRulesFromDir loads .yar/.yara files (including Malpedia Signator bundles) safely.
func LoadRulesFromDir(dir, source, version string) ([]*CompiledRule, []string) {
	var compiled []*CompiledRule
	var warnings []string
	_ = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(d.Name()))
		if ext != ".yar" && ext != ".yara" {
			return nil
		}
		raw, rErr := os.ReadFile(path)
		if rErr != nil {
			warnings = append(warnings, fmt.Sprintf("read %s: %v", d.Name(), rErr))
			return nil
		}
		cr, pErr := ParseRule(string(raw), source, version)
		if pErr != nil {
			warnings = append(warnings, fmt.Sprintf("skip %s: %v", d.Name(), pErr))
			return nil
		}
		compiled = append(compiled, cr)
		return nil
	})
	return compiled, warnings
}

// SearchMetadata filters YARA rule metadata by query substring.
func SearchMetadata(rules []*CompiledRule, query string) []RuleMetadata {
	q := strings.ToLower(strings.TrimSpace(query))
	var out []RuleMetadata
	for _, r := range rules {
		if q == "" ||
			strings.Contains(strings.ToLower(r.Metadata.RuleName), q) ||
			strings.Contains(strings.ToLower(r.Metadata.Family), q) ||
			strings.Contains(strings.ToLower(r.Metadata.Description), q) {
			out = append(out, r.Metadata)
		}
	}
	return out
}

// CorrelateMatches cross-references YARA matches against observed static/dynamic indicators.
func CorrelateMatches(matches []MatchResult, observedIndicators []string) []map[string]any {
	indSet := map[string]bool{}
	for _, ind := range observedIndicators {
		indSet[strings.ToLower(ind)] = true
	}
	var out []map[string]any
	for _, m := range matches {
		corroborated := m.Family != "" && indSet[strings.ToLower(m.Family)]
		out = append(out, map[string]any{
			"rule_name":       m.RuleName,
			"family":          m.Family,
			"matched_strings": m.MatchedStrings,
			"corroborated":    corroborated,
			"timestamp":       time.Now().UTC(),
		})
	}
	return out
}

func matchPattern(data, lowerData []byte, p StringPattern) bool {
	if len(p.Literal) > 0 {
		if p.Nocase {
			if bytes.Contains(lowerData, bytes.ToLower(p.Literal)) {
				return true
			}
		} else if bytes.Contains(data, p.Literal) {
			return true
		}
		if p.Wide {
			wide := make([]byte, 0, len(p.Literal)*2)
			for _, b := range p.Literal {
				wide = append(wide, b, 0x00)
			}
			if bytes.Contains(data, wide) {
				return true
			}
		}
		return false
	}
	if len(p.HexMask) > 0 && len(data) >= len(p.HexMask) {
		n := len(p.HexMask)
		for i := 0; i <= len(data)-n; i++ {
			ok := true
			for j := 0; j < n; j++ {
				if p.HexMask[j] >= 0 && int(data[i+j]) != p.HexMask[j] {
					ok = false
					break
				}
			}
			if ok {
				return true
			}
		}
	}
	return false
}
