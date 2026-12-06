package staticanalysis

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"syscall"
)

var (
	urlRe      = regexp.MustCompile(`https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,256}`)
	ipv4Re     = regexp.MustCompile(`\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b`)
	domainRe   = regexp.MustCompile(`\b[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.(?:com|net|org|io|test|info|biz|ru|cn|xyz)\b`)
	registryRe = regexp.MustCompile(`(?i)\b(?:HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKLM|HKCU)\\[A-Za-z0-9_\\.-]{3,128}`)
	unixPathRe = regexp.MustCompile(`/(?:etc|tmp|var|usr|bin|sbin|dev|proc)/[A-Za-z0-9_./-]{2,128}`)
	winPathRe  = regexp.MustCompile(`[A-Za-z]:\\(?:Windows|Users|ProgramData|Temp)\\[A-Za-z0-9_.\\ -]{2,128}`)
)

// ExtractStrings performs bounded ASCII/UTF-8 and UTF-16LE/BE string extraction and indicator categorization.
// Extracted strings are untrusted evidence and are never executed or resolved.
func ExtractStrings(ctx context.Context, path string, maxReadBytes int64, minLen, maxStrings, maxOutputBytes int) (*StringExtractionResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	readCap := maxReadBytes
	if readCap <= 0 || readCap > 8<<20 {
		readCap = 8 << 20
	}
	data, err := io.ReadAll(io.LimitReader(f, readCap))
	if err != nil {
		return nil, err
	}

	res := &StringExtractionResult{
		Indicators: make(map[string][]string),
		Note:       "Extracted strings are untrusted static indicators; URLs/domains are never resolved or fetched.",
	}
	seen := make(map[string]struct{})
	outBytes := 0

	addString := func(offset int64, enc, val string) bool {
		if len(res.SampleStrings) >= maxStrings || outBytes >= maxOutputBytes {
			res.Truncated = true
			return false
		}
		if _, dup := seen[val]; dup {
			return true
		}
		seen[val] = struct{}{}
		cat := categorizeString(val)
		res.SampleStrings = append(res.SampleStrings, ExtractedString{
			Offset:   offset,
			Encoding: enc,
			Value:    val,
			Category: cat,
		})
		res.TotalExtracted++
		outBytes += len(val)
		if cat != "" && len(res.Indicators[cat]) < 64 {
			res.Indicators[cat] = append(res.Indicators[cat], val)
		}
		return true
	}

	// 1. ASCII / UTF-8 pass
	var cur []byte
	var startOff int64
	for i, b := range data {
		if i%65536 == 0 && ctx.Err() != nil {
			return res, ctx.Err()
		}
		if b >= 0x20 && b <= 0x7e {
			if len(cur) == 0 {
				startOff = int64(i)
			}
			if len(cur) < 512 {
				cur = append(cur, b)
			}
		} else {
			if len(cur) >= minLen {
				if !addString(startOff, "ascii", string(cur)) {
					return res, nil
				}
			}
			cur = cur[:0]
		}
	}
	if len(cur) >= minLen {
		if !addString(startOff, "ascii", string(cur)) {
			return res, nil
		}
	}

	// 2. UTF-16LE pass (ASCII-range UTF-16LE pairs: printable byte + 0x00)
	cur = cur[:0]
	for i := 0; i+1 < len(data); i += 2 {
		if i%65536 == 0 && ctx.Err() != nil {
			return res, ctx.Err()
		}
		if data[i] >= 0x20 && data[i] <= 0x7e && data[i+1] == 0x00 {
			if len(cur) == 0 {
				startOff = int64(i)
			}
			if len(cur) < 512 {
				cur = append(cur, data[i])
			}
		} else {
			if len(cur) >= minLen {
				if !addString(startOff, "utf16le", string(cur)) {
					return res, nil
				}
			}
			cur = cur[:0]
		}
	}
	if len(cur) >= minLen {
		_ = addString(startOff, "utf16le", string(cur))
	}

	if len(res.Indicators) == 0 {
		res.Indicators = nil
	}
	return res, nil
}

func categorizeString(s string) string {
	switch {
	case urlRe.MatchString(s):
		return "urls"
	case registryRe.MatchString(s):
		return "registry_paths"
	case winPathRe.MatchString(s) || unixPathRe.MatchString(s):
		return "file_paths"
	case ipv4Re.MatchString(s):
		return "ipv4"
	case domainRe.MatchString(strings.ToLower(s)):
		return "domains"
	case strings.Contains(strings.ToLower(s), "powershell") || strings.Contains(strings.ToLower(s), "cmd.exe") || strings.Contains(strings.ToLower(s), "/bin/sh"):
		return "commands"
	default:
		return ""
	}
}

// DetectEmbeddedArtifacts scans bounded file bytes for embedded PE, ELF, ZIP, GZIP, and PDF signatures
// at non-zero offsets without recursively extracting them.
func DetectEmbeddedArtifacts(ctx context.Context, path string, maxReadBytes int64) ([]EmbeddedCandidate, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	capBytes := maxReadBytes
	if capBytes <= 0 || capBytes > 8<<20 {
		capBytes = 8 << 20
	}
	data, err := io.ReadAll(io.LimitReader(f, capBytes))
	if err != nil {
		return nil, err
	}

	sigs := []struct {
		magic  []byte
		format string
		label  string
		conf   ConfidenceLevel
	}{
		{[]byte{0x7f, 'E', 'L', 'F'}, "elf", "ELF magic (0x7fELF)", ConfidenceHigh},
		{[]byte{'P', 'K', 0x03, 0x04}, "zip", "ZIP local header (PK\\x03\\x04)", ConfidenceMedium},
		{[]byte{0x1f, 0x8b, 0x08}, "gzip", "GZIP header (0x1f8b08)", ConfidenceMedium},
		{[]byte("%PDF-"), "pdf", "PDF header (%PDF-)", ConfidenceMedium},
	}

	var out []EmbeddedCandidate
	for _, sig := range sigs {
		idx := 1 // skip offset 0 (primary file header)
		for idx < len(data) && len(out) < 32 {
			pos := bytes.Index(data[idx:], sig.magic)
			if pos < 0 {
				break
			}
			absOff := idx + pos
			out = append(out, EmbeddedCandidate{
				Offset:     int64(absOff),
				Signature:  sig.label,
				Format:     sig.format,
				Confidence: sig.conf,
				Note:       "Candidate embedded signature only; requires controlled Stage 18/guest extraction if authorized.",
			})
			idx = absOff + len(sig.magic)
		}
	}
	return out, nil
}

// BuiltinSignatureRules returns deterministic baseline local static signatures.
func BuiltinSignatureRules() []SignatureRule {
	return []SignatureRule{
		{
			RuleID:         "SIG-ST19-001",
			Version:        "1.0.0",
			Name:           "PackedOrHighEntropySection",
			Severity:       "medium",
			Description:    "One or more binary sections exhibit Shannon entropy >= 7.2.",
			FalsePositives: "Common in compressed installers, legitimate DRM, or embedded compressed assets.",
			MinEntropy:     7.2,
		},
		{
			RuleID:         "SIG-ST19-002",
			Version:        "1.0.0",
			Name:           "ProcessInjectionAPIRef",
			Severity:       "medium",
			Description:    "Static import table references process memory manipulation APIs.",
			FalsePositives: "Debuggers, profilers, and runtime instrumentation tools reference these APIs.",
			MatchImports:   []string{"WriteProcessMemory", "CreateRemoteThread"},
		},
	}
}

// LoadSignatureRules safely loads a bounded local JSON signature rule bundle.
func LoadSignatureRules(path string) ([]SignatureRule, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, errors.New("signature rule file must be a regular non-symlink file")
	}
	if info.Size() > 2<<20 {
		return nil, errors.New("signature rule file exceeds 2 MiB limit")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var env struct {
		SchemaVersion string          `json:"schema_version"`
		Rules         []SignatureRule `json:"rules"`
	}
	if err := json.NewDecoder(io.LimitReader(f, 2<<20)).Decode(&env); err != nil {
		return nil, fmt.Errorf("decode signature rules: %w", err)
	}
	if env.SchemaVersion != SignatureSchemaVersion {
		return nil, fmt.Errorf("unsupported signature schema_version %q", env.SchemaVersion)
	}
	return env.Rules, nil
}

// EvaluateStaticSignatures evaluates deterministic rules against an ArtifactReport.
func EvaluateStaticSignatures(rep *ArtifactReport, rules []SignatureRule) []SignatureMatch {
	if rep == nil {
		return nil
	}
	var matches []SignatureMatch
	for _, rule := range rules {
		if rule.TargetFormat != "" && !strings.EqualFold(rule.TargetFormat, rep.Identity.DetectedFormat) {
			continue
		}
		var reasons []string
		if rule.MinEntropy > 0 {
			for _, s := range maxSections(rep) {
				if s.Entropy >= rule.MinEntropy {
					reasons = append(reasons, fmt.Sprintf("section %s entropy=%.2f", s.Name, s.Entropy))
					break
				}
			}
		}
		if len(rule.MatchImports) > 0 {
			syms := collectSymbols(rep)
			for _, want := range rule.MatchImports {
				for _, sym := range syms {
					if strings.Contains(strings.ToLower(sym), strings.ToLower(want)) {
						reasons = append(reasons, "import:"+sym)
						break
					}
				}
			}
		}
		if len(rule.MatchStrings) > 0 && rep.Strings != nil {
			for _, want := range rule.MatchStrings {
				for _, st := range rep.Strings.SampleStrings {
					if strings.Contains(st.Value, want) {
						reasons = append(reasons, "string:"+want)
						break
					}
				}
			}
		}
		if len(reasons) > 0 {
			matches = append(matches, SignatureMatch{
				RuleID:         rule.RuleID,
				RuleVersion:    rule.Version,
				Name:           rule.Name,
				Severity:       rule.Severity,
				Confidence:     ConfidenceMedium,
				Rationale:      strings.Join(reasons, "; "),
				FalsePositives: rule.FalsePositives,
				EvidenceRefs:   []string{rep.ArtifactID},
			})
		}
	}
	return matches
}

func maxSections(rep *ArtifactReport) []SectionInfo {
	if rep.PE != nil {
		return rep.PE.Sections
	}
	if rep.ELF != nil {
		return rep.ELF.Sections
	}
	return nil
}

func collectSymbols(rep *ArtifactReport) []string {
	if rep.PE != nil {
		return rep.PE.Imports.Symbols
	}
	if rep.ELF != nil {
		return rep.ELF.Imports.Symbols
	}
	return nil
}
