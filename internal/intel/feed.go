package intel

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/config"
)

const (
	// FormatMantisJSON identifies MANTIS-native Stage 9 local feed JSON.
	FormatMantisJSON = "mantis-json"
	// FormatSTIX21 identifies STIX 2.1 JSON bundle feeds.
	FormatSTIX21 = "stix-2.1"
)

// ParsedFeed holds validated candidate records and metadata extracted from a local feed file.
type ParsedFeed struct {
	Format          string
	InputSHA256     string
	InputBytes      int64
	SourceID        string
	SourceName      string
	SourceTrust     TrustState
	PublishedAt     *time.Time
	TotalParsed     int
	Records         []Record
	RejectedRecords []RejectedRecord
}

type mantisFeedEnvelope struct {
	SchemaVersion string             `json:"schema_version"`
	SourceID      string             `json:"source_id"`
	SourceName    string             `json:"source_name"`
	TrustState    string             `json:"trust_state"`
	PublishedAt   string             `json:"published_at"`
	Records       []mantisFeedRecord `json:"records"`
}

type mantisFeedRecord struct {
	Type           string   `json:"type"`
	Value          string   `json:"value"`
	Classification string   `json:"classification"`
	Confidence     *int     `json:"confidence"`
	Tags           []string `json:"tags"`
	Description    string   `json:"description"`
	ExternalRefs   []string `json:"external_refs"`
	ValidFrom      string   `json:"valid_from"`
	ValidUntil     string   `json:"valid_until"`
	Revoked        bool     `json:"revoked"`
}

type stixBundle struct {
	Type    string            `json:"type"`
	ID      string            `json:"id"`
	Objects []json.RawMessage `json:"objects"`
}

type stixObjectHeader struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

type stixIdentity struct {
	Type string `json:"type"`
	ID   string `json:"id"`
	Name string `json:"name"`
}

type stixIndicator struct {
	Type               string            `json:"type"`
	ID                 string            `json:"id"`
	Name               string            `json:"name"`
	Description        string            `json:"description"`
	Pattern            string            `json:"pattern"`
	PatternType        string            `json:"pattern_type"`
	ValidFrom          string            `json:"valid_from"`
	ValidUntil         string            `json:"valid_until"`
	Revoked            bool              `json:"revoked"`
	Confidence         *int              `json:"confidence"`
	Labels             []string          `json:"labels"`
	IndicatorTypes     []string          `json:"indicator_types"`
	CreatedByRef       string            `json:"created_by_ref"`
	Created            string            `json:"created"`
	ExternalReferences []stixExternalRef `json:"external_references"`
}

type stixExternalRef struct {
	SourceName string `json:"source_name"`
	URL        string `json:"url"`
	ExternalID string `json:"external_id"`
}

var stixClauseRe = regexp.MustCompile(`(?i)(file:hashes\.'?SHA-256'?|domain-name:value|ipv4-addr:value|ipv6-addr:value|url:value)\s*=\s*'([^']+)'`)

// ParseLocalFeedFile safely reads, bounds-checks, hashes, and parses a local threat intel feed.
func ParseLocalFeedFile(path string, format string, cfg config.IntelConfig, now time.Time) (*ParsedFeed, error) {
	rawBytes, inputSHA, err := readBoundedLocalFile(path, cfg.MaxImportBytes)
	if err != nil {
		return nil, err
	}

	detectedFormat := strings.ToLower(strings.TrimSpace(format))
	if detectedFormat == "" || detectedFormat == "auto" {
		detectedFormat, err = detectFeedFormat(rawBytes)
		if err != nil {
			return nil, err
		}
	}

	var parsed *ParsedFeed
	switch detectedFormat {
	case FormatMantisJSON:
		parsed, err = parseMantisJSON(rawBytes, cfg, now)
	case FormatSTIX21:
		parsed, err = parseSTIX21(rawBytes, filepath.Base(path), cfg, now)
	default:
		return nil, fmt.Errorf("unsupported feed format %q (supported: %s, %s)", detectedFormat, FormatMantisJSON, FormatSTIX21)
	}
	if err != nil {
		return nil, err
	}

	parsed.Format = detectedFormat
	parsed.InputSHA256 = inputSHA
	parsed.InputBytes = int64(len(rawBytes))

	if cfg.RequireVerifiedSources && parsed.SourceTrust != TrustVerified {
		return nil, fmt.Errorf("source %q has trust_state %q, but intel.require_verified_sources is enabled", parsed.SourceID, parsed.SourceTrust)
	}

	for i := range parsed.Records {
		parsed.Records[i].ImportSHA256 = inputSHA
		parsed.Records[i].FeedFormat = detectedFormat
	}
	return parsed, nil
}

func readBoundedLocalFile(path string, maxBytes int64) ([]byte, string, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return nil, "", errors.New("feed file path must not be empty")
	}
	if strings.ContainsRune(trimmed, 0) {
		return nil, "", errors.New("feed file path contains NUL byte")
	}
	if hasTraversalSegment(trimmed) {
		return nil, "", fmt.Errorf("feed file path %q must not contain '..' traversal segments", path)
	}
	if maxBytes <= 0 {
		return nil, "", errors.New("max_import_bytes must be positive")
	}

	info, err := os.Lstat(trimmed)
	if err != nil {
		return nil, "", fmt.Errorf("stat feed file %q: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, "", fmt.Errorf("feed file %q must not be a symlink", path)
	}
	if !info.Mode().IsRegular() {
		return nil, "", fmt.Errorf("feed file %q must be a regular file", path)
	}
	if info.Size() > maxBytes {
		return nil, "", fmt.Errorf("feed file %q size %d exceeds max_import_bytes %d", path, info.Size(), maxBytes)
	}

	f, err := os.OpenFile(trimmed, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, "", fmt.Errorf("open feed file %q: %w", path, err)
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, "", fmt.Errorf("read feed file %q: %w", path, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, "", fmt.Errorf("feed file %q exceeds max_import_bytes %d", path, maxBytes)
	}
	sum := sha256.Sum256(data)
	return data, hex.EncodeToString(sum[:]), nil
}

func hasTraversalSegment(p string) bool {
	cleaned := filepath.ToSlash(p)
	for _, seg := range strings.Split(cleaned, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func detectFeedFormat(raw []byte) (string, error) {
	var probe struct {
		SchemaVersion string `json:"schema_version"`
		Type          string `json:"type"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		return "", fmt.Errorf("parse feed JSON envelope: %w", err)
	}
	if probe.SchemaVersion == FeedSchemaVersion {
		return FormatMantisJSON, nil
	}
	if strings.EqualFold(probe.Type, "bundle") {
		return FormatSTIX21, nil
	}
	return "", fmt.Errorf("unable to detect feed format (expected schema_version %q or STIX 2.1 bundle)", FeedSchemaVersion)
}

func parseMantisJSON(raw []byte, cfg config.IntelConfig, now time.Time) (*ParsedFeed, error) {
	var env mantisFeedEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("decode mantis feed JSON: %w", err)
	}
	if env.SchemaVersion != FeedSchemaVersion {
		return nil, fmt.Errorf("unsupported mantis feed schema_version %q (expected %q)", env.SchemaVersion, FeedSchemaVersion)
	}
	sourceID, err := sanitizeIdentifier("source_id", env.SourceID, cfg.MaxStringLen)
	if err != nil {
		return nil, err
	}
	sourceName := strings.TrimSpace(env.SourceName)
	if sourceName == "" {
		sourceName = sourceID
	}
	if err := validateBoundedText("source_name", sourceName, cfg.MaxStringLen); err != nil {
		return nil, err
	}
	trust, err := parseTrustState(env.TrustState)
	if err != nil {
		return nil, err
	}
	publishedAt, err := parseOptionalTimestamp("published_at", env.PublishedAt)
	if err != nil {
		return nil, err
	}
	if len(env.Records) > cfg.MaxRecordsPerImport {
		return nil, fmt.Errorf("feed contains %d records, exceeding max_records_per_import %d", len(env.Records), cfg.MaxRecordsPerImport)
	}

	out := &ParsedFeed{
		SourceID:    sourceID,
		SourceName:  sourceName,
		SourceTrust: trust,
		PublishedAt: publishedAt,
		TotalParsed: len(env.Records),
	}

	for idx, item := range env.Records {
		rec, rej := validateAndBuildRecord(idx, item, sourceID, sourceName, trust, publishedAt, cfg, now)
		if rej != nil {
			out.RejectedRecords = append(out.RejectedRecords, *rej)
			continue
		}
		out.Records = append(out.Records, rec)
	}
	return out, nil
}

func parseSTIX21(raw []byte, filename string, cfg config.IntelConfig, now time.Time) (*ParsedFeed, error) {
	var bundle stixBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		return nil, fmt.Errorf("decode STIX 2.1 bundle: %w", err)
	}
	if !strings.EqualFold(bundle.Type, "bundle") {
		return nil, fmt.Errorf("STIX root type must be \"bundle\", got %q", bundle.Type)
	}
	if len(bundle.Objects) > cfg.MaxRecordsPerImport*2 {
		return nil, fmt.Errorf("STIX bundle contains %d objects, exceeding import limit", len(bundle.Objects))
	}

	identities := make(map[string]string)
	var indicators []stixIndicator
	for _, rawObj := range bundle.Objects {
		var hdr stixObjectHeader
		if err := json.Unmarshal(rawObj, &hdr); err != nil {
			continue
		}
		switch hdr.Type {
		case "identity":
			var id stixIdentity
			if err := json.Unmarshal(rawObj, &id); err == nil && id.ID != "" && id.Name != "" {
				identities[id.ID] = strings.TrimSpace(id.Name)
			}
		case "indicator":
			var ind stixIndicator
			if err := json.Unmarshal(rawObj, &ind); err == nil {
				indicators = append(indicators, ind)
			}
		}
	}

	if len(indicators) > cfg.MaxRecordsPerImport {
		return nil, fmt.Errorf("STIX bundle contains %d indicators, exceeding max_records_per_import %d", len(indicators), cfg.MaxRecordsPerImport)
	}

	sourceID := strings.TrimSpace(bundle.ID)
	if sourceID == "" {
		sourceID = "stix-" + strings.TrimSuffix(filename, filepath.Ext(filename))
	}
	sourceID = sanitizeSourceSlug(sourceID)
	sourceName := sourceID
	for _, name := range identities {
		if name != "" {
			sourceName = name
			break
		}
	}

	out := &ParsedFeed{
		SourceID:    sourceID,
		SourceName:  sourceName,
		SourceTrust: TrustUnverified,
		TotalParsed: len(indicators),
	}

	for idx, ind := range indicators {
		if ind.PatternType != "" && !strings.EqualFold(ind.PatternType, "stix") {
			out.RejectedRecords = append(out.RejectedRecords, RejectedRecord{
				Index:  idx,
				Raw:    ind.ID,
				Reason: fmt.Sprintf("unsupported STIX pattern_type %q", ind.PatternType),
			})
			continue
		}
		matches := stixClauseRe.FindAllStringSubmatch(ind.Pattern, -1)
		if len(matches) == 0 {
			out.RejectedRecords = append(out.RejectedRecords, RejectedRecord{
				Index:  idx,
				Raw:    truncateForReport(ind.Pattern, 120),
				Reason: "unsupported or empty STIX indicator pattern",
			})
			continue
		}
		recSourceID := sourceID
		recSourceName := sourceName
		if name, ok := identities[ind.CreatedByRef]; ok && name != "" {
			recSourceName = name
		}
		classification := "malicious"
		if len(ind.IndicatorTypes) > 0 {
			classification = strings.ToLower(strings.TrimSpace(ind.IndicatorTypes[0]))
		}
		var refs []string
		for _, er := range ind.ExternalReferences {
			if er.URL != "" {
				refs = append(refs, er.URL)
			} else if er.ExternalID != "" {
				refs = append(refs, er.SourceName+":"+er.ExternalID)
			}
		}
		pubAt, _ := parseOptionalTimestamp("created", ind.Created)
		for _, m := range matches {
			indType, err := mapSTIXFieldToIndicatorType(m[1])
			if err != nil {
				out.RejectedRecords = append(out.RejectedRecords, RejectedRecord{
					Index:  idx,
					Raw:    m[0],
					Reason: err.Error(),
				})
				continue
			}
			item := mantisFeedRecord{
				Type:           string(indType),
				Value:          m[2],
				Classification: classification,
				Confidence:     ind.Confidence,
				Tags:           append([]string{}, ind.Labels...),
				Description:    ind.Description,
				ExternalRefs:   refs,
				ValidFrom:      ind.ValidFrom,
				ValidUntil:     ind.ValidUntil,
				Revoked:        ind.Revoked,
			}
			rec, rej := validateAndBuildRecord(idx, item, recSourceID, recSourceName, TrustUnverified, pubAt, cfg, now)
			if rej != nil {
				out.RejectedRecords = append(out.RejectedRecords, *rej)
				continue
			}
			out.Records = append(out.Records, rec)
		}
	}

	return out, nil
}

func mapSTIXFieldToIndicatorType(field string) (IndicatorType, error) {
	lower := strings.ToLower(strings.TrimSpace(field))
	switch {
	case strings.HasPrefix(lower, "file:hashes"):
		return IndicatorSHA256, nil
	case lower == "domain-name:value":
		return IndicatorDomain, nil
	case lower == "ipv4-addr:value", lower == "ipv6-addr:value":
		return IndicatorIP, nil
	case lower == "url:value":
		return IndicatorURL, nil
	default:
		return "", fmt.Errorf("unsupported STIX observable field %q", field)
	}
}

func validateAndBuildRecord(
	idx int,
	item mantisFeedRecord,
	sourceID string,
	sourceName string,
	trust TrustState,
	publishedAt *time.Time,
	cfg config.IntelConfig,
	now time.Time,
) (Record, *RejectedRecord) {
	if len(item.Value) > cfg.MaxStringLen {
		return Record{}, &RejectedRecord{
			Index:  idx,
			Raw:    truncateForReport(item.Value, 64),
			Reason: fmt.Sprintf("indicator value exceeds max_string_len (%d)", cfg.MaxStringLen),
		}
	}
	indType, normVal, err := NormalizeIndicator(IndicatorType(item.Type), item.Value)
	if err != nil {
		return Record{}, &RejectedRecord{
			Index:  idx,
			Raw:    truncateForReport(item.Value, 120),
			Reason: err.Error(),
		}
	}
	classification := strings.ToLower(strings.TrimSpace(item.Classification))
	if classification == "" {
		classification = "unknown"
	}
	if err := validateBoundedText("classification", classification, 64); err != nil {
		return Record{}, &RejectedRecord{Index: idx, Raw: normVal, Reason: err.Error()}
	}
	if err := validateBoundedText("description", item.Description, cfg.MaxStringLen); err != nil {
		return Record{}, &RejectedRecord{Index: idx, Raw: normVal, Reason: err.Error()}
	}

	confidence := 50
	if item.Confidence != nil {
		if *item.Confidence < 0 || *item.Confidence > 100 {
			return Record{}, &RejectedRecord{
				Index:  idx,
				Raw:    normVal,
				Reason: fmt.Sprintf("confidence %d out of range [0,100]", *item.Confidence),
			}
		}
		confidence = *item.Confidence
	}

	validFrom, err := parseOptionalTimestamp("valid_from", item.ValidFrom)
	if err != nil {
		return Record{}, &RejectedRecord{Index: idx, Raw: normVal, Reason: err.Error()}
	}
	validUntil, err := parseOptionalTimestamp("valid_until", item.ValidUntil)
	if err != nil {
		return Record{}, &RejectedRecord{Index: idx, Raw: normVal, Reason: err.Error()}
	}
	if validFrom != nil && validUntil != nil && validUntil.Before(*validFrom) {
		return Record{}, &RejectedRecord{
			Index:  idx,
			Raw:    normVal,
			Reason: "valid_until must not be before valid_from",
		}
	}

	tags := sanitizeStringSlice(item.Tags, 32, 64)
	refs := sanitizeStringSlice(item.ExternalRefs, 16, cfg.MaxStringLen)

	rec := Record{
		RecordID:        DeterministicRecordID(sourceID, indType, normVal),
		SchemaVersion:   SchemaVersion,
		IndicatorType:   indType,
		RawValue:        strings.TrimSpace(item.Value),
		NormalizedValue: normVal,
		SourceID:        sourceID,
		SourceName:      sourceName,
		SourceTrust:     trust,
		Classification:  classification,
		Confidence:      confidence,
		ConfidenceLabel: ConfidenceLabelFromScore(confidence),
		Tags:            tags,
		Description:     strings.TrimSpace(item.Description),
		ExternalRefs:    refs,
		PublishedAt:     publishedAt,
		ValidFrom:       validFrom,
		ValidUntil:      validUntil,
		Revoked:         item.Revoked,
		ImportedAt:      now.UTC(),
		UpdatedAt:       now.UTC(),
	}
	rec.RecordSHA256 = rec.ComputeDigest()
	return rec, nil
}

func parseTrustState(raw string) (TrustState, error) {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	if trimmed == "" {
		return TrustLocal, nil
	}
	switch TrustState(trimmed) {
	case TrustVerified, TrustUnverified, TrustLocal:
		return TrustState(trimmed), nil
	default:
		return "", fmt.Errorf("unsupported trust_state %q (supported: verified, unverified, local)", raw)
	}
}

func parseOptionalTimestamp(field, raw string) (*time.Time, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	parsed, err := time.Parse(time.RFC3339, trimmed)
	if err != nil {
		return nil, fmt.Errorf("invalid %s timestamp %q (expected RFC3339): %w", field, raw, err)
	}
	utc := parsed.UTC()
	return &utc, nil
}

func sanitizeIdentifier(field, raw string, maxLen int) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("%s must not be empty", field)
	}
	if err := validateBoundedText(field, trimmed, maxLen); err != nil {
		return "", err
	}
	if strings.ContainsAny(trimmed, "/\\") || strings.Contains(trimmed, "..") {
		return "", fmt.Errorf("%s %q contains invalid path characters", field, raw)
	}
	return trimmed, nil
}

func sanitizeSourceSlug(raw string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(raw)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "stix-local"
	}
	if len(out) > 64 {
		return out[:64]
	}
	return out
}

func validateBoundedText(field, val string, maxLen int) error {
	if len(val) > maxLen {
		return fmt.Errorf("%s exceeds max length %d", field, maxLen)
	}
	if strings.ContainsRune(val, 0) {
		return fmt.Errorf("%s contains NUL byte", field)
	}
	return nil
}

func sanitizeStringSlice(in []string, maxItems, maxItemLen int) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		trimmed := strings.TrimSpace(s)
		if trimmed == "" || len(trimmed) > maxItemLen || strings.ContainsRune(trimmed, 0) {
			continue
		}
		if _, dup := seen[trimmed]; dup {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
		if len(out) >= maxItems {
			break
		}
	}
	return out
}

func truncateForReport(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}
