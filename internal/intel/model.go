package intel

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	// SchemaVersion identifies Stage 9 knowledge base records and lookup responses.
	SchemaVersion = "mantis.stage9.intel/v1"
	// FeedSchemaVersion identifies MANTIS-native Stage 9 local threat feed JSON files.
	FeedSchemaVersion = "mantis.stage9.feed/v1"
	// EnrichmentSchemaVersion identifies Stage 9 observation enrichment artifacts.
	EnrichmentSchemaVersion = "mantis.stage9.enrichment/v1"
	// KBSchemaVersion is the on-disk local knowledge base schema version.
	KBSchemaVersion = 1
)

// IndicatorType classifies supported IOC types in Stage 9.
type IndicatorType string

const (
	IndicatorSHA256 IndicatorType = "sha256"
	IndicatorDomain IndicatorType = "domain"
	IndicatorIP     IndicatorType = "ip"
	IndicatorURL    IndicatorType = "url"
)

// FreshnessState describes the validity state of a threat intel record at lookup time.
type FreshnessState string

const (
	FreshnessFresh        FreshnessState = "fresh"
	FreshnessExpired      FreshnessState = "expired"
	FreshnessNoExpiration FreshnessState = "no_expiration"
	FreshnessRevoked      FreshnessState = "revoked"
)

// ConfidenceLevel is a normalized human-readable confidence tier.
type ConfidenceLevel string

const (
	ConfidenceHigh    ConfidenceLevel = "high"
	ConfidenceMedium  ConfidenceLevel = "medium"
	ConfidenceLow     ConfidenceLevel = "low"
	ConfidenceUnknown ConfidenceLevel = "unknown"
)

// TrustState describes the provenance trust posture of a local feed source.
type TrustState string

const (
	TrustVerified   TrustState = "verified"
	TrustUnverified TrustState = "unverified"
	TrustLocal      TrustState = "local"
)

// SchemaMetadata is persisted in <intel_dir>/schema.json to track schema versioning and migrations.
type SchemaMetadata struct {
	SchemaVersion int       `json:"schema_version"`
	Format        string    `json:"format"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// Record is a single provenance-preserving threat intelligence entry in the local KB.
type Record struct {
	RecordID        string          `json:"record_id"`
	SchemaVersion   string          `json:"schema_version"`
	IndicatorType   IndicatorType   `json:"indicator_type"`
	RawValue        string          `json:"raw_value"`
	NormalizedValue string          `json:"normalized_value"`
	SourceID        string          `json:"source_id"`
	SourceName      string          `json:"source_name"`
	SourceTrust     TrustState      `json:"source_trust"`
	FeedFormat      string          `json:"feed_format"`
	ImportID        string          `json:"import_id"`
	ImportSHA256    string          `json:"import_sha256"`
	Classification  string          `json:"classification"`
	Confidence      int             `json:"confidence"`
	ConfidenceLabel ConfidenceLevel `json:"confidence_label"`
	Tags            []string        `json:"tags,omitempty"`
	Description     string          `json:"description,omitempty"`
	ExternalRefs    []string        `json:"external_refs,omitempty"`
	PublishedAt     *time.Time      `json:"published_at,omitempty"`
	ValidFrom       *time.Time      `json:"valid_from,omitempty"`
	ValidUntil      *time.Time      `json:"valid_until,omitempty"`
	Revoked         bool            `json:"revoked"`
	ImportedAt      time.Time       `json:"imported_at"`
	UpdatedAt       time.Time       `json:"updated_at"`
	RecordSHA256    string          `json:"record_sha256"`
}

// FreshnessAt computes the record's freshness state at the supplied timestamp.
func (r Record) FreshnessAt(now time.Time) FreshnessState {
	if r.Revoked {
		return FreshnessRevoked
	}
	if r.ValidUntil == nil {
		return FreshnessNoExpiration
	}
	if now.UTC().After(r.ValidUntil.UTC()) {
		return FreshnessExpired
	}
	return FreshnessFresh
}

// ComputeDigest returns a deterministic SHA-256 over the canonical record fields.
func (r Record) ComputeDigest() string {
	type canonical struct {
		RecordID        string          `json:"record_id"`
		SchemaVersion   string          `json:"schema_version"`
		IndicatorType   IndicatorType   `json:"indicator_type"`
		RawValue        string          `json:"raw_value"`
		NormalizedValue string          `json:"normalized_value"`
		SourceID        string          `json:"source_id"`
		SourceName      string          `json:"source_name"`
		SourceTrust     TrustState      `json:"source_trust"`
		FeedFormat      string          `json:"feed_format"`
		ImportID        string          `json:"import_id"`
		ImportSHA256    string          `json:"import_sha256"`
		Classification  string          `json:"classification"`
		Confidence      int             `json:"confidence"`
		ConfidenceLabel ConfidenceLevel `json:"confidence_label"`
		Tags            []string        `json:"tags,omitempty"`
		Description     string          `json:"description,omitempty"`
		ExternalRefs    []string        `json:"external_refs,omitempty"`
		PublishedAt     *time.Time      `json:"published_at,omitempty"`
		ValidFrom       *time.Time      `json:"valid_from,omitempty"`
		ValidUntil      *time.Time      `json:"valid_until,omitempty"`
		Revoked         bool            `json:"revoked"`
		ImportedAt      time.Time       `json:"imported_at"`
		UpdatedAt       time.Time       `json:"updated_at"`
	}
	payload, _ := json.Marshal(canonical{
		RecordID:        r.RecordID,
		SchemaVersion:   r.SchemaVersion,
		IndicatorType:   r.IndicatorType,
		RawValue:        r.RawValue,
		NormalizedValue: r.NormalizedValue,
		SourceID:        r.SourceID,
		SourceName:      r.SourceName,
		SourceTrust:     r.SourceTrust,
		FeedFormat:      r.FeedFormat,
		ImportID:        r.ImportID,
		ImportSHA256:    r.ImportSHA256,
		Classification:  r.Classification,
		Confidence:      r.Confidence,
		ConfidenceLabel: r.ConfidenceLabel,
		Tags:            r.Tags,
		Description:     r.Description,
		ExternalRefs:    r.ExternalRefs,
		PublishedAt:     r.PublishedAt,
		ValidFrom:       r.ValidFrom,
		ValidUntil:      r.ValidUntil,
		Revoked:         r.Revoked,
		ImportedAt:      r.ImportedAt.UTC(),
		UpdatedAt:       r.UpdatedAt.UTC(),
	})
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

// SourceInfo summarizes a local threat intelligence source's provenance and freshness counts.
type SourceInfo struct {
	SourceID       string     `json:"source_id"`
	SourceName     string     `json:"source_name"`
	TrustState     TrustState `json:"trust_state"`
	FeedFormat     string     `json:"feed_format"`
	LastImportID   string     `json:"last_import_id"`
	LastImportHash string     `json:"last_import_sha256"`
	LastImportedAt time.Time  `json:"last_imported_at"`
	PublishedAt    *time.Time `json:"published_at,omitempty"`
	RecordCount    int        `json:"record_count"`
	FreshCount     int        `json:"fresh_count"`
	ExpiredCount   int        `json:"expired_count"`
	RevokedCount   int        `json:"revoked_count"`
	NoExpiryCount  int        `json:"no_expiration_count"`
}

// RejectedRecord captures a malformed or policy-rejected feed entry with its index/reason.
type RejectedRecord struct {
	Index  int    `json:"index"`
	Raw    string `json:"raw,omitempty"`
	Reason string `json:"reason"`
}

// ImportReport describes the outcome of importing a local threat intel feed file.
type ImportReport struct {
	SchemaVersion   string           `json:"schema_version"`
	ImportID        string           `json:"import_id"`
	FilePath        string           `json:"file_path"`
	Format          string           `json:"format"`
	InputSHA256     string           `json:"input_sha256"`
	InputBytes      int64            `json:"input_bytes"`
	SourceID        string           `json:"source_id"`
	SourceName      string           `json:"source_name"`
	SourceTrust     TrustState       `json:"source_trust"`
	TotalParsed     int              `json:"total_parsed"`
	Accepted        int              `json:"accepted"`
	Deduplicated    int              `json:"deduplicated"`
	Rejected        int              `json:"rejected"`
	RejectedRecords []RejectedRecord `json:"rejected_records,omitempty"`
	ImportedAt      time.Time        `json:"imported_at"`
}

// LookupMatch pairs a stored Record with its computed freshness state at query time.
type LookupMatch struct {
	Record    Record         `json:"record"`
	Freshness FreshnessState `json:"freshness"`
}

// ConflictSummary surfaces disagreements across distinct sources without collapsing them.
type ConflictSummary struct {
	HasConflict     bool     `json:"has_conflict"`
	Classifications []string `json:"classifications"`
	SourceIDs       []string `json:"source_ids"`
	Summary         string   `json:"summary"`
}

// LookupResult is the structured result of querying the local KB for an indicator.
type LookupResult struct {
	SchemaVersion     string           `json:"schema_version"`
	Query             string           `json:"query"`
	IndicatorType     IndicatorType    `json:"indicator_type"`
	NormalizedValue   string           `json:"normalized_value"`
	Matched           bool             `json:"matched"`
	Message           string           `json:"message"`
	CheckedAt         time.Time        `json:"checked_at"`
	Matches           []LookupMatch    `json:"matches,omitempty"`
	FreshCount        int              `json:"fresh_count"`
	ExpiredCount      int              `json:"expired_count"`
	RevokedCount      int              `json:"revoked_count"`
	NoExpirationCount int              `json:"no_expiration_count"`
	Conflict          *ConflictSummary `json:"conflict,omitempty"`
}

// StatusReport summarizes the local knowledge base health, schema, and record counts.
type StatusReport struct {
	SchemaVersion    string     `json:"schema_version"`
	KBSchemaVersion  int        `json:"kb_schema_version"`
	IntelDir         string     `json:"intel_dir"`
	OfflineMode      bool       `json:"offline_mode"`
	AllowOnlineFetch bool       `json:"allow_online_fetch"`
	TotalSources     int        `json:"total_sources"`
	TotalRecords     int        `json:"total_records"`
	FreshRecords     int        `json:"fresh_records"`
	ExpiredRecords   int        `json:"expired_records"`
	RevokedRecords   int        `json:"revoked_records"`
	NoExpiryRecords  int        `json:"no_expiration_records"`
	LastImportedAt   *time.Time `json:"last_imported_at,omitempty"`
	CheckedAt        time.Time  `json:"checked_at"`
}

// IntegrityReport reports local KB record and index integrity verification.
type IntegrityReport struct {
	SchemaVersion  string    `json:"schema_version"`
	Verified       bool      `json:"verified"`
	RecordsChecked int       `json:"records_checked"`
	Corrupted      []string  `json:"corrupted,omitempty"`
	CheckedAt      time.Time `json:"checked_at"`
}

// ObservationEnrichment links a Stage 8 normalized observation to Stage 9 KB matches.
type ObservationEnrichment struct {
	NormalizedID     string           `json:"normalized_id"`
	CaseID           string           `json:"case_id,omitempty"`
	ExecutionID      string           `json:"execution_id,omitempty"`
	SourceEvidenceID string           `json:"source_evidence_id,omitempty"`
	IndicatorType    IndicatorType    `json:"indicator_type"`
	IndicatorValue   string           `json:"indicator_value"`
	Matched          bool             `json:"matched"`
	Matches          []LookupMatch    `json:"matches,omitempty"`
	Conflict         *ConflictSummary `json:"conflict,omitempty"`
	Note             string           `json:"note"`
}

// EnrichmentResult aggregates Stage 9 enrichment for a batch of Stage 8 observations.
type EnrichmentResult struct {
	SchemaVersion       string                  `json:"schema_version"`
	ExecutionID         string                  `json:"execution_id,omitempty"`
	CaseID              string                  `json:"case_id,omitempty"`
	EvidenceID          string                  `json:"evidence_id,omitempty"`
	CheckedAt           time.Time               `json:"checked_at"`
	ObservationsChecked int                     `json:"observations_checked"`
	MatchedCount        int                     `json:"matched_count"`
	UnmatchedCount      int                     `json:"unmatched_count"`
	ConflictCount       int                     `json:"conflict_count"`
	Enrichments         []ObservationEnrichment `json:"enrichments,omitempty"`
}

var (
	sha256Re      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	domainLabelRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
)

// NormalizeIndicator validates and canonicalizes an IOC without performing any network/DNS resolution.
func NormalizeIndicator(indType IndicatorType, raw string) (IndicatorType, string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", "", errors.New("indicator must not be empty")
	}
	if strings.ContainsAny(trimmed, "\x00\r\n\t") {
		return "", "", errors.New("indicator contains invalid control characters")
	}

	if indType == "" {
		detected, err := DetectIndicatorType(trimmed)
		if err != nil {
			return "", "", err
		}
		indType = detected
	}

	switch IndicatorType(strings.ToLower(strings.TrimSpace(string(indType)))) {
	case IndicatorSHA256:
		norm := strings.ToLower(trimmed)
		if !sha256Re.MatchString(norm) {
			return "", "", fmt.Errorf("invalid sha256 indicator %q", raw)
		}
		return IndicatorSHA256, norm, nil

	case IndicatorIP:
		candidate := strings.TrimPrefix(strings.TrimSuffix(trimmed, "]"), "[")
		ip := net.ParseIP(candidate)
		if ip == nil {
			return "", "", fmt.Errorf("invalid ip indicator %q", raw)
		}
		return IndicatorIP, ip.String(), nil

	case IndicatorDomain:
		norm := strings.ToLower(strings.TrimSuffix(trimmed, "."))
		if len(norm) == 0 || len(norm) > 253 {
			return "", "", fmt.Errorf("invalid domain length %q", raw)
		}
		if net.ParseIP(norm) != nil {
			return "", "", fmt.Errorf("domain indicator %q must not be an IP address", raw)
		}
		if strings.ContainsAny(norm, " /:\\@?#") {
			return "", "", fmt.Errorf("invalid domain indicator %q", raw)
		}
		labels := strings.Split(norm, ".")
		if len(labels) < 2 {
			return "", "", fmt.Errorf("domain indicator %q must contain at least one dot", raw)
		}
		for _, lbl := range labels {
			if !domainLabelRe.MatchString(lbl) {
				return "", "", fmt.Errorf("invalid domain label %q in %q", lbl, raw)
			}
		}
		return IndicatorDomain, norm, nil

	case IndicatorURL:
		u, err := url.Parse(trimmed)
		if err != nil {
			return "", "", fmt.Errorf("invalid url indicator %q: %w", raw, err)
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "http" && scheme != "https" {
			return "", "", fmt.Errorf("url indicator %q must use http or https scheme", raw)
		}
		if u.User != nil {
			return "", "", fmt.Errorf("url indicator %q must not contain userinfo", raw)
		}
		host := strings.ToLower(u.Hostname())
		if host == "" {
			return "", "", fmt.Errorf("url indicator %q missing host", raw)
		}
		port := u.Port()
		if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
			port = ""
		}
		u.Scheme = scheme
		if port != "" {
			if strings.Contains(host, ":") {
				u.Host = "[" + host + "]:" + port
			} else {
				u.Host = host + ":" + port
			}
		} else {
			if strings.Contains(host, ":") {
				u.Host = "[" + host + "]"
			} else {
				u.Host = host
			}
		}
		if u.Path == "" {
			u.Path = "/"
		}
		return IndicatorURL, u.String(), nil

	default:
		return "", "", fmt.Errorf("unsupported indicator type %q", indType)
	}
}

// DetectIndicatorType infers the IOC type from a raw indicator string offline.
func DetectIndicatorType(raw string) (IndicatorType, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("indicator must not be empty")
	}
	lower := strings.ToLower(trimmed)
	if sha256Re.MatchString(lower) {
		return IndicatorSHA256, nil
	}
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		return IndicatorURL, nil
	}
	ipCandidate := strings.TrimPrefix(strings.TrimSuffix(trimmed, "]"), "[")
	if net.ParseIP(ipCandidate) != nil {
		return IndicatorIP, nil
	}
	if _, _, err := NormalizeIndicator(IndicatorDomain, trimmed); err == nil {
		return IndicatorDomain, nil
	}
	return "", fmt.Errorf("unable to detect indicator type for %q (supported: sha256, domain, ip, url)", raw)
}

// DeterministicRecordID derives a stable ID from (sourceID, indicatorType, normalizedValue).
func DeterministicRecordID(sourceID string, indType IndicatorType, normalizedValue string) string {
	h := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(sourceID)) + "\x00" + string(indType) + "\x00" + normalizedValue))
	return "intel-" + hex.EncodeToString(h[:12])
}

// IndicatorIndexKey hashes (indicatorType, normalizedValue) for safe filesystem indexing.
func IndicatorIndexKey(indType IndicatorType, normalizedValue string) string {
	h := sha256.Sum256([]byte(string(indType) + "\x00" + normalizedValue))
	return hex.EncodeToString(h[:])
}

// ConfidenceLabelFromScore maps a 0..100 score to a normalized ConfidenceLevel.
func ConfidenceLabelFromScore(score int) ConfidenceLevel {
	switch {
	case score >= 80:
		return ConfidenceHigh
	case score >= 50:
		return ConfidenceMedium
	case score > 0:
		return ConfidenceLow
	default:
		return ConfidenceUnknown
	}
}

// DetectConflicts inspects matched records across sources and reports disagreements without collapsing them.
func DetectConflicts(matches []LookupMatch) *ConflictSummary {
	if len(matches) <= 1 {
		return nil
	}
	classSet := make(map[string]struct{})
	sourceSet := make(map[string]struct{})
	for _, m := range matches {
		cls := strings.ToLower(strings.TrimSpace(m.Record.Classification))
		if cls == "" {
			cls = "unknown"
		}
		classSet[cls] = struct{}{}
		sourceSet[m.Record.SourceID] = struct{}{}
	}
	if len(classSet) <= 1 {
		return nil
	}
	classes := make([]string, 0, len(classSet))
	for c := range classSet {
		classes = append(classes, c)
	}
	sort.Strings(classes)
	sources := make([]string, 0, len(sourceSet))
	for s := range sourceSet {
		sources = append(sources, s)
	}
	sort.Strings(sources)
	return &ConflictSummary{
		HasConflict:     true,
		Classifications: classes,
		SourceIDs:       sources,
		Summary:         fmt.Sprintf("conflicting classifications (%s) across %d sources (%s)", strings.Join(classes, ", "), len(sources), strings.Join(sources, ", ")),
	}
}
