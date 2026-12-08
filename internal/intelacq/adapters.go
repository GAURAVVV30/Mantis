package intelacq

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/yara"
)

const parserVersion = "mantis.intelacq/v1"

// Store manages local provenance-preserving intelligence ingestion and deduplication.
type Store struct {
	mu      sync.RWMutex
	baseDir string
	records map[string]NormalizedKnowledgeRecord
}

// NewStore initializes the intelligence acquisition store under baseDir.
func NewStore(baseDir string) (*Store, error) {
	clean := filepath.Clean(baseDir)
	for _, sub := range []string{"mitre-cti", "malwarebazaar", "threatfox", "signator-rules", "ember2024", "manifests"} {
		if err := os.MkdirAll(filepath.Join(clean, sub), 0o750); err != nil {
			return nil, fmt.Errorf("create intelacq dir %s: %w", sub, err)
		}
	}
	s := &Store{
		baseDir: clean,
		records: make(map[string]NormalizedKnowledgeRecord),
	}
	_ = s.loadAll()
	return s, nil
}

// ListRecords returns all ingested knowledge records, optionally filtered by source.
func (s *Store) ListRecords(source SourceID) []NormalizedKnowledgeRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]NormalizedKnowledgeRecord, 0, len(s.records))
	for _, r := range s.records {
		if source != "" && r.Provenance.SourceName != source {
			continue
		}
		out = append(out, r)
	}
	return out
}

// SaveRecords atomically persists deduplicated records for a source and writes an AcquisitionManifest.
func (s *Store) SaveRecords(source SourceID, sourceURL string, recs []NormalizedKnowledgeRecord, warnings []string) (AcquisitionManifest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now().UTC()
	stored := 0
	dups := 0
	var persisted []NormalizedKnowledgeRecord
	for _, r := range recs {
		if _, exists := s.records[r.RecordID]; exists {
			dups++
			continue
		}
		s.records[r.RecordID] = r
		persisted = append(persisted, r)
		stored++
	}

	subDir := sourceSubDir(source)
	outPath := filepath.Join(s.baseDir, subDir, fmt.Sprintf("batch-%s.json", now.Format("20060102T150405Z")))
	data, err := json.MarshalIndent(persisted, "", "  ")
	if err != nil {
		return AcquisitionManifest{}, err
	}
	data = append(data, '\n')
	if err := writeAtomic(outPath, data, 0o640); err != nil {
		return AcquisitionManifest{}, err
	}

	sum := sha256.Sum256(data)
	manifest := AcquisitionManifest{
		ManifestID:    fmt.Sprintf("acq-%s-%s", source, now.Format("20060102T150405Z")),
		SourceName:    source,
		SourceURL:     sourceURL,
		RecordsTotal:  len(recs),
		RecordsStored: stored,
		Duplicates:    dups,
		Warnings:      warnings,
		ContentSHA256: hex.EncodeToString(sum[:]),
		CreatedAt:     now,
	}
	mBytes, _ := json.MarshalIndent(manifest, "", "  ")
	_ = writeAtomic(filepath.Join(s.baseDir, "manifests", manifest.ManifestID+".json"), append(mBytes, '\n'), 0o640)
	return manifest, nil
}

// ParseMITRECTIBundle parses a local MITRE CTI STIX 2.1 JSON bundle preserving relationships and revocation.
func ParseMITRECTIBundle(raw []byte, sourceURL, version string, now time.Time) ([]NormalizedKnowledgeRecord, error) {
	var bundle struct {
		Objects []struct {
			ID          string `json:"id"`
			Type        string `json:"type"`
			Name        string `json:"name"`
			Description string `json:"description"`
			Revoked     bool   `json:"revoked"`
			Deprecated  bool   `json:"x_mitre_deprecated"`
			Created     string `json:"created"`
			Modified    string `json:"modified"`
			ExtRefs     []struct {
				SourceName string `json:"source_name"`
				ExternalID string `json:"external_id"`
			} `json:"external_references"`
			SourceRef        string `json:"source_ref"`
			TargetRef        string `json:"target_ref"`
			RelationshipType string `json:"relationship_type"`
		} `json:"objects"`
	}
	if err := json.Unmarshal(raw, &bundle); err != nil {
		return nil, fmt.Errorf("parse MITRE CTI bundle: %w", err)
	}
	sum := sha256.Sum256(raw)
	origHash := hex.EncodeToString(sum[:])

	var recs []NormalizedKnowledgeRecord
	for _, obj := range bundle.Objects {
		if obj.ID == "" {
			continue
		}
		var exact []string
		for _, er := range obj.ExtRefs {
			if er.ExternalID != "" {
				exact = append(exact, strings.ToUpper(er.ExternalID))
			}
		}
		title := obj.Name
		if title == "" && obj.RelationshipType != "" {
			title = fmt.Sprintf("%s -> %s (%s)", obj.SourceRef, obj.TargetRef, obj.RelationshipType)
		}
		var pub *time.Time
		if t, err := time.Parse(time.RFC3339, obj.Modified); err == nil {
			pub = &t
		}
		recs = append(recs, NormalizedKnowledgeRecord{
			RecordID:    "mitre:" + obj.ID,
			RecordType:  "stix_" + obj.Type,
			Title:       title,
			Description: truncateStr(obj.Description, 2000),
			ExactKeys:   exact,
			Attributes: map[string]string{
				"stix_type":         obj.Type,
				"source_ref":        obj.SourceRef,
				"target_ref":        obj.TargetRef,
				"relationship_type": obj.RelationshipType,
			},
			Provenance: ProvenanceMetadata{
				SourceName:      SourceMITRECTI,
				SourceURL:       sourceURL,
				SourceVersion:   version,
				SourceObjectID:  obj.ID,
				OriginalSHA256:  origHash,
				RetrievalTime:   now,
				PublishedAt:     pub,
				License:         "Apache-2.0",
				ParserVersion:   parserVersion,
				Revoked:         obj.Revoked,
				Deprecated:      obj.Deprecated,
				IngestionStatus: "ingested",
			},
		})
	}
	return recs, nil
}

// ParseSignatorRulesDir parses Malpedia Signator YARA rules into searchable metadata records without executing them.
func ParseSignatorRulesDir(dir, sourceURL, version string, now time.Time) ([]NormalizedKnowledgeRecord, []*yara.CompiledRule, []string) {
	compiled, warnings := yara.LoadRulesFromDir(dir, string(SourceSignatorRules), version)
	recs := make([]NormalizedKnowledgeRecord, 0, len(compiled))
	for _, cr := range compiled {
		var exact []string
		exact = append(exact, cr.Metadata.RuleName)
		if cr.Metadata.Family != "" {
			exact = append(exact, cr.Metadata.Family)
		}
		recs = append(recs, NormalizedKnowledgeRecord{
			RecordID:    "signator:" + cr.Metadata.RuleName + ":" + cr.Metadata.RuleSHA256[:12],
			RecordType:  "yara_rule",
			Title:       cr.Metadata.RuleName,
			Description: cr.Metadata.Description,
			ExactKeys:   exact,
			Family:      cr.Metadata.Family,
			Tags:        cr.Metadata.Tags,
			Attributes:  cr.Metadata.Meta,
			Provenance: ProvenanceMetadata{
				SourceName:      SourceSignatorRules,
				SourceURL:       sourceURL,
				SourceVersion:   version,
				SourceObjectID:  cr.Metadata.RuleName,
				OriginalSHA256:  cr.Metadata.RuleSHA256,
				RetrievalTime:   now,
				License:         "Malpedia-Signator",
				ParserVersion:   parserVersion,
				IngestionStatus: "ingested",
			},
		})
	}
	return recs, compiled, warnings
}

// ParseEMBERJSONL streams EMBER2024/Elastic EMBER metadata JSONL records without loading full feature arrays into RAM.
func ParseEMBERJSONL(r io.Reader, source SourceID, sourceURL, version string, maxRecords int, now time.Time) ([]NormalizedKnowledgeRecord, error) {
	if maxRecords <= 0 {
		maxRecords = 5000
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 4<<20)
	var recs []NormalizedKnowledgeRecord
	for sc.Scan() && len(recs) < maxRecords {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var row struct {
			SHA256   string   `json:"sha256"`
			Label    int      `json:"label"`
			Family   string   `json:"family"`
			FileType string   `json:"file_type"`
			Split    string   `json:"split"`
			Tags     []string `json:"tags"`
		}
		if json.Unmarshal([]byte(line), &row) != nil || row.SHA256 == "" {
			continue
		}
		recs = append(recs, NormalizedKnowledgeRecord{
			RecordID:    fmt.Sprintf("%s:%s", source, strings.ToLower(row.SHA256)),
			RecordType:  "ember_metadata",
			Title:       fmt.Sprintf("EMBER %s (%s)", row.SHA256[:12], row.Family),
			Description: fmt.Sprintf("EMBER structured sample metadata: file_type=%s label=%d split=%s", row.FileType, row.Label, row.Split),
			ExactKeys:   []string{strings.ToLower(row.SHA256)},
			Family:      row.Family,
			Tags:        row.Tags,
			Attributes: map[string]string{
				"file_type": row.FileType,
				"split":     row.Split,
				"label":     fmt.Sprintf("%d", row.Label),
			},
			Provenance: ProvenanceMetadata{
				SourceName:      source,
				SourceURL:       sourceURL,
				SourceVersion:   version,
				SourceObjectID:  strings.ToLower(row.SHA256),
				OriginalSHA256:  strings.ToLower(row.SHA256),
				RetrievalTime:   now,
				License:         "Apache-2.0",
				ParserVersion:   parserVersion,
				IngestionStatus: "ingested",
			},
		})
	}
	return recs, sc.Err()
}

// ParseMalwareBazaarJSON normalizes MalwareBazaar API metadata (never downloads binaries).
func ParseMalwareBazaarJSON(raw []byte, sourceURL string, now time.Time) ([]NormalizedKnowledgeRecord, error) {
	var resp struct {
		QueryStatus string `json:"query_status"`
		Data        []struct {
			SHA256    string   `json:"sha256_hash"`
			FileName  string   `json:"file_name"`
			FileType  string   `json:"file_type"`
			Signature string   `json:"signature"`
			Tags      []string `json:"tags"`
			FirstSeen string   `json:"first_seen"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, err
	}
	var recs []NormalizedKnowledgeRecord
	for _, d := range resp.Data {
		if d.SHA256 == "" {
			continue
		}
		var pub *time.Time
		if t, err := time.Parse("2006-01-02 15:04:05", d.FirstSeen); err == nil {
			pub = &t
		}
		recs = append(recs, NormalizedKnowledgeRecord{
			RecordID:    "mb:" + strings.ToLower(d.SHA256),
			RecordType:  "malwarebazaar_metadata",
			Title:       fmt.Sprintf("MalwareBazaar %s (%s)", d.SHA256[:12], d.Signature),
			Description: fmt.Sprintf("Metadata-only record: filename=%s type=%s family=%s", d.FileName, d.FileType, d.Signature),
			ExactKeys:   []string{strings.ToLower(d.SHA256)},
			Family:      d.Signature,
			Tags:        d.Tags,
			Attributes:  map[string]string{"file_type": d.FileType},
			Provenance: ProvenanceMetadata{
				SourceName:      SourceMalwareBazaar,
				SourceURL:       sourceURL,
				SourceObjectID:  strings.ToLower(d.SHA256),
				OriginalSHA256:  strings.ToLower(d.SHA256),
				RetrievalTime:   now,
				PublishedAt:     pub,
				License:         "abuse.ch-CC0",
				ParserVersion:   parserVersion,
				IngestionStatus: "ingested",
			},
		})
	}
	return recs, nil
}

// ParseThreatFoxJSON normalizes ThreatFox API IOC records with confidence and timestamps.
func ParseThreatFoxJSON(raw []byte, sourceURL string, now time.Time) ([]NormalizedKnowledgeRecord, error) {
	var resp struct {
		QueryStatus string `json:"query_status"`
		Data        []struct {
			ID              string   `json:"id"`
			IOC             string   `json:"ioc"`
			IOCType         string   `json:"ioc_type"`
			ThreatType      string   `json:"threat_type"`
			Malware         string   `json:"malware_printable"`
			ConfidenceLevel int      `json:"confidence_level"`
			FirstSeen       string   `json:"first_seen"`
			Reference       string   `json:"reference"`
			Tags            []string `json:"tags"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, err
	}
	var recs []NormalizedKnowledgeRecord
	for _, d := range resp.Data {
		if d.IOC == "" {
			continue
		}
		var pub *time.Time
		if t, err := time.Parse("2006-01-02 15:04:05 UTC", d.FirstSeen); err == nil {
			pub = &t
		}
		recs = append(recs, NormalizedKnowledgeRecord{
			RecordID:    "tf:" + d.ID,
			RecordType:  "threatfox_ioc",
			Title:       fmt.Sprintf("ThreatFox %s (%s)", d.IOC, d.Malware),
			Description: fmt.Sprintf("IOC type=%s threat=%s malware=%s", d.IOCType, d.ThreatType, d.Malware),
			ExactKeys:   []string{strings.ToLower(d.IOC)},
			Family:      d.Malware,
			Tags:        d.Tags,
			Attributes: map[string]string{
				"ioc_type":    d.IOCType,
				"threat_type": d.ThreatType,
				"reference":   d.Reference,
			},
			Provenance: ProvenanceMetadata{
				SourceName:      SourceThreatFox,
				SourceURL:       sourceURL,
				SourceObjectID:  d.ID,
				RetrievalTime:   now,
				PublishedAt:     pub,
				License:         "abuse.ch-CC0",
				ParserVersion:   parserVersion,
				Confidence:      d.ConfidenceLevel,
				IngestionStatus: "ingested",
			},
		})
	}
	return recs, nil
}

// FetchAbuseCHMetadata performs an authenticated metadata-only query against MalwareBazaar or ThreatFox.
// Missing API keys return a clear error without disabling local offline analysis.
func FetchAbuseCHMetadata(ctx context.Context, endpoint, apiKey string, body any) ([]byte, error) {
	if strings.TrimSpace(apiKey) == "" {
		return nil, errors.New("API key not configured (optional enrichment skipped)")
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Auth-Key", apiKey) // Never logged or passed to Granite.
	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("upstream status %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 16<<20))
}

func (s *Store) loadAll() error {
	for _, sub := range []string{"mitre-cti", "malwarebazaar", "threatfox", "signator-rules", "ember2024"} {
		files, _ := filepath.Glob(filepath.Join(s.baseDir, sub, "*.json"))
		for _, f := range files {
			raw, err := os.ReadFile(f)
			if err != nil {
				continue
			}
			var recs []NormalizedKnowledgeRecord
			if json.Unmarshal(raw, &recs) == nil {
				for _, r := range recs {
					s.records[r.RecordID] = r
				}
			}
		}
	}
	return nil
}

func sourceSubDir(s SourceID) string {
	switch s {
	case SourceMITRECTI:
		return "mitre-cti"
	case SourceMalwareBazaar:
		return "malwarebazaar"
	case SourceThreatFox:
		return "threatfox"
	case SourceSignatorRules:
		return "signator-rules"
	default:
		return "ember2024"
	}
}

func truncateStr(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	_ = tmp.Chmod(mode)
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return os.Rename(tmpName, path)
}
