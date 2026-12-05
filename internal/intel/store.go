package intel

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/correlation"
	"github.com/GAURAVVV30/Mantis/internal/evidence"
	"github.com/GAURAVVV30/Mantis/internal/interfaces"
)

// Store provides offline-first, provenance-preserving local threat intelligence persistence.
type Store struct {
	mu       sync.RWMutex
	intelDir string
	cfg      config.IntelConfig
	sec      config.SecurityConfig
	now      func() time.Time
}

var _ interfaces.ThreatIntelProvider = (*Store)(nil)

// NewStore opens or initializes a local threat intelligence knowledge base under cfg.Storage.IntelDir.
func NewStore(cfg config.Config) (*Store, error) {
	intelDir := strings.TrimSpace(cfg.Storage.IntelDir)
	if intelDir == "" {
		return nil, errors.New("storage.intel_dir must not be empty")
	}
	s := &Store{
		intelDir: filepath.Clean(intelDir),
		cfg:      cfg.Intel,
		sec:      cfg.Security,
		now:      func() time.Time { return time.Now().UTC() },
	}
	if err := s.initAndMigrate(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) initAndMigrate() error {
	for _, dir := range []string{
		s.intelDir,
		filepath.Join(s.intelDir, "records"),
		filepath.Join(s.intelDir, "index"),
		filepath.Join(s.intelDir, "index", string(IndicatorSHA256)),
		filepath.Join(s.intelDir, "index", string(IndicatorDomain)),
		filepath.Join(s.intelDir, "index", string(IndicatorIP)),
		filepath.Join(s.intelDir, "index", string(IndicatorURL)),
		filepath.Join(s.intelDir, "sources"),
		filepath.Join(s.intelDir, "imports"),
	} {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return fmt.Errorf("create intel directory %q: %w", dir, err)
		}
	}

	schemaPath := filepath.Join(s.intelDir, "schema.json")
	raw, err := os.ReadFile(schemaPath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("read intel schema.json: %w", err)
		}
		meta := SchemaMetadata{
			SchemaVersion: KBSchemaVersion,
			Format:        SchemaVersion,
			CreatedAt:     s.now(),
			UpdatedAt:     s.now(),
		}
		return writeJSONAtomic(schemaPath, meta)
	}

	var meta SchemaMetadata
	if err := json.Unmarshal(raw, &meta); err != nil {
		return fmt.Errorf("decode intel schema.json: %w", err)
	}
	if meta.SchemaVersion > KBSchemaVersion {
		return fmt.Errorf("intel KB schema version %d is newer than supported version %d", meta.SchemaVersion, KBSchemaVersion)
	}
	if meta.SchemaVersion < KBSchemaVersion {
		if meta.CreatedAt.IsZero() {
			meta.CreatedAt = s.now()
		}
		meta.SchemaVersion = KBSchemaVersion
		meta.Format = SchemaVersion
		meta.UpdatedAt = s.now()
		return writeJSONAtomic(schemaPath, meta)
	}
	return nil
}

// ImportFile validates and imports a local MANTIS-native JSON or STIX 2.1 bundle file into the KB.
func (s *Store) ImportFile(ctx context.Context, path string, format string) (*ImportReport, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	now := s.now()
	parsed, err := ParseLocalFeedFile(path, format, s.cfg, now)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	existingIDs, err := s.listRecordIDsLocked()
	if err != nil {
		return nil, err
	}
	existingSet := make(map[string]struct{}, len(existingIDs))
	for _, id := range existingIDs {
		existingSet[id] = struct{}{}
	}

	newAdditions := 0
	seenInBatch := make(map[string]struct{}, len(parsed.Records))
	for _, rec := range parsed.Records {
		if _, exists := existingSet[rec.RecordID]; !exists {
			if _, inBatch := seenInBatch[rec.RecordID]; !inBatch {
				newAdditions++
				seenInBatch[rec.RecordID] = struct{}{}
			}
		}
	}
	if len(existingIDs)+newAdditions > s.cfg.MaxFeedRecords {
		return nil, fmt.Errorf("import would result in %d records, exceeding intel.max_feed_records (%d)", len(existingIDs)+newAdditions, s.cfg.MaxFeedRecords)
	}

	importID := newImportID(now)
	report := &ImportReport{
		SchemaVersion:   SchemaVersion,
		ImportID:        importID,
		FilePath:        filepath.Clean(path),
		Format:          parsed.Format,
		InputSHA256:     parsed.InputSHA256,
		InputBytes:      parsed.InputBytes,
		SourceID:        parsed.SourceID,
		SourceName:      parsed.SourceName,
		SourceTrust:     parsed.SourceTrust,
		TotalParsed:     parsed.TotalParsed,
		Rejected:        len(parsed.RejectedRecords),
		RejectedRecords: parsed.RejectedRecords,
		ImportedAt:      now,
	}

	// Stage rollback snapshots for any files we overwrite or create during this import.
	snapshots := make(map[string][]byte)
	createdFiles := make([]string, 0)
	rollback := func() {
		for _, p := range createdFiles {
			_ = os.Remove(p)
		}
		for p, data := range snapshots {
			_ = writeBytesAtomic(p, data)
		}
	}

	stageWrite := func(target string, payload any) error {
		if _, saved := snapshots[target]; !saved {
			if prev, readErr := os.ReadFile(target); readErr == nil {
				snapshots[target] = prev
			} else if errors.Is(readErr, os.ErrNotExist) {
				createdFiles = append(createdFiles, target)
			}
		}
		return writeJSONAtomic(target, payload)
	}

	indexUpdates := make(map[string][]string)
	for i := range parsed.Records {
		rec := parsed.Records[i]
		rec.ImportID = importID

		recPath := s.recordPath(rec.RecordID)
		if prev, readErr := os.ReadFile(recPath); readErr == nil {
			var existing Record
			if jsonErr := json.Unmarshal(prev, &existing); jsonErr == nil {
				rec.ImportedAt = existing.ImportedAt
			}
			report.Deduplicated++
		} else {
			report.Accepted++
		}
		rec.UpdatedAt = now
		rec.RecordSHA256 = rec.ComputeDigest()

		if err := stageWrite(recPath, rec); err != nil {
			rollback()
			return nil, fmt.Errorf("persist record %s: %w", rec.RecordID, err)
		}

		idxPath := s.indexPath(rec.IndicatorType, rec.NormalizedValue)
		ids, ok := indexUpdates[idxPath]
		if !ok {
			loaded, loadErr := readStringSliceJSON(idxPath)
			if loadErr != nil {
				rollback()
				return nil, fmt.Errorf("read index %s: %w", idxPath, loadErr)
			}
			ids = loaded
		}
		if !containsString(ids, rec.RecordID) {
			ids = append(ids, rec.RecordID)
			sort.Strings(ids)
		}
		indexUpdates[idxPath] = ids
	}

	for idxPath, ids := range indexUpdates {
		if err := stageWrite(idxPath, ids); err != nil {
			rollback()
			return nil, fmt.Errorf("persist index %s: %w", idxPath, err)
		}
	}

	srcMeta := SourceInfo{
		SourceID:       parsed.SourceID,
		SourceName:     parsed.SourceName,
		TrustState:     parsed.SourceTrust,
		FeedFormat:     parsed.Format,
		LastImportID:   importID,
		LastImportHash: parsed.InputSHA256,
		LastImportedAt: now,
		PublishedAt:    parsed.PublishedAt,
	}
	if err := stageWrite(s.sourcePath(parsed.SourceID), srcMeta); err != nil {
		rollback()
		return nil, fmt.Errorf("persist source metadata: %w", err)
	}

	if err := stageWrite(filepath.Join(s.intelDir, "imports", importID+".json"), report); err != nil {
		rollback()
		return nil, fmt.Errorf("persist import report: %w", err)
	}

	return report, nil
}

// LookupIOC implements interfaces.ThreatIntelProvider by querying the local KB and returning JSON.
func (s *Store) LookupIOC(ctx context.Context, indicator string) (string, error) {
	res, err := s.Lookup(ctx, "", indicator)
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(res)
	if err != nil {
		return "", fmt.Errorf("marshal lookup result: %w", err)
	}
	return string(raw), nil
}

// Lookup queries the local knowledge base for an indicator without performing network calls.
func (s *Store) Lookup(ctx context.Context, indType IndicatorType, indicator string) (*LookupResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	normType, normVal, err := NormalizeIndicator(indType, indicator)
	if err != nil {
		return nil, err
	}

	now := s.now()
	res := &LookupResult{
		SchemaVersion:   SchemaVersion,
		Query:           indicator,
		IndicatorType:   normType,
		NormalizedValue: normVal,
		CheckedAt:       now,
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	ids, err := readStringSliceJSON(s.indexPath(normType, normVal))
	if err != nil {
		return nil, fmt.Errorf("read indicator index: %w", err)
	}
	if len(ids) == 0 {
		res.Matched = false
		res.Message = "not found in local KB (absence is not proof of benignity)"
		return res, nil
	}

	matches := make([]LookupMatch, 0, len(ids))
	for _, id := range ids {
		rec, loadErr := s.loadRecordLocked(id)
		if loadErr != nil {
			return nil, fmt.Errorf("load intel record %s: %w", id, loadErr)
		}
		freshness := rec.FreshnessAt(now)
		switch freshness {
		case FreshnessFresh:
			res.FreshCount++
		case FreshnessExpired:
			res.ExpiredCount++
		case FreshnessRevoked:
			res.RevokedCount++
		case FreshnessNoExpiration:
			res.NoExpirationCount++
		}
		matches = append(matches, LookupMatch{
			Record:    rec,
			Freshness: freshness,
		})
	}

	sort.Slice(matches, func(i, j int) bool {
		if matches[i].Record.SourceID == matches[j].Record.SourceID {
			return matches[i].Record.RecordID < matches[j].Record.RecordID
		}
		return matches[i].Record.SourceID < matches[j].Record.SourceID
	})

	res.Matched = len(matches) > 0
	res.Matches = matches
	res.Conflict = DetectConflicts(matches)
	if res.Conflict != nil {
		res.Message = fmt.Sprintf("matched %d record(s) with conflicting classifications across sources", len(matches))
	} else {
		res.Message = fmt.Sprintf("matched %d record(s) in local KB", len(matches))
	}
	return res, nil
}

// ListSources returns provenance and freshness summaries for all imported local sources.
func (s *Store) ListSources(ctx context.Context) ([]SourceInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	now := s.now()
	srcMap := make(map[string]*SourceInfo)

	srcFiles, err := filepath.Glob(filepath.Join(s.intelDir, "sources", "*.json"))
	if err != nil {
		return nil, fmt.Errorf("list source files: %w", err)
	}
	for _, p := range srcFiles {
		raw, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		var info SourceInfo
		if err := json.Unmarshal(raw, &info); err != nil {
			return nil, fmt.Errorf("decode source %s: %w", p, err)
		}
		srcMap[info.SourceID] = &info
	}

	ids, err := s.listRecordIDsLocked()
	if err != nil {
		return nil, err
	}
	for _, id := range ids {
		rec, err := s.loadRecordLocked(id)
		if err != nil {
			return nil, err
		}
		info, ok := srcMap[rec.SourceID]
		if !ok {
			info = &SourceInfo{
				SourceID:   rec.SourceID,
				SourceName: rec.SourceName,
				TrustState: rec.SourceTrust,
				FeedFormat: rec.FeedFormat,
			}
			srcMap[rec.SourceID] = info
		}
		info.RecordCount++
		switch rec.FreshnessAt(now) {
		case FreshnessFresh:
			info.FreshCount++
		case FreshnessExpired:
			info.ExpiredCount++
		case FreshnessRevoked:
			info.RevokedCount++
		case FreshnessNoExpiration:
			info.NoExpiryCount++
		}
	}

	out := make([]SourceInfo, 0, len(srcMap))
	for _, info := range srcMap {
		out = append(out, *info)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].SourceID < out[j].SourceID
	})
	return out, nil
}

// Status returns overall local KB health, schema version, and record freshness counts.
func (s *Store) Status(ctx context.Context) (*StatusReport, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sources, err := s.ListSources(ctx)
	if err != nil {
		return nil, err
	}

	now := s.now()
	rep := &StatusReport{
		SchemaVersion:    SchemaVersion,
		KBSchemaVersion:  KBSchemaVersion,
		IntelDir:         s.intelDir,
		OfflineMode:      s.sec.OfflineMode,
		AllowOnlineFetch: s.cfg.AllowOnlineFetch,
		TotalSources:     len(sources),
		CheckedAt:        now,
	}
	for _, src := range sources {
		rep.TotalRecords += src.RecordCount
		rep.FreshRecords += src.FreshCount
		rep.ExpiredRecords += src.ExpiredCount
		rep.RevokedRecords += src.RevokedCount
		rep.NoExpiryRecords += src.NoExpiryCount
		if !src.LastImportedAt.IsZero() && (rep.LastImportedAt == nil || src.LastImportedAt.After(*rep.LastImportedAt)) {
			ts := src.LastImportedAt
			rep.LastImportedAt = &ts
		}
	}
	return rep, nil
}

// VerifyIntegrity verifies SHA-256 digests of all persisted local KB records.
func (s *Store) VerifyIntegrity(ctx context.Context) (*IntegrityReport, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	ids, err := s.listRecordIDsLocked()
	if err != nil {
		return nil, err
	}
	rep := &IntegrityReport{
		SchemaVersion: SchemaVersion,
		Verified:      true,
		CheckedAt:     s.now(),
	}
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		rep.RecordsChecked++
		rec, loadErr := s.loadRecordLocked(id)
		if loadErr != nil {
			rep.Verified = false
			rep.Corrupted = append(rep.Corrupted, fmt.Sprintf("%s: %v", id, loadErr))
			continue
		}
		if rec.RecordSHA256 != rec.ComputeDigest() {
			rep.Verified = false
			rep.Corrupted = append(rep.Corrupted, fmt.Sprintf("%s: digest mismatch", id))
		}
	}
	return rep, nil
}

// EnrichObservations enriches Stage 8 normalized observations with local KB context without mutating raw evidence.
func (s *Store) EnrichObservations(
	ctx context.Context,
	execID string,
	caseID string,
	events []correlation.NormalizedEvent,
	evRepo evidence.Repository,
) (*EnrichmentResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	now := s.now()
	res := &EnrichmentResult{
		SchemaVersion: EnrichmentSchemaVersion,
		ExecutionID:   execID,
		CaseID:        caseID,
		CheckedAt:     now,
	}

	derivedFromSet := make(map[string]struct{})
	for _, ev := range events {
		if ev.SourceEvidenceID != "" {
			derivedFromSet[string(ev.SourceEvidenceID)] = struct{}{}
		}
		if res.CaseID == "" && ev.CaseID != "" {
			res.CaseID = string(ev.CaseID)
		}
		if res.ExecutionID == "" && ev.ExecutionID != "" {
			res.ExecutionID = string(ev.ExecutionID)
		}

		candidates := extractEventIndicators(ev)
		for _, cand := range candidates {
			lookup, err := s.Lookup(ctx, cand.indType, cand.value)
			if err != nil {
				continue
			}
			res.ObservationsChecked++
			note := "contextual intelligence only; not proof of compromise"
			if !lookup.Matched {
				res.UnmatchedCount++
				note = "not found in local KB (not proof of benignity)"
			} else {
				res.MatchedCount++
				if lookup.Conflict != nil && lookup.Conflict.HasConflict {
					res.ConflictCount++
				}
			}
			res.Enrichments = append(res.Enrichments, ObservationEnrichment{
				NormalizedID:     ev.NormalizedID,
				CaseID:           string(ev.CaseID),
				ExecutionID:      string(ev.ExecutionID),
				SourceEvidenceID: string(ev.SourceEvidenceID),
				IndicatorType:    lookup.IndicatorType,
				IndicatorValue:   lookup.NormalizedValue,
				Matched:          lookup.Matched,
				Matches:          lookup.Matches,
				Conflict:         lookup.Conflict,
				Note:             note,
			})
		}
	}

	if evRepo != nil && res.CaseID != "" {
		derivedFrom := make([]string, 0, len(derivedFromSet))
		for id := range derivedFromSet {
			derivedFrom = append(derivedFrom, id)
		}
		sort.Strings(derivedFrom)
		var parentID interfaces.EvidenceID
		if len(derivedFrom) > 0 {
			parentID = interfaces.EvidenceID(derivedFrom[0])
		}

		payload, err := json.MarshalIndent(res, "", "  ")
		if err != nil {
			return nil, fmt.Errorf("marshal enrichment result: %w", err)
		}
		acq, err := evRepo.Acquire(ctx, evidence.AcquireRequest{
			CaseID:           interfaces.CaseID(res.CaseID),
			Class:            evidence.ClassDerived,
			Type:             "intel_enrichment",
			OriginalFilename: "intel-enrichment.json",
			AcquiredAt:       now,
			Provenance: evidence.Provenance{
				Source:    "intel_knowledge_base",
				Method:    "stage9_offline_enrichment",
				Actor:     "mantis",
				OriginRef: res.ExecutionID,
			},
			ParentEvidenceID: parentID,
		}, bytes.NewReader(payload))
		if err != nil {
			return nil, fmt.Errorf("persist enrichment evidence: %w", err)
		}
		res.EvidenceID = string(acq.Record.ID)
	}

	return res, nil
}

// EnrichExecution loads Stage 8 normalized events for an execution and enriches them against the local KB.
func (s *Store) EnrichExecution(ctx context.Context, processingDir, execID string, evRepo evidence.Repository) (*EnrichmentResult, error) {
	if strings.TrimSpace(execID) == "" {
		return nil, errors.New("execution_id must not be empty")
	}
	if hasTraversalSegment(execID) || strings.ContainsAny(execID, "/\\") {
		return nil, fmt.Errorf("invalid execution_id %q", execID)
	}
	eventsPath := filepath.Join(filepath.Clean(processingDir), "executions", execID, "normalized-events.json")
	raw, err := os.ReadFile(eventsPath)
	if err != nil {
		return nil, fmt.Errorf("read normalized events for execution %q: %w", execID, err)
	}
	var events []correlation.NormalizedEvent
	if err := json.Unmarshal(raw, &events); err != nil {
		return nil, fmt.Errorf("decode normalized events for execution %q: %w", execID, err)
	}
	return s.EnrichObservations(ctx, execID, "", events, evRepo)
}

type indicatorCandidate struct {
	indType IndicatorType
	value   string
}

func extractEventIndicators(ev correlation.NormalizedEvent) []indicatorCandidate {
	var out []indicatorCandidate
	seen := make(map[string]struct{})
	add := func(t IndicatorType, v string) {
		trimmed := strings.TrimSpace(v)
		if trimmed == "" {
			return
		}
		key := string(t) + "\x00" + trimmed
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, indicatorCandidate{indType: t, value: trimmed})
	}

	if ev.DNSQuery != "" {
		add(IndicatorDomain, ev.DNSQuery)
	}
	if ev.NetworkEndpoint != "" {
		host := ev.NetworkEndpoint
		if h, _, err := net.SplitHostPort(host); err == nil && h != "" {
			host = h
		}
		if ip := net.ParseIP(strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")); ip != nil {
			add(IndicatorIP, ip.String())
		} else {
			add(IndicatorDomain, host)
		}
	}
	if ev.FileRef != "" && sha256Re.MatchString(strings.ToLower(strings.TrimSpace(ev.FileRef))) {
		add(IndicatorSHA256, ev.FileRef)
	}
	if ev.Attributes != nil {
		if sha, ok := ev.Attributes["sha256"]; ok {
			add(IndicatorSHA256, sha)
		}
		if u, ok := ev.Attributes["url"]; ok {
			add(IndicatorURL, u)
		}
		if dom, ok := ev.Attributes["domain"]; ok {
			add(IndicatorDomain, dom)
		}
		if ip, ok := ev.Attributes["ip"]; ok {
			add(IndicatorIP, ip)
		}
	}
	return out
}

func (s *Store) recordPath(recordID string) string {
	return filepath.Join(s.intelDir, "records", recordID+".json")
}

func (s *Store) indexPath(indType IndicatorType, normalizedValue string) string {
	return filepath.Join(s.intelDir, "index", string(indType), IndicatorIndexKey(indType, normalizedValue)+".json")
}

func (s *Store) sourcePath(sourceID string) string {
	h := sha256.Sum256([]byte(sourceID))
	return filepath.Join(s.intelDir, "sources", hex.EncodeToString(h[:12])+".json")
}

func (s *Store) listRecordIDsLocked() ([]string, error) {
	files, err := filepath.Glob(filepath.Join(s.intelDir, "records", "*.json"))
	if err != nil {
		return nil, fmt.Errorf("list intel records: %w", err)
	}
	ids := make([]string, 0, len(files))
	for _, f := range files {
		base := filepath.Base(f)
		ids = append(ids, strings.TrimSuffix(base, ".json"))
	}
	sort.Strings(ids)
	return ids, nil
}

func (s *Store) loadRecordLocked(recordID string) (Record, error) {
	raw, err := os.ReadFile(s.recordPath(recordID))
	if err != nil {
		return Record{}, err
	}
	var rec Record
	if err := json.Unmarshal(raw, &rec); err != nil {
		return Record{}, err
	}
	return rec, nil
}

func readStringSliceJSON(path string) ([]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var out []string
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func containsString(slice []string, target string) bool {
	for _, item := range slice {
		if item == target {
			return true
		}
	}
	return false
}

func writeJSONAtomic(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return writeBytesAtomic(path, data)
}

func writeBytesAtomic(path string, data []byte) error {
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
	if err := tmp.Chmod(0o640); err != nil {
		tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

func newImportID(now time.Time) string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("imp-%s-%s", now.UTC().Format("20060102T150405Z"), hex.EncodeToString(b[:]))
}
