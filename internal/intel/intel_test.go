package intel

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/correlation"
	"github.com/GAURAVVV30/Mantis/internal/ingest"
	"github.com/GAURAVVV30/Mantis/internal/interfaces"
	"github.com/GAURAVVV30/Mantis/internal/logger"
)

func testConfig(t *testing.T) config.Config {
	t.Helper()
	tmp := t.TempDir()
	cfg := config.Default()
	cfg.Storage.DataDir = tmp
	cfg.Storage.IntelDir = filepath.Join(tmp, "intel")
	cfg.Storage.SamplesDir = filepath.Join(tmp, "samples")
	cfg.Storage.CasesDir = filepath.Join(tmp, "cases")
	cfg.Storage.EvidenceDir = filepath.Join(tmp, "evidence")
	cfg.Storage.TempDir = filepath.Join(tmp, "tmp")
	cfg.Storage.ProcessingDir = filepath.Join(tmp, "processing")
	return cfg
}

func TestNormalizeIndicator(t *testing.T) {
	cases := []struct {
		name     string
		inType   IndicatorType
		raw      string
		wantType IndicatorType
		wantVal  string
		wantErr  bool
	}{
		{
			name:     "sha256 uppercase",
			raw:      "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
			wantType: IndicatorSHA256,
			wantVal:  "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		},
		{
			name:     "domain trailing dot and uppercase",
			raw:      "C2.Example.COM.",
			wantType: IndicatorDomain,
			wantVal:  "c2.example.com",
		},
		{
			name:     "ipv4",
			raw:      "192.0.2.55",
			wantType: IndicatorIP,
			wantVal:  "192.0.2.55",
		},
		{
			name:     "ipv6 bracketed",
			raw:      "[2001:0db8::1]",
			wantType: IndicatorIP,
			wantVal:  "2001:db8::1",
		},
		{
			name:     "url default port stripped",
			raw:      "HTTPS://Malicious.Example.com:443/stage2?a=1",
			wantType: IndicatorURL,
			wantVal:  "https://malicious.example.com/stage2?a=1",
		},
		{
			name:    "reject empty",
			raw:     "   ",
			wantErr: true,
		},
		{
			name:    "reject ftp url",
			inType:  IndicatorURL,
			raw:     "ftp://example.com/file",
			wantErr: true,
		},
		{
			name:    "reject url userinfo",
			inType:  IndicatorURL,
			raw:     "http://user:pass@example.com/a",
			wantErr: true,
		},
		{
			name:    "reject invalid sha256",
			inType:  IndicatorSHA256,
			raw:     "not-a-hash",
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotType, gotVal, err := NormalizeIndicator(tc.inType, tc.raw)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil (%s, %s)", gotType, gotVal)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if gotType != tc.wantType || gotVal != tc.wantVal {
				t.Fatalf("got (%s, %q), want (%s, %q)", gotType, gotVal, tc.wantType, tc.wantVal)
			}
		})
	}
}

func TestImportMantisJSONAndSTIX21WithDeduplicationAndConflicts(t *testing.T) {
	ctx := context.Background()
	cfg := testConfig(t)
	store, err := NewStore(cfg)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	fixedNow := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return fixedNow }

	// 1. Import MANTIS-native JSON with 1 valid fresh, 1 expired, 1 revoked, 1 malformed
	mantisFeed := filepath.Join(t.TempDir(), "feed-a.json")
	feedJSON := `{
  "schema_version": "mantis.stage9.feed/v1",
  "source_id": "src-alpha",
  "source_name": "Alpha Local Feed",
  "trust_state": "verified",
  "published_at": "2026-05-01T00:00:00Z",
  "records": [
    {
      "type": "domain",
      "value": "C2.BadDomain.TEST.",
      "classification": "malicious",
      "confidence": 90,
      "tags": ["c2", "apt"],
      "valid_until": "2026-06-01T00:00:00Z"
    },
    {
      "type": "ip",
      "value": "198.51.100.10",
      "classification": "suspicious",
      "confidence": 60,
      "valid_until": "2026-04-01T00:00:00Z"
    },
    {
      "type": "sha256",
      "value": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      "classification": "malicious",
      "confidence": 85,
      "revoked": true
    },
    {
      "type": "domain",
      "value": "invalid domain with spaces",
      "classification": "malicious"
    }
  ]
}`
	if err := os.WriteFile(mantisFeed, []byte(feedJSON), 0o600); err != nil {
		t.Fatalf("write feed: %v", err)
	}

	rep1, err := store.ImportFile(ctx, mantisFeed, "auto")
	if err != nil {
		t.Fatalf("ImportFile mantis: %v", err)
	}
	if rep1.Accepted != 3 || rep1.Rejected != 1 || rep1.Deduplicated != 0 {
		t.Fatalf("unexpected import report: %+v", rep1)
	}

	// Re-import same file -> deduplicated
	repDup, err := store.ImportFile(ctx, mantisFeed, FormatMantisJSON)
	if err != nil {
		t.Fatalf("ImportFile duplicate: %v", err)
	}
	if repDup.Accepted != 0 || repDup.Deduplicated != 3 {
		t.Fatalf("expected 3 deduplicated, got %+v", repDup)
	}

	// 2. Import STIX 2.1 bundle with conflicting classification for c2.baddomain.test
	stixFeed := filepath.Join(t.TempDir(), "stix-beta.json")
	stixJSON := `{
  "type": "bundle",
  "id": "bundle--beta-001",
  "objects": [
    {
      "type": "identity",
      "id": "identity--beta",
      "name": "Beta Research"
    },
    {
      "type": "indicator",
      "id": "indicator--1",
      "pattern_type": "stix",
      "pattern": "[domain-name:value = 'c2.baddomain.test']",
      "indicator_types": ["benign_allowlist"],
      "confidence": 75,
      "created_by_ref": "identity--beta",
      "valid_from": "2026-04-15T00:00:00Z"
    },
    {
      "type": "indicator",
      "id": "indicator--2",
      "pattern_type": "yara",
      "pattern": "rule x { condition: true }"
    }
  ]
}`
	if err := os.WriteFile(stixFeed, []byte(stixJSON), 0o600); err != nil {
		t.Fatalf("write stix: %v", err)
	}
	rep2, err := store.ImportFile(ctx, stixFeed, "auto")
	if err != nil {
		t.Fatalf("ImportFile stix: %v", err)
	}
	if rep2.Format != FormatSTIX21 || rep2.Accepted != 1 || rep2.Rejected != 1 {
		t.Fatalf("unexpected stix report: %+v", rep2)
	}

	// Lookup conflicting domain -> both records preserved and conflict surfaced
	lookup, err := store.Lookup(ctx, "", "c2.baddomain.test")
	if err != nil {
		t.Fatalf("Lookup domain: %v", err)
	}
	if !lookup.Matched || len(lookup.Matches) != 2 {
		t.Fatalf("expected 2 preserved matches, got %+v", lookup)
	}
	if lookup.Conflict == nil || !lookup.Conflict.HasConflict {
		t.Fatalf("expected conflict summary, got nil")
	}
	if lookup.FreshCount != 1 || lookup.NoExpirationCount != 1 {
		t.Fatalf("unexpected freshness counts: %+v", lookup)
	}

	// Lookup expired IP
	ipRes, err := store.Lookup(ctx, IndicatorIP, "198.51.100.10")
	if err != nil {
		t.Fatalf("Lookup ip: %v", err)
	}
	if ipRes.ExpiredCount != 1 {
		t.Fatalf("expected expired_count=1, got %+v", ipRes)
	}

	// Lookup revoked SHA256 via interfaces.ThreatIntelProvider
	var provider interfaces.ThreatIntelProvider = store
	rawJSON, err := provider.LookupIOC(ctx, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
	if err != nil {
		t.Fatalf("LookupIOC: %v", err)
	}
	var decoded LookupResult
	if err := json.Unmarshal([]byte(rawJSON), &decoded); err != nil {
		t.Fatalf("decode LookupIOC JSON: %v", err)
	}
	if decoded.RevokedCount != 1 {
		t.Fatalf("expected revoked_count=1, got %+v", decoded)
	}

	// Missing match semantics
	miss, err := store.Lookup(ctx, IndicatorDomain, "unseen.example.org")
	if err != nil {
		t.Fatalf("Lookup missing: %v", err)
	}
	if miss.Matched || !strings.Contains(miss.Message, "not found in local KB") {
		t.Fatalf("unexpected missing match response: %+v", miss)
	}

	// VerifyIntegrity passes, then detects tampering
	ver, err := store.VerifyIntegrity(ctx)
	if err != nil || !ver.Verified || ver.RecordsChecked != 4 {
		t.Fatalf("VerifyIntegrity failed: %+v, err=%v", ver, err)
	}
	recFiles, _ := filepath.Glob(filepath.Join(cfg.Storage.IntelDir, "records", "*.json"))
	if len(recFiles) == 0 {
		t.Fatalf("expected record files")
	}
	_ = os.WriteFile(recFiles[0], []byte(`{"record_id":"tampered"}`), 0o600)
	verAfter, err := store.VerifyIntegrity(ctx)
	if err != nil {
		t.Fatalf("VerifyIntegrity after tamper: %v", err)
	}
	if verAfter.Verified || len(verAfter.Corrupted) != 1 {
		t.Fatalf("expected tamper detection, got %+v", verAfter)
	}
}

func TestSecurityBoundsAndSchemaMigration(t *testing.T) {
	ctx := context.Background()
	cfg := testConfig(t)
	cfg.Intel.MaxImportBytes = 256
	cfg.Intel.MaxRecordsPerImport = 2
	cfg.Intel.RequireVerifiedSources = true

	store, err := NewStore(cfg)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	// Path traversal rejected
	if _, err := store.ImportFile(ctx, "../escape.json", "auto"); err == nil {
		t.Fatalf("expected traversal error")
	}

	// Symlink rejected
	realFile := filepath.Join(t.TempDir(), "real.json")
	_ = os.WriteFile(realFile, []byte(`{}`), 0o600)
	symFile := filepath.Join(t.TempDir(), "sym.json")
	if err := os.Symlink(realFile, symFile); err == nil {
		if _, err := store.ImportFile(ctx, symFile, "auto"); err == nil {
			t.Fatalf("expected symlink rejection")
		}
	}

	// Oversized file rejected
	bigFile := filepath.Join(t.TempDir(), "big.json")
	_ = os.WriteFile(bigFile, []byte(strings.Repeat("a", 512)), 0o600)
	if _, err := store.ImportFile(ctx, bigFile, "auto"); err == nil {
		t.Fatalf("expected oversized file rejection")
	}

	// Unverified source rejected when RequireVerifiedSources=true
	unverifiedFile := filepath.Join(t.TempDir(), "unverified.json")
	_ = os.WriteFile(unverifiedFile, []byte(`{"schema_version":"mantis.stage9.feed/v1","source_id":"u1","trust_state":"unverified","records":[]}`), 0o600)
	if _, err := store.ImportFile(ctx, unverifiedFile, "auto"); err == nil {
		t.Fatalf("expected unverified source rejection")
	}

	// Schema migration from v0 -> v1, and rejection of v99
	schemaPath := filepath.Join(cfg.Storage.IntelDir, "schema.json")
	_ = os.WriteFile(schemaPath, []byte(`{"schema_version":0}`), 0o600)
	if _, err := NewStore(cfg); err != nil {
		t.Fatalf("expected migration from v0 to succeed: %v", err)
	}
	_ = os.WriteFile(schemaPath, []byte(`{"schema_version":99}`), 0o600)
	if _, err := NewStore(cfg); err == nil {
		t.Fatalf("expected error for newer schema version 99")
	}
}

func TestEnrichObservationsWithEvidenceStore(t *testing.T) {
	ctx := context.Background()
	cfg := testConfig(t)
	store, err := NewStore(cfg)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	feedFile := filepath.Join(t.TempDir(), "feed.json")
	_ = os.WriteFile(feedFile, []byte(`{
  "schema_version": "mantis.stage9.feed/v1",
  "source_id": "local-test",
  "trust_state": "verified",
  "records": [
    {"type":"domain","value":"evil.test","classification":"malicious","confidence":95}
  ]
}`), 0o600)
	if _, err := store.ImportFile(ctx, feedFile, "auto"); err != nil {
		t.Fatalf("ImportFile: %v", err)
	}

	log, _ := logger.New(cfg.Logging, os.Stdout)
	ingSvc, err := ingest.NewService(cfg, log)
	if err != nil {
		t.Fatalf("ingest.NewService: %v", err)
	}
	samplePath := filepath.Join(t.TempDir(), "sample.bin")
	_ = os.WriteFile(samplePath, []byte("\x7fELF-stage9-test"), 0o600)
	ingRes, err := ingSvc.IngestFile(ctx, samplePath)
	if err != nil {
		t.Fatalf("IngestFile: %v", err)
	}
	evRepo := ingSvc.Evidence()

	events := []correlation.NormalizedEvent{
		{
			NormalizedID: "norm-1",
			CaseID:       ingRes.Case.ID,
			ExecutionID:  "exec-1",
			DNSQuery:     "evil.test",
		},
		{
			NormalizedID:    "norm-2",
			CaseID:          ingRes.Case.ID,
			ExecutionID:     "exec-1",
			NetworkEndpoint: "192.0.2.99:443",
		},
	}

	res, err := store.EnrichObservations(ctx, "exec-1", string(ingRes.Case.ID), events, evRepo)
	if err != nil {
		t.Fatalf("EnrichObservations: %v", err)
	}
	if res.ObservationsChecked != 2 || res.MatchedCount != 1 || res.UnmatchedCount != 1 || res.EvidenceID == "" {
		t.Fatalf("unexpected enrichment result: %+v", res)
	}
	if err := evRepo.Verify(ctx, interfaces.EvidenceID(res.EvidenceID)); err != nil {
		t.Fatalf("evidence Verify failed: %v", err)
	}
}
