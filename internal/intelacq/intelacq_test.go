package intelacq

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestMITRECTIAcquisitionRetryAndDeduplication(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte(`{"objects":[{"id":"attack-pattern--abc","type":"attack-pattern","name":"Command Shell","external_references":[{"source_name":"mitre-attack","external_id":"T1059"}]}]}`))
	}))
	defer srv.Close()

	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	m, recs, err := AcquireMITRECTI(context.Background(), store, srv.URL, "v15", HTTPClientConfig{MaxRetries: 2, Timeout: 5 * time.Second})
	if err != nil || len(recs) != 1 || m.RecordsStored != 1 {
		t.Fatalf("AcquireMITRECTI: m=%+v err=%v", m, err)
	}
	// Re-ingestion deduplicates
	m2, _, err := AcquireMITRECTI(context.Background(), store, srv.URL, "v15", HTTPClientConfig{MaxRetries: 1, Timeout: 5 * time.Second})
	if err != nil || m2.Duplicates != 1 || m2.RecordsStored != 0 {
		t.Fatalf("expected deduplicated re-ingestion, got %+v err=%v", m2, err)
	}
}

func TestAbuseCHMockAuthRateLimitAndSecretRedaction(t *testing.T) {
	const fakeKey = "super-secret-abusech-key-12345"

	// 1. Auth failure (401)
	unauthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Auth-Key") != fakeKey {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer unauthSrv.Close()

	_, err := QueryAbuseCHWithRetry(context.Background(), unauthSrv.URL, fakeKey, map[string]string{"query": "get_recent"}, HTTPClientConfig{MaxRetries: 0})
	if !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("expected ErrAuthFailed, got: %v", err)
	}
	if strings.Contains(err.Error(), fakeKey) {
		t.Fatal("API secret leaked in error")
	}

	// 2. Rate limit recovery + valid MalwareBazaar metadata parse
	var calls atomic.Int32
	mbSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte(`{"query_status":"ok","data":[{"sha256_hash":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","file_name":"sample.exe","file_type":"exe","signature":"Lumma","first_seen":"2026-01-02 10:00:00"}]}`))
	}))
	defer mbSrv.Close()

	raw, err := QueryAbuseCHWithRetry(context.Background(), mbSrv.URL, fakeKey, map[string]string{"query": "get_recent"}, HTTPClientConfig{MaxRetries: 2, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("QueryAbuseCHWithRetry: %v", err)
	}
	recs, err := ParseMalwareBazaarJSON(raw, mbSrv.URL, time.Now().UTC())
	if err != nil || len(recs) != 1 || recs[0].Family != "Lumma" {
		t.Fatalf("ParseMalwareBazaarJSON: %+v err=%v", recs, err)
	}
	if strings.Contains(RedactSecret("err with "+fakeKey, fakeKey), fakeKey) {
		t.Fatal("RedactSecret failed")
	}
}

func TestOptInLiveAbuseCH(t *testing.T) {
	if os.Getenv("MANTIS_LIVE_ABUSECH_TEST") != "1" {
		t.Skip("set MANTIS_LIVE_ABUSECH_TEST=1 with MANTIS_THREATFOX_API_KEY/MANTIS_MALWAREBAZAAR_API_KEY to run live API smoke test")
	}
	key := os.Getenv("MANTIS_THREATFOX_API_KEY")
	if key == "" {
		t.Skip("MANTIS_THREATFOX_API_KEY not set")
	}
	raw, err := QueryAbuseCHWithRetry(context.Background(), ThreatFoxAPIEndpoint, key, map[string]any{"query": "get_iocs", "days": 1}, HTTPClientConfig{MaxRetries: 1, Timeout: 15 * time.Second})
	if err != nil {
		t.Fatalf("live ThreatFox query failed: %v", err)
	}
	recs, err := ParseThreatFoxJSON(raw, ThreatFoxAPIEndpoint, time.Now().UTC())
	if err != nil || len(recs) == 0 {
		t.Fatalf("live ThreatFox parse failed: count=%d err=%v", len(recs), err)
	}
}
