package rag

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/intelacq"
)

func TestHybridRAGExactSemanticAndPromptInjectionDelimiting(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()

	mitreBundle := []byte(`{"objects":[
		{"id":"attack-pattern--1","type":"attack-pattern","name":"Process Injection","description":"Adversaries inject code into processes.","external_references":[{"source_name":"mitre-attack","external_id":"T1055"}]},
		{"id":"attack-pattern--revoked","type":"attack-pattern","name":"Old Technique","revoked":true,"external_references":[{"source_name":"mitre-attack","external_id":"T9999"}]}
	]}`)
	mitreRecs, err := intelacq.ParseMITRECTIBundle(mitreBundle, "https://github.com/mitre/cti.git", "v15", now)
	if err != nil || len(mitreRecs) != 2 {
		t.Fatalf("ParseMITRECTIBundle: %v", err)
	}

	mbJSON := []byte(`{"query_status":"ok","data":[{"sha256_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","file_name":"beacon.exe","file_type":"exe","signature":"AgentTesla","tags":["stealer"],"first_seen":"2026-01-01 00:00:00"}]}`)
	mbRecs, err := intelacq.ParseMalwareBazaarJSON(mbJSON, "https://mb-api.abuse.ch/api/v1/", now)
	if err != nil || len(mbRecs) != 1 {
		t.Fatalf("ParseMalwareBazaarJSON: %v", err)
	}

	eng, err := NewEngine(filepath.Join(t.TempDir(), "rag"), nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	added, err := eng.IndexRecords(ctx, append(mitreRecs, mbRecs...))
	if err != nil || added != 3 {
		t.Fatalf("IndexRecords: added=%d err=%v", added, err)
	}

	// Exact SHA-256 lookup
	hits, err := eng.HybridSearch(ctx, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SearchOptions{TopK: 5, ExcludeRevoked: true})
	if err != nil || len(hits) == 0 || hits[0].MatchMode != "exact" {
		t.Fatalf("expected exact hash hit, got %+v err=%v", hits, err)
	}
	if !strings.Contains(hits[0].DelimitedText, "[UNTRUSTED_INTEL_DATA") {
		t.Fatalf("expected prompt-injection delimiter wrapper, got %s", hits[0].DelimitedText)
	}

	// Revoked technique excluded
	revHits, err := eng.HybridSearch(ctx, "T9999", SearchOptions{TopK: 5, ExcludeRevoked: true})
	if err != nil {
		t.Fatalf("HybridSearch revoked: %v", err)
	}
	for _, h := range revHits {
		if strings.Contains(h.Citation, "attack-pattern--revoked") {
			t.Fatal("revoked technique should have been filtered out")
		}
	}
}

func TestRAGEvaluationMetrics(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	recs, cases := DefaultEvalFixture(now)
	eng, err := NewEngine(filepath.Join(t.TempDir(), "rag-eval"), nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	if _, err := eng.IndexRecords(ctx, recs); err != nil {
		t.Fatalf("IndexRecords: %v", err)
	}
	rep, err := Evaluate(ctx, eng, cases, []int{1, 3, 5})
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if len(rep.Metrics) != 3 || rep.Metrics[0].ExactMatchAccuracy != 1.0 || rep.Metrics[0].MRR != 1.0 || rep.Metrics[0].NoAnswerRejectionRate != 1.0 {
		t.Fatalf("unexpected RAG eval metrics: %+v", rep.Metrics)
	}
}

func TestOllamaEmbedderAndComparisonBenchmark(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/embed" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"embeddings": [][]float32{{0.5, 0.5, 0.5, 0.5}},
		})
	}))
	defer srv.Close()

	emb, err := NewOllamaEmbedder(srv.URL, "nomic-embed-text")
	if err != nil {
		t.Fatalf("NewOllamaEmbedder: %v", err)
	}
	eng, err := NewEngine(filepath.Join(t.TempDir(), "rag-ollama"), emb)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	recs, cases := DefaultEvalFixture(time.Now().UTC())
	_, _ = eng.IndexRecords(context.Background(), recs)
	rep, err := Evaluate(context.Background(), eng, cases, []int{1, 3})
	if err != nil || rep.BackendName != "ollama:nomic-embed-text" {
		t.Fatalf("Evaluate ollama embedder: %+v err=%v", rep, err)
	}
}
