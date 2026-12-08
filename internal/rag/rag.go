package rag

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/GAURAVVV30/Mantis/internal/intelacq"
)

const (
	embedDim      = 128
	MaxChunkBytes = 64 * 1024
)

// EmbeddingProvider generates dense vector embeddings locally without cloud calls.
type EmbeddingProvider interface {
	Name() string
	Embed(ctx context.Context, text string) ([]float32, error)
}

// LocalHashEmbedder provides deterministic offline 128-dim L2-normalized trigram+token embeddings.
type LocalHashEmbedder struct{}

func (e *LocalHashEmbedder) Name() string { return "local-hash-trigram-128" }

func (e *LocalHashEmbedder) Embed(ctx context.Context, text string) ([]float32, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	vec := make([]float32, embedDim)
	norm := strings.ToLower(strings.TrimSpace(text))
	if norm == "" {
		return vec, nil
	}
	for _, tok := range strings.Fields(norm) {
		addFeature(vec, "tok:"+tok, 2.0)
		for i := 0; i+3 <= len(tok); i++ {
			addFeature(vec, "tri:"+tok[i:i+3], 1.0)
		}
	}
	var sumSq float64
	for _, v := range vec {
		sumSq += float64(v) * float64(v)
	}
	if sumSq > 0 {
		inv := float32(1.0 / math.Sqrt(sumSq))
		for i := range vec {
			vec[i] *= inv
		}
	}
	return vec, nil
}

func addFeature(vec []float32, feat string, weight float32) {
	h := sha256.Sum256([]byte(feat))
	idx := binary.LittleEndian.Uint32(h[:4]) % embedDim
	sign := float32(1.0)
	if h[4]&1 == 1 {
		sign = -1.0
	}
	vec[idx] += sign * weight
}

// Chunk represents an indexed, provenance-linked RAG chunk.
type Chunk struct {
	ChunkID    string                      `json:"chunk_id"`
	RecordID   string                      `json:"record_id"`
	RecordType string                      `json:"record_type"`
	SourceName intelacq.SourceID           `json:"source_name"`
	Title      string                      `json:"title"`
	Text       string                      `json:"text"`
	ExactKeys  []string                    `json:"exact_keys,omitempty"`
	Family     string                      `json:"family,omitempty"`
	Vector     []float32                   `json:"vector"`
	Provenance intelacq.ProvenanceMetadata `json:"provenance"`
}

// SearchOptions controls hybrid retrieval filtering.
type SearchOptions struct {
	TopK           int               `json:"top_k"`
	SourceFilter   intelacq.SourceID `json:"source_filter,omitempty"`
	ExcludeRevoked bool              `json:"exclude_revoked"`
	ExcludeExpired bool              `json:"exclude_expired"`
}

// SearchHit represents one grounded RAG retrieval result with citation and match mode.
type SearchHit struct {
	ChunkID       string  `json:"chunk_id"`
	RecordID      string  `json:"record_id"`
	SourceName    string  `json:"source_name"`
	RecordType    string  `json:"record_type"`
	Title         string  `json:"title"`
	DelimitedText string  `json:"delimited_text"` // Wrapped in untrusted-intel delimiters for Granite
	MatchMode     string  `json:"match_mode"`     // exact, hybrid_vector, lexical
	Score         float64 `json:"score"`
	Citation      string  `json:"citation"`
}

// Engine is the Stage 24 local-first Hybrid RAG engine (Exact + Vector + Lexical RRF).
type Engine struct {
	mu       sync.RWMutex
	indexDir string
	embedder EmbeddingProvider
	chunks   map[string]Chunk
	exactIdx map[string][]string // normalized exact_key -> []chunk_id
}

// NewEngine initializes the local Hybrid RAG engine and loads any persisted index.
func NewEngine(indexDir string, embedder EmbeddingProvider) (*Engine, error) {
	clean := filepath.Clean(indexDir)
	if err := os.MkdirAll(clean, 0o750); err != nil {
		return nil, fmt.Errorf("create rag index dir: %w", err)
	}
	if embedder == nil {
		embedder = &LocalHashEmbedder{}
	}
	e := &Engine{
		indexDir: clean,
		embedder: embedder,
		chunks:   make(map[string]Chunk),
		exactIdx: make(map[string][]string),
	}
	_ = e.loadIndex()
	return e, nil
}

// IndexRecords performs source-aware chunking, embedding, exact-key indexing, and atomic persistence.
func (e *Engine) IndexRecords(ctx context.Context, recs []intelacq.NormalizedKnowledgeRecord) (int, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	added := 0
	for _, r := range recs {
		if err := ctx.Err(); err != nil {
			return added, err
		}
		if strings.TrimSpace(r.RecordID) == "" {
			return added, fmt.Errorf("malformed knowledge record: empty record_id")
		}
		if !utf8.ValidString(r.RecordID) || !utf8.ValidString(r.Title) || !utf8.ValidString(r.Description) {
			return added, fmt.Errorf("malformed knowledge record %q: invalid UTF-8", r.RecordID)
		}
		if strings.TrimSpace(r.Title) == "" && strings.TrimSpace(r.Description) == "" {
			return added, fmt.Errorf("malformed knowledge record %q: empty title and description", r.RecordID)
		}
		chunkID := "chk:" + r.RecordID
		if _, exists := e.chunks[chunkID]; exists {
			continue
		}
		body := strings.TrimSpace(fmt.Sprintf("%s\n%s\nfamily:%s tags:%s", r.Title, r.Description, r.Family, strings.Join(r.Tags, ",")))
		if len(body) > MaxChunkBytes {
			return added, fmt.Errorf("oversized knowledge record %q: %d bytes exceeds %d", r.RecordID, len(body), MaxChunkBytes)
		}
		vec, err := e.embedder.Embed(ctx, body)
		if err != nil {
			return added, err
		}
		ch := Chunk{
			ChunkID:    chunkID,
			RecordID:   r.RecordID,
			RecordType: r.RecordType,
			SourceName: r.Provenance.SourceName,
			Title:      r.Title,
			Text:       body,
			ExactKeys:  r.ExactKeys,
			Family:     r.Family,
			Vector:     vec,
			Provenance: r.Provenance,
		}
		e.chunks[chunkID] = ch
		for _, k := range r.ExactKeys {
			nk := strings.ToLower(strings.TrimSpace(k))
			if nk != "" {
				e.exactIdx[nk] = append(e.exactIdx[nk], chunkID)
			}
		}
		added++
	}
	if added > 0 {
		if err := e.saveIndexLocked(); err != nil {
			return added, err
		}
	}
	return added, nil
}

// Search implements tools.KnowledgeSearcher for Granite tool calling.
func (e *Engine) Search(ctx context.Context, query string, topK int) (map[string]any, error) {
	hits, err := e.HybridSearch(ctx, query, SearchOptions{
		TopK:           topK,
		ExcludeRevoked: true,
		ExcludeExpired: true,
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"query":     query,
		"hit_count": len(hits),
		"hits":      hits,
	}, nil
}

// HybridSearch combines O(1) exact hash/IOC/ATT&CK lookup with cosine vector & lexical RRF ranking.
func (e *Engine) HybridSearch(ctx context.Context, query string, opts SearchOptions) ([]SearchHit, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if opts.TopK <= 0 {
		opts.TopK = 6
	}
	qTrim := strings.TrimSpace(query)
	if qTrim == "" {
		return nil, nil
	}
	qVec, err := e.embedder.Embed(ctx, qTrim)
	if err != nil {
		return nil, err
	}
	qLow := strings.ToLower(qTrim)
	qTokens := strings.Fields(qLow)
	now := time.Now().UTC()

	e.mu.RLock()
	defer e.mu.RUnlock()

	scores := map[string]float64{}
	modes := map[string]string{}

	// 1. Exact lookup on normalized keys
	for _, tok := range append([]string{qLow}, qTokens...) {
		if cids, ok := e.exactIdx[tok]; ok {
			for _, cid := range cids {
				ch := e.chunks[cid]
				if !e.passesFilter(ch, opts, now) {
					continue
				}
				scores[cid] += 10.0 // Exact match priority
				modes[cid] = "exact"
			}
		}
	}

	// 2. Vector cosine + lexical overlap scoring
	type scored struct {
		id  string
		sim float64
		lex float64
	}
	var vecList, lexList []scored
	for cid, ch := range e.chunks {
		if !e.passesFilter(ch, opts, now) {
			continue
		}
		sim := cosineSim(qVec, ch.Vector)
		lex := lexicalScore(qTokens, ch.Text)
		if sim > 0.05 {
			vecList = append(vecList, scored{id: cid, sim: sim})
		}
		if lex > 0 {
			lexList = append(lexList, scored{id: cid, lex: lex})
		}
	}
	sort.Slice(vecList, func(i, j int) bool { return vecList[i].sim > vecList[j].sim })
	sort.Slice(lexList, func(i, j int) bool { return lexList[i].lex > lexList[j].lex })

	// Reciprocal Rank Fusion (RRF, k=60)
	for rank, s := range vecList {
		if rank >= 50 {
			break
		}
		scores[s.id] += 1.0 / float64(60+rank+1)
		if modes[s.id] == "" {
			modes[s.id] = "hybrid_vector"
		}
	}
	for rank, s := range lexList {
		if rank >= 50 {
			break
		}
		scores[s.id] += 1.0 / float64(60+rank+1)
		if modes[s.id] == "" {
			modes[s.id] = "lexical"
		}
	}

	var hits []SearchHit
	for cid, sc := range scores {
		ch := e.chunks[cid]
		hits = append(hits, SearchHit{
			ChunkID:       ch.ChunkID,
			RecordID:      ch.RecordID,
			SourceName:    string(ch.SourceName),
			RecordType:    ch.RecordType,
			Title:         ch.Title,
			DelimitedText: DelimitUntrustedChunk(ch.Text, string(ch.SourceName), ch.RecordID),
			MatchMode:     modes[cid],
			Score:         sc,
			Citation:      fmt.Sprintf("[%s:%s]", ch.SourceName, ch.Provenance.SourceObjectID),
		})
	}
	sort.Slice(hits, func(i, j int) bool {
		if hits[i].Score != hits[j].Score {
			return hits[i].Score > hits[j].Score
		}
		return hits[i].ChunkID < hits[j].ChunkID
	})
	if len(hits) > opts.TopK {
		hits = hits[:opts.TopK]
	}
	return hits, nil
}

// DelimitUntrustedChunk isolates retrieved threat intel from system/policy instructions.
func DelimitUntrustedChunk(text, source, recordID string) string {
	clean := strings.ReplaceAll(text, "[/UNTRUSTED_INTEL_DATA]", "")
	return fmt.Sprintf("[UNTRUSTED_INTEL_DATA source=%s id=%s]\n%s\n[/UNTRUSTED_INTEL_DATA]", source, recordID, clean)
}

// Stats returns index counts and embedder metadata.
func (e *Engine) Stats() map[string]any {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return map[string]any{
		"chunk_count":      len(e.chunks),
		"exact_keys_count": len(e.exactIdx),
		"embedder":         e.embedder.Name(),
		"index_dir":        e.indexDir,
	}
}

func (e *Engine) passesFilter(ch Chunk, opts SearchOptions, now time.Time) bool {
	if opts.SourceFilter != "" && ch.SourceName != opts.SourceFilter {
		return false
	}
	if opts.ExcludeRevoked && (ch.Provenance.Revoked || ch.Provenance.Deprecated) {
		return false
	}
	if opts.ExcludeExpired && ch.Provenance.ExpiresAt != nil && ch.Provenance.ExpiresAt.Before(now) {
		return false
	}
	return true
}

func cosineSim(a, b []float32) float64 {
	if len(a) != len(b) || len(a) == 0 {
		return 0
	}
	var dot float64
	for i := range a {
		dot += float64(a[i]) * float64(b[i])
	}
	return dot
}

func lexicalScore(tokens []string, text string) float64 {
	low := strings.ToLower(text)
	hits := 0
	for _, t := range tokens {
		if t != "" && strings.Contains(low, t) {
			hits++
		}
	}
	return float64(hits)
}

func (e *Engine) saveIndexLocked() error {
	list := make([]Chunk, 0, len(e.chunks))
	for _, ch := range e.chunks {
		list = append(list, ch)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ChunkID < list[j].ChunkID })
	b, err := json.Marshal(list)
	if err != nil {
		return err
	}
	path := filepath.Join(e.indexDir, "rag_chunks.json")
	tmp, err := os.CreateTemp(e.indexDir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	_ = tmp.Chmod(0o640)
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return os.Rename(tmpName, path)
}

func (e *Engine) loadIndex() error {
	b, err := os.ReadFile(filepath.Join(e.indexDir, "rag_chunks.json"))
	if err != nil {
		return err
	}
	var list []Chunk
	if err := json.Unmarshal(b, &list); err != nil {
		return err
	}
	for _, ch := range list {
		e.chunks[ch.ChunkID] = ch
		for _, k := range ch.ExactKeys {
			nk := strings.ToLower(strings.TrimSpace(k))
			if nk != "" {
				e.exactIdx[nk] = append(e.exactIdx[nk], ch.ChunkID)
			}
		}
	}
	return nil
}
