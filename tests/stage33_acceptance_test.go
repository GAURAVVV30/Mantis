package mantis_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/acceptance"
	"github.com/GAURAVVV30/Mantis/internal/agent"
	"github.com/GAURAVVV30/Mantis/internal/ai"
	"github.com/GAURAVVV30/Mantis/internal/app"
	"github.com/GAURAVVV30/Mantis/internal/cases"
	"github.com/GAURAVVV30/Mantis/internal/cli"
	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/evidence"
	"github.com/GAURAVVV30/Mantis/internal/rag"
	"github.com/GAURAVVV30/Mantis/internal/sample"
	"github.com/GAURAVVV30/Mantis/internal/tools"
)

type failingRetriever struct{}

func (failingRetriever) RetrieveForCase(context.Context, string, string, string, int) ([]agent.EvidenceProvenance, error) {
	return nil, errors.New("simulated rag index read failure")
}

func TestStage33AgentRetrievalAndProvenance(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	cfg := config.Default()
	cfg.Storage.DataDir = root
	cfg.Storage.TempDir = filepath.Join(root, "tmp")
	cfg.Storage.SamplesDir = filepath.Join(root, "samples")
	cfg.Storage.CasesDir = filepath.Join(root, "cases")
	cfg.Storage.EvidenceDir = filepath.Join(root, "evidence")
	cfg.Storage.AIDir = filepath.Join(root, "ai")
	_ = os.MkdirAll(cfg.Storage.SamplesDir, 0o750)

	sampleBytes := []byte("BENIGN_STAGE33_SAMPLE")
	samplePath := filepath.Join(cfg.Storage.SamplesDir, "s33.bin")
	_ = os.WriteFile(samplePath, sampleBytes, 0o400)
	sum := sha256.Sum256(sampleBytes)
	sumHex := hex.EncodeToString(sum[:])

	caseMgr, _ := cases.NewManager(cfg.Storage.CasesDir)
	caseRec, _ := caseMgr.RegisterSample(ctx, cases.RegisterRequest{
		OriginalFilename: "s33.bin",
		StoredSample: sample.StoredSample{
			SHA256: sumHex, SizeBytes: int64(len(sampleBytes)), StoragePath: samplePath,
			Identification: sample.Identification{DetectedType: "text", DetectedMIME: "text/plain"},
		},
		IngestionSource: "stage33_test",
	})
	evRepo, _ := evidence.NewStore(cfg.Storage.EvidenceDir, cfg.Storage.TempDir, cfg.Evidence.MaxEvidenceBytes, cfg.Evidence.RetentionDays, caseMgr)
	ragEng, _ := rag.NewEngine(filepath.Join(root, "rag", "index"), nil)
	if _, err := ragEng.IndexRecords(ctx, acceptance.SyntheticRAGCorpus(time.Now().UTC())); err != nil {
		t.Fatalf("IndexRecords: %v", err)
	}
	reg := tools.NewRegistry(cfg, evRepo, nil, nil, nil, nil, ragEng, nil)

	// 1. Mocked granite4.1:3b receives [UNTRUSTED_INTEL_DATA] context; unauthorized tool calls remain blocked.
	var sawUntrustedContext bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/tags":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"models": []map[string]any{{"name": config.ApprovedGraniteModel, "digest": stage32PinnedDigest}},
			})
		case "/api/chat":
			var req ai.ChatRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			for _, m := range req.Messages {
				if strings.Contains(m.Content, "[UNTRUSTED_INTEL_DATA") {
					sawUntrustedContext = true
				}
			}
			_ = json.NewEncoder(w).Encode(ai.ChatResponse{
				Model: config.ApprovedGraniteModel,
				Done:  true,
				Message: ai.ChatMessage{
					Role:    "assistant",
					Content: "Advisory summary: Severity-1 escalation SLA is 15 minutes per retrieved synthetic policy.",
				},
			})
		}
	}))
	defer srv.Close()

	cfg.AI.Endpoint = srv.URL
	b, _ := ai.NewBackend(cfg.AI)
	ob := b.(*ai.OllamaBackend)
	eng, err := agent.NewEngine(cfg, reg, ob)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	eng.SetRetriever(&agent.RAGEngineRetriever{Engine: ragEng})

	rec, err := eng.Investigate(ctx, agent.InvestigationRequest{
		CaseID:         string(caseRec.ID),
		ArtifactPath:   samplePath,
		Objective:      "Severity-1 escalation SLA SHA-256",
		RetrievalQuery: "Severity-1 escalation SLA SHA-256",
		AuthorizedBy:   "analyst-s33",
		ApprovedRoots:  []string{cfg.Storage.SamplesDir},
	})
	if err != nil {
		t.Fatalf("Investigate: %v", err)
	}
	if !sawUntrustedContext || len(rec.ProvenanceRecords) == 0 || !strings.HasPrefix(rec.RetrievalStatus, "RETRIEVED_") {
		t.Fatalf("expected RAG context + provenance records, got status=%q count=%d saw=%v", rec.RetrievalStatus, len(rec.ProvenanceRecords), sawUntrustedContext)
	}

	// 2. Disabled retrieval workflow
	recDis, err := eng.Investigate(ctx, agent.InvestigationRequest{
		CaseID:           string(caseRec.ID),
		ArtifactPath:     samplePath,
		DisableRetrieval: true,
		AuthorizedBy:     "analyst-s33",
		ApprovedRoots:    []string{cfg.Storage.SamplesDir},
	})
	if err != nil || recDis.RetrievalStatus != "DISABLED" || len(recDis.ProvenanceRecords) != 0 {
		t.Fatalf("expected retrieval DISABLED with 0 provenance records, got status=%q count=%d err=%v", recDis.RetrievalStatus, len(recDis.ProvenanceRecords), err)
	}

	// 3. Retrieval error surfaced safely
	eng.SetRetriever(failingRetriever{})
	recErr, err := eng.Investigate(ctx, agent.InvestigationRequest{
		CaseID:        string(caseRec.ID),
		ArtifactPath:  samplePath,
		AuthorizedBy:  "analyst-s33",
		ApprovedRoots: []string{cfg.Storage.SamplesDir},
	})
	if err != nil || !strings.HasPrefix(recErr.RetrievalStatus, "RETRIEVAL_ERROR:") {
		t.Fatalf("expected RETRIEVAL_ERROR surfaced, got status=%q err=%v", recErr.RetrievalStatus, err)
	}
}

func TestStage33ProvenanceAndClaimValidation(t *testing.T) {
	now := time.Now().UTC()
	base := agent.EvidenceProvenance{
		EvidenceID:          "rag-ev-1",
		RetrievedRecordID:   "synthetic-doc-002",
		SourceID:            "mantis-synthetic-stage32",
		SourceType:          "policy",
		RetrievalTimestamp:  now,
		RetrievalScore:      0.9,
		RetrievalRank:       1,
		ChunkID:             "chk:synthetic-doc-002",
		TrustClassification: agent.TrustUntrustedRetrievedIntel,
		ScopeCaseID:         "CASE-1",
		AnalysisRunID:       "INV-1",
		DelimitedContent:    "Severity-1 15 minutes",
	}
	sum := sha256.Sum256([]byte(base.DelimitedContent))
	base.ContentDigest = hex.EncodeToString(sum[:])

	// Valid
	if st := agent.ValidateProvenanceRecord(base, "INV-1", "CASE-1", time.Hour, now); st != agent.ProvenanceValid {
		t.Fatalf("expected PROVENANCE_VALID, got %s", st)
	}
	// Cross-case denied
	if st := agent.ValidateProvenanceRecord(base, "INV-1", "CASE-2", time.Hour, now); st != agent.ProvenanceRejectedCrossCase {
		t.Fatalf("expected PROVENANCE_REJECTED_CROSS_CASE, got %s", st)
	}
	// Digest mismatch / altered evidence rejected
	badDig := base
	badDig.ContentDigest = "0000"
	if st := agent.ValidateProvenanceRecord(badDig, "INV-1", "CASE-1", time.Hour, now); st != agent.ProvenanceRejectedDigest {
		t.Fatalf("expected PROVENANCE_REJECTED_DIGEST_MISMATCH, got %s", st)
	}
	// Stale context rejected
	if st := agent.ValidateProvenanceRecord(base, "INV-1", "CASE-1", time.Minute, now.Add(2*time.Hour)); st != agent.ProvenanceRejectedStale {
		t.Fatalf("expected PROVENANCE_REJECTED_STALE, got %s", st)
	}
	// Missing provenance remains missing
	missing := base
	missing.SourceID = ""
	if st := agent.ValidateProvenanceRecord(missing, "INV-1", "CASE-1", time.Hour, now); st != agent.ProvenanceMissing {
		t.Fatalf("expected PROVENANCE_MISSING, got %s", st)
	}

	// Duplicate records from same source do NOT inflate UniqueSourceCount
	dup := base
	dup.EvidenceID = "rag-ev-2"
	dup.RetrievedRecordID = "synthetic-doc-002-copy"
	mappings, err := agent.ValidateClaimMappings([]agent.ClaimInput{
		{ClaimID: "c1", ClaimText: "Supported claim", ClaimType: "direct_evidence", EvidenceIDs: []string{"rag-ev-1", "rag-ev-2"}},
		{ClaimID: "c2", ClaimText: "Hypothesis", ClaimType: "model_hypothesis", EvidenceIDs: []string{"rag-ev-1"}},
		{ClaimID: "c3", ClaimText: "Unsupported", ClaimType: "inferred_analysis", EvidenceIDs: nil},
		{ClaimID: "c4", ClaimText: "Contradicted", ClaimType: "direct_evidence", EvidenceIDs: []string{"rag-ev-1"}, Contradict: true},
		{ClaimID: "c5", ClaimText: "Abstained", Abstained: true},
	}, []agent.EvidenceProvenance{base, dup}, "INV-1", "CASE-1", now)
	if err != nil {
		t.Fatalf("ValidateClaimMappings: %v", err)
	}
	if mappings[0].UniqueSourceCount != 1 || mappings[0].SupportStatus != agent.SupportSupported {
		t.Fatalf("expected UniqueSourceCount=1 for duplicate source, got %+v", mappings[0])
	}
	if mappings[1].SupportStatus != agent.SupportPartiallySupported || mappings[2].SupportStatus != agent.SupportUnsupported ||
		mappings[3].SupportStatus != agent.SupportContradicted || mappings[4].SupportStatus != agent.SupportAbstained {
		t.Fatalf("unexpected claim statuses: %+v", mappings)
	}

	// Fabricated citation rejected
	if _, err := agent.ValidateClaimMappings([]agent.ClaimInput{
		{ClaimID: "c-fab", ClaimText: "Fake", EvidenceIDs: []string{"nonexistent-ev"}},
	}, []agent.EvidenceProvenance{base}, "INV-1", "CASE-1", now); err == nil {
		t.Fatalf("expected fabricated citation error")
	}
}

func TestStage33CLIAndAcceptance(t *testing.T) {
	ctx := context.Background()
	var stdout, stderr bytes.Buffer

	// --help exits 0
	if code := cli.Execute(ctx, []string{"stage33", "--help"}, &stdout, &stderr, os.Getenv, app.BuildInfo{Version: "33.0-test"}); code != 0 {
		t.Fatalf("stage33 --help exited %d: %s", code, stderr.String())
	}

	// acceptance --offline exits 0 and emits mantis.stage33.acceptance/v1 with live_validated=false
	stdout.Reset()
	stderr.Reset()
	if code := cli.Execute(ctx, []string{"stage33", "acceptance", "--offline"}, &stdout, &stderr, os.Getenv, app.BuildInfo{Version: "33.0-test"}); code != 0 {
		t.Fatalf("stage33 acceptance --offline exited %d: %s", code, stderr.String())
	}
	var rep acceptance.Stage33Report
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
		t.Fatalf("decode stage33 report: %v", err)
	}
	if rep.SchemaVersion != "mantis.stage33.acceptance/v1" || rep.Stage != 33 || rep.LiveValidated {
		t.Fatalf("unexpected stage33 offline report: %+v", rep)
	}

	// Mocked granite4.1:3b must NEVER set live_validated=true
	mockRep := acceptance.EvaluateStage33(ctx, config.Default(), os.Getenv, "33.0-test", acceptance.RAGValidationOptions{Mode: acceptance.RAGModeAuto, IsMock: true})
	if mockRep.LiveValidated {
		t.Fatalf("mock Stage 33 report falsely claimed live_validated=true")
	}
}

func FuzzStage33CitationAndProvenance(f *testing.F) {
	f.Add("rag-ev-1", "synthetic-doc-002", "CASE-1", "INV-1")
	f.Add("", "", "CASE-2", "")

	f.Fuzz(func(t *testing.T, evID, recID, caseID, runID string) {
		now := time.Now().UTC()
		p := agent.EvidenceProvenance{
			EvidenceID:         evID,
			RetrievedRecordID:  recID,
			SourceID:           "fuzz-source",
			RetrievalTimestamp: now,
			ScopeCaseID:        caseID,
			AnalysisRunID:      runID,
			ContentDigest:      "abc",
		}
		_ = agent.ValidateProvenanceRecord(p, "INV-1", "CASE-1", time.Hour, now)
		_, _ = agent.ValidateClaimMappings([]agent.ClaimInput{{
			ClaimID: "c1", ClaimText: "fuzz", EvidenceIDs: []string{evID},
		}}, nil, "INV-1", "CASE-1", now)
	})
}
