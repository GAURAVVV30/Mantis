package analyst

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/agent"
	"github.com/GAURAVVV30/Mantis/internal/ai"
	"github.com/GAURAVVV30/Mantis/internal/analytics"
	"github.com/GAURAVVV30/Mantis/internal/attack"
	"github.com/GAURAVVV30/Mantis/internal/cases"
	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/correlation"
	"github.com/GAURAVVV30/Mantis/internal/datalake"
	"github.com/GAURAVVV30/Mantis/internal/detonation"
	"github.com/GAURAVVV30/Mantis/internal/evidence"
	"github.com/GAURAVVV30/Mantis/internal/execution"
	"github.com/GAURAVVV30/Mantis/internal/health"
	"github.com/GAURAVVV30/Mantis/internal/intake"
	"github.com/GAURAVVV30/Mantis/internal/intel"
	"github.com/GAURAVVV30/Mantis/internal/intelacq"
	"github.com/GAURAVVV30/Mantis/internal/interfaces"
	"github.com/GAURAVVV30/Mantis/internal/kernelprofile"
	"github.com/GAURAVVV30/Mantis/internal/network"
	"github.com/GAURAVVV30/Mantis/internal/rag"
	"github.com/GAURAVVV30/Mantis/internal/report"
	"github.com/GAURAVVV30/Mantis/internal/risk"
	"github.com/GAURAVVV30/Mantis/internal/sample"
	"github.com/GAURAVVV30/Mantis/internal/sandbox"
	"github.com/GAURAVVV30/Mantis/internal/tools"
)

//go:embed static/*
var staticFS embed.FS

// BuildMetadata carries version metadata displayed in the analyst UI/API.
type BuildMetadata struct {
	Version  string `json:"version"`
	Commit   string `json:"commit"`
	Platform string `json:"platform"`
}

// Server exposes the Stage 13 Analyst REST API and embedded offline Web UI.
type Server struct {
	cfg          config.Config
	build        BuildMetadata
	health       *health.Manager
	caseMgr      *cases.Manager
	evStore      evidence.Repository
	intelStore   *intel.Store
	aiAnalyzer   *ai.Analyzer
	attackStore  *attack.DatasetStore
	attackMapper *attack.Mapper
	riskAssessor *risk.Assessor
	reportGen    *report.Generator
	intakeSvc    *intake.Service
	detCtrl      *detonation.Controller
	kernelCtrl   *kernelprofile.Controller
	lakePipeline *datalake.Pipeline
	analyticsSvc *analytics.Service
	acqStore     *intelacq.Store
	ragEng       *rag.Engine
	agentEng     *agent.Engine
	genMu        sync.Mutex
	mux          *http.ServeMux
}

// NewServer constructs an analyst HTTP handler wrapping health checks, Stage 2-12 read/action APIs, and embedded UI.
func NewServer(cfg config.Config, build BuildMetadata, hm *health.Manager) (*Server, error) {
	caseMgr, err := cases.NewManager(cfg.Storage.CasesDir)
	if err != nil {
		return nil, err
	}
	evStore, err := evidence.NewStore(
		cfg.Storage.EvidenceDir,
		cfg.Storage.TempDir,
		cfg.Evidence.MaxEvidenceBytes,
		cfg.Evidence.RetentionDays,
		caseMgr,
	)
	if err != nil {
		return nil, err
	}
	intelStore, err := intel.NewStore(cfg)
	if err != nil {
		return nil, err
	}
	aiAnalyzer, err := ai.NewAnalyzer(cfg, nil, evStore, intelStore)
	if err != nil {
		return nil, err
	}
	dsStore, err := attack.NewDatasetStore(cfg)
	if err != nil {
		return nil, err
	}
	attackMapper := attack.NewMapper(cfg, dsStore, evStore)
	riskAssessor, err := risk.NewAssessor(cfg, evStore, intelStore, attackMapper)
	if err != nil {
		return nil, err
	}
	reportGen, err := report.NewGenerator(cfg, build.Version, caseMgr, evStore, intelStore, aiAnalyzer, attackMapper, riskAssessor)
	if err != nil {
		return nil, err
	}
	sampleStore, err := sample.NewStore(cfg.Storage.SamplesDir, cfg.Storage.TempDir, cfg.Intake.MaxUploadBytes, false)
	if err != nil {
		return nil, err
	}
	intakeSvc, err := intake.NewService(cfg, nil, sampleStore, caseMgr, evStore)
	if err != nil {
		return nil, err
	}
	sbRt, err := sandbox.NewFirecrackerRuntime(cfg, nil)
	if err != nil {
		return nil, err
	}
	netCtrl, err := network.NewIsolationManager(cfg, nil)
	if err != nil {
		return nil, err
	}
	detCtrl, err := detonation.NewController(cfg, caseMgr, evStore, sbRt, netCtrl, &detonation.UDSGuestLauncher{})
	if err != nil {
		return nil, err
	}
	kernelCtrl, err := kernelprofile.NewController(cfg, nil, caseMgr, evStore, sbRt, netCtrl, &kernelprofile.UDSGuestKernelRunner{})
	if err != nil {
		return nil, err
	}
	lakePipeline, err := datalake.NewPipeline(cfg)
	if err != nil {
		return nil, err
	}
	analyticsSvc, err := analytics.NewService(cfg, lakePipeline.Catalog(), evStore)
	if err != nil {
		return nil, err
	}
	acqStore, err := intelacq.NewStore(filepath.Join(cfg.Storage.DataDir, "intelligence"))
	if err != nil {
		return nil, err
	}
	ragEng, err := rag.NewEngine(filepath.Join(cfg.Storage.DataDir, "rag", "index"), nil)
	if err != nil {
		return nil, err
	}
	toolReg := tools.NewRegistry(cfg, evStore, intelStore, attackMapper, reportGen, detCtrl, ragEng, nil)
	var chatClient ai.ChatClient
	if b, bErr := ai.NewBackend(cfg.AI); bErr == nil {
		if ob, ok := b.(*ai.OllamaBackend); ok {
			chatClient = ob
		}
	}
	agentEng, err := agent.NewEngine(cfg, toolReg, chatClient)
	if err != nil {
		return nil, err
	}

	s := &Server{
		cfg:          cfg,
		build:        build,
		health:       hm,
		caseMgr:      caseMgr,
		evStore:      evStore,
		intelStore:   intelStore,
		aiAnalyzer:   aiAnalyzer,
		attackStore:  dsStore,
		attackMapper: attackMapper,
		riskAssessor: riskAssessor,
		reportGen:    reportGen,
		intakeSvc:    intakeSvc,
		detCtrl:      detCtrl,
		kernelCtrl:   kernelCtrl,
		lakePipeline: lakePipeline,
		analyticsSvc: analyticsSvc,
		acqStore:     acqStore,
		ragEng:       ragEng,
		agentEng:     agentEng,
		mux:          http.NewServeMux(),
	}
	s.routes()
	return s, nil
}

// Handler returns the root http.Handler with strict security headers applied.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
		}
		s.mux.ServeHTTP(w, r)
	})
}

func (s *Server) routes() {
	if s.health != nil {
		hmMux := s.health.Mux()
		s.mux.Handle("/healthz", hmMux)
		s.mux.Handle("/readyz", hmMux)
	}

	s.mux.HandleFunc("/api/v1/dashboard", s.handleDashboard)
	s.mux.HandleFunc("/api/v1/cases", s.handleCases)
	s.mux.HandleFunc("/api/v1/cases/", s.handleCaseDetail)
	s.mux.HandleFunc("/api/v1/samples/", s.handleSampleDetail)
	s.mux.HandleFunc("/api/v1/executions", s.handleExecutions)
	s.mux.HandleFunc("/api/v1/executions/", s.handleExecutionDetail)
	s.mux.HandleFunc("/api/v1/evidence", s.handleEvidenceList)
	s.mux.HandleFunc("/api/v1/evidence/", s.handleEvidenceDetail)
	s.mux.HandleFunc("/api/v1/telemetry/", s.handleTelemetry)
	s.mux.HandleFunc("/api/v1/intel/status", s.handleIntelStatus)
	s.mux.HandleFunc("/api/v1/intel/lookup", s.handleIntelLookup)
	s.mux.HandleFunc("/api/v1/attack/status", s.handleAttackStatus)
	s.mux.HandleFunc("/api/v1/attack/mappings", s.handleAttackMappings)
	s.mux.HandleFunc("/api/v1/risk", s.handleRiskList)
	s.mux.HandleFunc("/api/v1/risk/", s.handleRiskDetail)
	s.mux.HandleFunc("/api/v1/ai/status", s.handleAIStatus)
	s.mux.HandleFunc("/api/v1/ai/analyses", s.handleAIAnalyses)
	s.mux.HandleFunc("/api/v1/ai/analyses/", s.handleAIAnalysisDetail)
	s.mux.HandleFunc("/api/v1/reports", s.handleReports)
	s.mux.HandleFunc("/api/v1/reports/generate", s.handleReportGenerate)
	s.mux.HandleFunc("/api/v1/reports/", s.handleReportDetailOrAction)
	s.mux.HandleFunc("/api/v1/intake/upload", s.handleIntakeUpload)
	s.mux.HandleFunc("/api/v1/intake/artifacts", s.handleIntakeArtifacts)
	s.mux.HandleFunc("/api/v1/intake/artifacts/", s.handleIntakeArtifactDetail)
	s.mux.HandleFunc("/api/v1/intake/transfer", s.handleIntakeTransfer)
	s.mux.HandleFunc("/api/v1/intake/transfers", s.handleIntakeTransfers)
	s.mux.HandleFunc("/api/v1/intake/transfers/", s.handleIntakeTransferDetail)
	s.mux.HandleFunc("/api/v1/detonation/", s.handleDetonation)
	s.mux.HandleFunc("/api/v1/kernel/profiles", s.handleKernelProfiles)
	s.mux.HandleFunc("/api/v1/kernel/profiles/", s.handleKernelProfileDetail)
	s.mux.HandleFunc("/api/v1/kernel/analysis", s.handleKernelAnalysisCreate)
	s.mux.HandleFunc("/api/v1/kernel/analysis/", s.handleKernelAnalysisDetail)
	s.mux.HandleFunc("/api/v1/datalake/metrics", s.handleDataLakeMetrics)
	s.mux.HandleFunc("/api/v1/datalake/datasets", s.handleDataLakeDatasets)
	s.mux.HandleFunc("/api/v1/datalake/datasets/", s.handleDataLakeDatasetDetail)
	s.mux.HandleFunc("/api/v1/datalake/dlq", s.handleDataLakeDLQ)
	s.mux.HandleFunc("/api/v1/analytics/query", s.handleAnalyticsQuery)
	s.mux.HandleFunc("/api/v1/analytics/features", s.handleAnalyticsFeatures)
	s.mux.HandleFunc("/api/v1/analytics/datasets", s.handleAnalyticsDatasets)
	s.mux.HandleFunc("/api/v1/analytics/datasets/", s.handleAnalyticsDatasetDetail)
	s.mux.HandleFunc("/api/v1/analytics/catalog", s.handleAnalyticsCatalog)
	s.mux.HandleFunc("/api/v1/analytics/metrics", s.handleAnalyticsMetrics)
	s.mux.HandleFunc("/api/v1/analytics/jobs/", s.handleAnalyticsJobCancel)
	s.mux.HandleFunc("/api/v1/investigations", s.handleInvestigations)
	s.mux.HandleFunc("/api/v1/investigations/", s.handleInvestigationDetail)
	s.mux.HandleFunc("/api/v1/knowledge/status", s.handleKnowledgeStatus)
	s.mux.HandleFunc("/api/v1/knowledge/search", s.handleKnowledgeSearch)

	sub, err := fs.Sub(staticFS, "static")
	if err == nil {
		fileServer := http.FileServer(http.FS(sub))
		s.mux.Handle("/", fileServer)
	}
}

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}
	ctx := r.Context()
	caseList, _ := s.caseMgr.ListCases(ctx)
	execs := s.loadAllExecutions("")
	reports, _ := s.reportGen.ListReports(ctx, "")
	intelSt, _ := s.intelStore.Status(ctx)
	attackSt, _ := s.attackStore.Status()
	aiSt, _ := s.aiAnalyzer.Status(ctx)

	writeJSON(w, http.StatusOK, map[string]any{
		"build":             s.build,
		"deployment_mode":   "local_loopback_single_analyst",
		"offline_mode":      s.cfg.Security.OfflineMode,
		"cases":             caseList,
		"recent_executions": execs,
		"reports":           reports,
		"subsystems": map[string]any{
			"intel":  intelSt,
			"attack": attackSt,
			"ai":     aiSt,
		},
	})
}

func (s *Server) handleCases(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}
	items, err := s.caseMgr.ListCases(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to list cases")
		return
	}
	offset, limit := parsePagination(r, 50, 200)
	total := len(items)
	paged := slicePage(items, offset, limit)
	writeJSON(w, http.StatusOK, map[string]any{
		"cases":  paged,
		"total":  total,
		"offset": offset,
		"limit":  limit,
	})
}

func (s *Server) handleCaseDetail(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/api/v1/cases/")
	if hasUnsafeID(id) {
		writeErr(w, http.StatusBadRequest, "invalid case id")
		return
	}
	ctx := r.Context()
	rec, err := s.caseMgr.GetCaseRecord(ctx, interfaces.CaseID(id))
	if err != nil {
		writeErr(w, http.StatusNotFound, "case not found")
		return
	}
	evList, _ := s.evStore.ListByCase(ctx, interfaces.CaseID(id))
	execs := s.loadAllExecutions(id)
	reports, _ := s.reportGen.ListReports(ctx, id)

	writeJSON(w, http.StatusOK, map[string]any{
		"case":       rec,
		"evidence":   evList,
		"executions": execs,
		"reports":    reports,
	})
}

func (s *Server) handleSampleDetail(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}
	sha := strings.ToLower(strings.TrimPrefix(r.URL.Path, "/api/v1/samples/"))
	if len(sha) != 64 || hasUnsafeID(sha) {
		writeErr(w, http.StatusBadRequest, "invalid sample sha256")
		return
	}
	ctx := r.Context()
	rec, found, err := s.caseMgr.FindBySHA256(ctx, sha)
	if err != nil || !found {
		writeErr(w, http.StatusNotFound, "sample not found")
		return
	}
	evList, _ := s.evStore.ListByCase(ctx, rec.ID)
	execs := s.loadAllExecutions(string(rec.ID))
	writeJSON(w, http.StatusOK, map[string]any{
		"sample":     rec,
		"evidence":   evList,
		"executions": execs,
	})
}

func (s *Server) handleExecutions(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}
	caseID := strings.TrimSpace(r.URL.Query().Get("case_id"))
	if caseID != "" && hasUnsafeID(caseID) {
		writeErr(w, http.StatusBadRequest, "invalid case_id")
		return
	}
	execs := s.loadAllExecutions(caseID)
	writeJSON(w, http.StatusOK, map[string]any{"executions": execs})
}

func (s *Server) handleExecutionDetail(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/api/v1/executions/")
	if hasUnsafeID(id) {
		writeErr(w, http.StatusBadRequest, "invalid execution id")
		return
	}
	job, err := s.loadExecutionJob(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "execution not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"execution":            job,
		"runtime_backend":      s.cfg.Sandbox.Runtime,
		"isolation_configured": s.cfg.Network.IsolationRequired,
		"isolation_verified":   job.NetworkID != "" && job.Error == "",
	})
}

func (s *Server) handleEvidenceList(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}
	caseID := strings.TrimSpace(r.URL.Query().Get("case_id"))
	classFilter := strings.TrimSpace(r.URL.Query().Get("class"))
	typeFilter := strings.TrimSpace(r.URL.Query().Get("type"))
	if caseID != "" && hasUnsafeID(caseID) {
		writeErr(w, http.StatusBadRequest, "invalid case_id")
		return
	}

	var recs []evidence.Record
	var err error
	if caseID != "" {
		recs, err = s.evStore.ListByCase(r.Context(), interfaces.CaseID(caseID))
	} else {
		recs, err = s.evStore.ListAll(r.Context())
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to list evidence")
		return
	}

	filtered := make([]evidence.Record, 0, len(recs))
	for _, rec := range recs {
		if classFilter != "" && !strings.EqualFold(string(rec.Class), classFilter) {
			continue
		}
		if typeFilter != "" && !strings.EqualFold(rec.Type, typeFilter) {
			continue
		}
		filtered = append(filtered, rec)
	}
	writeJSON(w, http.StatusOK, map[string]any{"evidence": filtered})
}

func (s *Server) handleEvidenceDetail(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/api/v1/evidence/")
	if hasUnsafeID(id) {
		writeErr(w, http.StatusBadRequest, "invalid evidence id")
		return
	}
	res, err := s.evStore.Inspect(r.Context(), interfaces.EvidenceID(id))
	if err != nil {
		writeErr(w, http.StatusNotFound, "evidence not found")
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleTelemetry(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}
	execID := strings.TrimPrefix(r.URL.Path, "/api/v1/telemetry/")
	if hasUnsafeID(execID) {
		writeErr(w, http.StatusBadRequest, "invalid execution id")
		return
	}

	base := filepath.Join(filepath.Clean(s.cfg.Storage.ProcessingDir), "executions", execID)
	catFilter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("category")))
	qFilter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	offset, limit := parsePagination(r, 50, 200)

	var events []correlation.NormalizedEvent
	if raw, err := os.ReadFile(filepath.Join(base, "normalized-events.json")); err == nil {
		_ = json.Unmarshal(raw, &events)
	}
	filtered := make([]correlation.NormalizedEvent, 0, len(events))
	for _, ev := range events {
		if catFilter != "" && strings.ToLower(string(ev.Category)) != catFilter {
			continue
		}
		if qFilter != "" {
			blob := strings.ToLower(ev.DNSQuery + " " + ev.NetworkEndpoint + " " + ev.FileRef + " " + ev.Subtype)
			if !strings.Contains(blob, qFilter) {
				continue
			}
		}
		filtered = append(filtered, ev)
	}

	var corrs []correlation.Correlation
	if raw, err := os.ReadFile(filepath.Join(base, "correlations.json")); err == nil {
		_ = json.Unmarshal(raw, &corrs)
	}
	var beh []correlation.BehavioralRecord
	if raw, err := os.ReadFile(filepath.Join(base, "behavioral-records.json")); err == nil {
		_ = json.Unmarshal(raw, &beh)
	}
	var status *correlation.ProcessingStatus
	if raw, err := os.ReadFile(filepath.Join(base, "processing-status.json")); err == nil {
		var st correlation.ProcessingStatus
		if json.Unmarshal(raw, &st) == nil {
			status = &st
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"execution_id":       execID,
		"total_events":       len(filtered),
		"offset":             offset,
		"limit":              limit,
		"events":             slicePage(filtered, offset, limit),
		"correlations":       corrs,
		"behavioral_records": beh,
		"processing_status":  status,
	})
}

func (s *Server) handleIntelStatus(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}
	st, err := s.intelStore.Status(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to load intel status")
		return
	}
	sources, _ := s.intelStore.ListSources(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"status": st, "sources": sources})
}

func (s *Server) handleIntelLookup(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}
	ind := strings.TrimSpace(r.URL.Query().Get("indicator"))
	if ind == "" {
		writeErr(w, http.StatusBadRequest, "indicator query parameter is required")
		return
	}
	res, err := s.intelStore.Lookup(r.Context(), "", ind)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleAttackStatus(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}
	st, err := s.attackStore.Status()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to load ATT&CK status")
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleAttackMappings(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}
	execID := strings.TrimSpace(r.URL.Query().Get("execution_id"))
	if execID != "" && hasUnsafeID(execID) {
		writeErr(w, http.StatusBadRequest, "invalid execution_id")
		return
	}
	sets, err := s.attackMapper.ListMappings(r.Context(), execID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to list ATT&CK mappings")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"mapping_sets": sets})
}

func (s *Server) handleRiskList(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}
	execID := strings.TrimSpace(r.URL.Query().Get("execution_id"))
	if execID != "" && hasUnsafeID(execID) {
		writeErr(w, http.StatusBadRequest, "invalid execution_id")
		return
	}
	items, err := s.riskAssessor.History(r.Context(), execID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to list risk assessments")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"assessments": items})
}

func (s *Server) handleRiskDetail(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/api/v1/risk/")
	if hasUnsafeID(id) {
		writeErr(w, http.StatusBadRequest, "invalid assessment id")
		return
	}
	item, err := s.riskAssessor.GetAssessment(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "assessment not found")
		return
	}
	writeJSON(w, http.StatusOK, item)
}

func (s *Server) handleAIStatus(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}
	st, err := s.aiAnalyzer.Status(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to load AI status")
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleAIAnalyses(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}
	items, err := s.aiAnalyzer.ListAnalyses(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to list AI analyses")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"analyses": items})
}

func (s *Server) handleAIAnalysisDetail(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/api/v1/ai/analyses/")
	if hasUnsafeID(id) {
		writeErr(w, http.StatusBadRequest, "invalid analysis id")
		return
	}
	item, err := s.aiAnalyzer.GetAnalysis(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "analysis not found")
		return
	}
	writeJSON(w, http.StatusOK, item)
}

func (s *Server) handleReports(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}
	caseID := strings.TrimSpace(r.URL.Query().Get("case_id"))
	if caseID != "" && hasUnsafeID(caseID) {
		writeErr(w, http.StatusBadRequest, "invalid case_id")
		return
	}
	items, err := s.reportGen.ListReports(r.Context(), caseID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to list reports")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"reports": items})
}

func (s *Server) handleReportGenerate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !requireSameOrigin(w, r) {
		return
	}
	if ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type"))); !strings.HasPrefix(ct, "application/json") {
		writeErr(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
		return
	}
	var req struct {
		CaseID      string `json:"case_id"`
		ExecutionID string `json:"execution_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON request body")
		return
	}
	if hasUnsafeID(req.CaseID) || (req.ExecutionID != "" && hasUnsafeID(req.ExecutionID)) {
		writeErr(w, http.StatusBadRequest, "invalid case_id or execution_id")
		return
	}

	s.genMu.Lock()
	defer s.genMu.Unlock()
	meta, _, err := s.reportGen.GenerateReport(r.Context(), report.GenerateRequest{
		CaseID:      req.CaseID,
		ExecutionID: req.ExecutionID,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, "report generation failed for requested case/execution")
		return
	}
	writeJSON(w, http.StatusCreated, meta)
}

func (s *Server) handleReportDetailOrAction(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/reports/")
	if strings.HasSuffix(rest, "/xml") {
		if !requireGET(w, r) {
			return
		}
		id := strings.TrimSuffix(rest, "/xml")
		if hasUnsafeID(id) {
			writeErr(w, http.StatusBadRequest, "invalid report id")
			return
		}
		meta, err := s.reportGen.InspectReport(r.Context(), id)
		if err != nil {
			writeErr(w, http.StatusNotFound, "report not found")
			return
		}
		raw, err := os.ReadFile(meta.XMLPath)
		if err != nil {
			writeErr(w, http.StatusNotFound, "report XML not found")
			return
		}
		w.Header().Set("Content-Type", "application/xml; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="`+id+`.xml"`)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(raw)
		return
	}
	if strings.HasSuffix(rest, "/verify") {
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		if !requireSameOrigin(w, r) {
			return
		}
		id := strings.TrimSuffix(rest, "/verify")
		if hasUnsafeID(id) {
			writeErr(w, http.StatusBadRequest, "invalid report id")
			return
		}
		res, err := s.reportGen.VerifyReport(r.Context(), id)
		if err != nil {
			writeJSON(w, http.StatusUnprocessableEntity, res)
			return
		}
		writeJSON(w, http.StatusOK, res)
		return
	}

	if !requireGET(w, r) {
		return
	}
	if hasUnsafeID(rest) {
		writeErr(w, http.StatusBadRequest, "invalid report id")
		return
	}
	meta, err := s.reportGen.InspectReport(r.Context(), rest)
	if err != nil {
		writeErr(w, http.StatusNotFound, "report not found")
		return
	}
	writeJSON(w, http.StatusOK, meta)
}

func (s *Server) loadAllExecutions(caseID string) []execution.Job {
	files, _ := filepath.Glob(filepath.Join(filepath.Clean(s.cfg.Storage.ExecutionDir), "jobs", "*", "job.json"))
	var out []execution.Job
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var j execution.Job
		if json.Unmarshal(raw, &j) != nil {
			continue
		}
		if caseID == "" || string(j.CaseID) == caseID {
			out = append(out, j)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out
}

func (s *Server) loadExecutionJob(execID string) (execution.Job, error) {
	p := filepath.Join(filepath.Clean(s.cfg.Storage.ExecutionDir), "jobs", execID, "job.json")
	raw, err := os.ReadFile(p)
	if err != nil {
		return execution.Job{}, err
	}
	var j execution.Job
	if err := json.Unmarshal(raw, &j); err != nil {
		return execution.Job{}, err
	}
	return j, nil
}

func requireGET(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{
		"error":     msg,
		"timestamp": time.Now().UTC(),
	})
}

func requireSameOrigin(w http.ResponseWriter, r *http.Request) bool {
	if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" && sfs != "same-origin" && sfs != "none" {
		writeErr(w, http.StatusForbidden, "cross-site state-changing request rejected")
		return false
	}
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		expectedHTTP := "http://" + r.Host
		expectedHTTPS := "https://" + r.Host
		if origin != expectedHTTP && origin != expectedHTTPS {
			writeErr(w, http.StatusForbidden, "cross-origin state-changing request rejected")
			return false
		}
	}
	return true
}

func hasUnsafeID(id string) bool {
	if id == "" || len(id) > 128 || strings.Contains(id, "..") {
		return true
	}
	for _, r := range id {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == ':' || r == '-'
		if !ok {
			return true
		}
	}
	return false
}

func parsePagination(r *http.Request, defLimit, maxLimit int) (int, int) {
	offset := 0
	limit := defLimit
	if v, err := strconv.Atoi(r.URL.Query().Get("offset")); err == nil && v >= 0 {
		offset = v
	}
	if v, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && v > 0 {
		limit = v
		if limit > maxLimit {
			limit = maxLimit
		}
	}
	return offset, limit
}

func slicePage[T any](items []T, offset, limit int) []T {
	if offset >= len(items) {
		return []T{}
	}
	end := offset + limit
	if end > len(items) {
		end = len(items)
	}
	return items[offset:end]
}

var _ = context.Canceled
var _ = errors.New

func (s *Server) handleIntakeUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !requireSameOrigin(w, r) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, s.cfg.Intake.MaxUploadBytes+64*1024)

	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	var caseID, filename string
	var reader interface{ Read([]byte) (int, error) }

	if strings.HasPrefix(ct, "multipart/form-data") {
		mr, err := r.MultipartReader()
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid multipart upload")
			return
		}
		for {
			part, err := mr.NextPart()
			if err != nil {
				break
			}
			if part.FormName() == "case_id" {
				buf := make([]byte, 256)
				n, _ := part.Read(buf)
				caseID = strings.TrimSpace(string(buf[:n]))
				_ = part.Close()
			} else if part.FormName() == "file" {
				filename = part.FileName()
				reader = part
				break
			} else {
				_ = part.Close()
			}
		}
	} else {
		caseID = strings.TrimSpace(r.Header.Get("X-Case-Id"))
		filename = strings.TrimSpace(r.Header.Get("X-Filename"))
		reader = r.Body
	}

	if hasUnsafeID(caseID) || reader == nil {
		writeErr(w, http.StatusBadRequest, "valid case_id and archive file are required")
		return
	}

	rec, err := s.intakeSvc.UploadArchive(r.Context(), intake.UploadRequest{
		CaseID:   caseID,
		Filename: filename,
		Analyst:  "analyst",
		Reader:   reader,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, "archive upload rejected: validation or storage policy failed")
		return
	}
	writeJSON(w, http.StatusCreated, rec)
}

func (s *Server) handleIntakeArtifacts(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}
	caseID := strings.TrimSpace(r.URL.Query().Get("case_id"))
	if hasUnsafeID(caseID) {
		writeErr(w, http.StatusBadRequest, "valid case_id query parameter is required")
		return
	}
	items, err := s.intakeSvc.ListArtifactsByCase(r.Context(), caseID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to list artifacts")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"artifacts": items})
}

func (s *Server) handleIntakeArtifactDetail(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/api/v1/intake/artifacts/")
	if hasUnsafeID(id) {
		writeErr(w, http.StatusBadRequest, "invalid artifact_id")
		return
	}
	rec, err := s.intakeSvc.GetArtifact(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "artifact not found")
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

func (s *Server) handleIntakeTransfer(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !requireSameOrigin(w, r) {
		return
	}
	if ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type"))); !strings.HasPrefix(ct, "application/json") {
		writeErr(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
		return
	}
	var req struct {
		CaseID      string `json:"case_id"`
		ArtifactID  string `json:"artifact_id"`
		ExecutionID string `json:"execution_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON request body")
		return
	}
	if hasUnsafeID(req.CaseID) || hasUnsafeID(req.ArtifactID) || hasUnsafeID(req.ExecutionID) {
		writeErr(w, http.StatusBadRequest, "invalid case_id, artifact_id, or execution_id")
		return
	}

	sockPath := filepath.Join(filepath.Clean(s.cfg.Storage.RuntimeDir), "instances", req.ExecutionID, "transfer.sock")
	tr, err := s.intakeSvc.InitiateTransfer(r.Context(), intake.TransferRequest{
		CaseID:      req.CaseID,
		ArtifactID:  req.ArtifactID,
		ExecutionID: req.ExecutionID,
		Analyst:     "analyst",
		Transport:   &intake.UDSGuestTransport{SocketPath: sockPath},
	})
	if err != nil {
		if errors.Is(err, intake.ErrTransferUnauthorized) {
			writeErr(w, http.StatusForbidden, "transfer unauthorized")
			return
		}
		writeErr(w, http.StatusBadRequest, "guest transfer failed or endpoint unavailable")
		return
	}
	writeJSON(w, http.StatusOK, tr)
}

func (s *Server) handleIntakeTransfers(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}
	caseID := strings.TrimSpace(r.URL.Query().Get("case_id"))
	if hasUnsafeID(caseID) {
		writeErr(w, http.StatusBadRequest, "valid case_id query parameter is required")
		return
	}
	items, err := s.intakeSvc.ListTransfersByCase(r.Context(), caseID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to list transfers")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"transfers": items})
}

func (s *Server) handleIntakeTransferDetail(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/api/v1/intake/transfers/")
	if hasUnsafeID(id) {
		writeErr(w, http.StatusBadRequest, "invalid transfer_id")
		return
	}
	tr, err := s.intakeSvc.GetTransfer(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "transfer not found")
		return
	}
	writeJSON(w, http.StatusOK, tr)
}

func (s *Server) handleDetonation(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/detonation/")
	if strings.HasSuffix(rest, "/cancel") {
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		if !requireSameOrigin(w, r) {
			return
		}
		id := strings.TrimSuffix(rest, "/cancel")
		if hasUnsafeID(id) {
			writeErr(w, http.StatusBadRequest, "invalid job_id")
			return
		}
		if err := s.detCtrl.CancelDetonation(r.Context(), id); err != nil {
			writeErr(w, http.StatusBadRequest, "cancel failed")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"cancelled": true, "job_id": id})
		return
	}
	if strings.HasSuffix(rest, "/timeline") {
		if !requireGET(w, r) {
			return
		}
		id := strings.TrimSuffix(rest, "/timeline")
		if hasUnsafeID(id) {
			writeErr(w, http.StatusBadRequest, "invalid job_id")
			return
		}
		tl, err := s.detCtrl.RetrieveBehaviorTimeline(r.Context(), id)
		if err != nil {
			writeErr(w, http.StatusNotFound, "timeline not found")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"job_id": id, "timeline": tl})
		return
	}
	if strings.HasSuffix(rest, "/manifest") {
		if !requireGET(w, r) {
			return
		}
		id := strings.TrimSuffix(rest, "/manifest")
		if hasUnsafeID(id) {
			writeErr(w, http.StatusBadRequest, "invalid job_id")
			return
		}
		m, err := s.detCtrl.RetrieveDetonationManifest(r.Context(), id)
		if err != nil {
			writeErr(w, http.StatusNotFound, "manifest not found")
			return
		}
		writeJSON(w, http.StatusOK, m)
		return
	}
	if !requireGET(w, r) {
		return
	}
	if hasUnsafeID(rest) {
		writeErr(w, http.StatusBadRequest, "invalid job_id")
		return
	}
	st, err := s.detCtrl.GetDetonationStatus(r.Context(), rest)
	if err != nil {
		writeErr(w, http.StatusNotFound, "detonation job not found")
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleKernelProfiles(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"profiles":    s.kernelCtrl.ListKernelProfiles(),
		"trust_model": kernelprofile.TrustModelCatalog(),
	})
}

func (s *Server) handleKernelProfileDetail(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/api/v1/kernel/profiles/")
	if hasUnsafeID(id) {
		writeErr(w, http.StatusBadRequest, "invalid profile_id")
		return
	}
	prof, err := s.kernelCtrl.GetKernelProfile(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "kernel profile not found")
		return
	}
	writeJSON(w, http.StatusOK, prof)
}

func (s *Server) handleKernelAnalysisCreate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !requireSameOrigin(w, r) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req kernelprofile.KernelAnalysisRequest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid kernel analysis request")
		return
	}
	job, err := s.kernelCtrl.RequestKernelAnalysis(r.Context(), req)
	if err != nil {
		if job != nil {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"job": job, "error": "kernel analysis did not complete"})
			return
		}
		writeErr(w, http.StatusBadRequest, "kernel analysis request rejected")
		return
	}
	writeJSON(w, http.StatusOK, job)
}

func (s *Server) handleKernelAnalysisDetail(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/kernel/analysis/")
	if strings.HasSuffix(rest, "/cancel") {
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		if !requireSameOrigin(w, r) {
			return
		}
		id := strings.TrimSuffix(rest, "/cancel")
		if hasUnsafeID(id) {
			writeErr(w, http.StatusBadRequest, "invalid job_id")
			return
		}
		if err := s.kernelCtrl.CancelKernelAnalysis(r.Context(), id); err != nil {
			writeErr(w, http.StatusBadRequest, "cancel failed")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"cancelled": true, "job_id": id})
		return
	}
	if strings.HasSuffix(rest, "/telemetry") {
		if !requireGET(w, r) {
			return
		}
		id := strings.TrimSuffix(rest, "/telemetry")
		if hasUnsafeID(id) {
			writeErr(w, http.StatusBadRequest, "invalid job_id")
			return
		}
		tl, err := s.kernelCtrl.RetrieveKernelTelemetry(r.Context(), id)
		if err != nil {
			writeErr(w, http.StatusNotFound, "kernel telemetry not found")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"job_id": id, "telemetry": tl})
		return
	}
	if strings.HasSuffix(rest, "/manifest") {
		if !requireGET(w, r) {
			return
		}
		id := strings.TrimSuffix(rest, "/manifest")
		if hasUnsafeID(id) {
			writeErr(w, http.StatusBadRequest, "invalid job_id")
			return
		}
		m, err := s.kernelCtrl.RetrieveKernelManifest(r.Context(), id)
		if err != nil {
			writeErr(w, http.StatusNotFound, "kernel manifest not found")
			return
		}
		writeJSON(w, http.StatusOK, m)
		return
	}
	if !requireGET(w, r) {
		return
	}
	if hasUnsafeID(rest) {
		writeErr(w, http.StatusBadRequest, "invalid job_id")
		return
	}
	st, err := s.kernelCtrl.GetKernelAnalysisStatus(r.Context(), rest)
	if err != nil {
		writeErr(w, http.StatusNotFound, "kernel analysis job not found")
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleDataLakeMetrics(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}
	writeJSON(w, http.StatusOK, s.lakePipeline.Metrics())
}

func (s *Server) handleDataLakeDatasets(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}
	q := r.URL.Query()
	filter := datalake.DatasetFilter{
		CaseID:      strings.TrimSpace(q.Get("case_id")),
		Category:    strings.TrimSpace(q.Get("category")),
		SourceClass: strings.TrimSpace(q.Get("source_class")),
		ProfileID:   strings.TrimSpace(q.Get("profile_id")),
	}
	if filter.CaseID != "" && hasUnsafeID(filter.CaseID) {
		writeErr(w, http.StatusBadRequest, "invalid case_id")
		return
	}
	items, err := s.lakePipeline.Catalog().ListDatasets(r.Context(), filter)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to list datalake datasets")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"datasets": items})
}

func (s *Server) handleDataLakeDatasetDetail(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/datalake/datasets/")
	if strings.HasSuffix(rest, "/verify") {
		id := strings.TrimSuffix(rest, "/verify")
		if hasUnsafeID(id) {
			writeErr(w, http.StatusBadRequest, "invalid dataset_id")
			return
		}
		if err := s.lakePipeline.Catalog().VerifyDatasetIntegrity(r.Context(), id); err != nil {
			writeErr(w, http.StatusUnprocessableEntity, "dataset integrity verification failed")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"dataset_id": id, "verified": true})
		return
	}
	if hasUnsafeID(rest) {
		writeErr(w, http.StatusBadRequest, "invalid dataset_id")
		return
	}
	m, err := s.lakePipeline.Catalog().GetDataset(rest)
	if err != nil {
		writeErr(w, http.StatusNotFound, "dataset not found")
		return
	}
	writeJSON(w, http.StatusOK, m)
}

func (s *Server) handleDataLakeDLQ(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}
	items, err := s.lakePipeline.ListDeadLetters()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to list dead letters")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"dead_letters": items})
}

func (s *Server) handleAnalyticsQuery(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !requireSameOrigin(w, r) {
		return
	}
	var req analytics.QueryRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid analytics query request")
		return
	}
	res, err := s.analyticsSvc.ExecuteQuery(r.Context(), req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "analytics query rejected or failed")
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleAnalyticsFeatures(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !requireSameOrigin(w, r) {
		return
	}
	var req struct {
		CaseID        string   `json:"case_id"`
		AnalysisJobID string   `json:"analysis_job_id,omitempty"`
		DatasetIDs    []string `json:"dataset_ids,omitempty"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid feature generation request")
		return
	}
	m, err := s.analyticsSvc.BuildDerivedFeatures(r.Context(), req.CaseID, req.AnalysisJobID, req.DatasetIDs)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "feature generation failed")
		return
	}
	writeJSON(w, http.StatusOK, m)
}

func (s *Server) handleAnalyticsDatasets(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}
	items, err := s.analyticsSvc.ListDerivedDatasets()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to list derived datasets")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"datasets": items})
}

func (s *Server) handleAnalyticsDatasetDetail(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/api/v1/analytics/datasets/")
	if hasUnsafeID(id) {
		writeErr(w, http.StatusBadRequest, "invalid dataset_id")
		return
	}
	m, err := s.analyticsSvc.GetDerivedDataset(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "derived dataset not found")
		return
	}
	writeJSON(w, http.StatusOK, m)
}

func (s *Server) handleAnalyticsCatalog(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"features": analytics.FeatureCatalog()})
}

func (s *Server) handleAnalyticsMetrics(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}
	writeJSON(w, http.StatusOK, s.analyticsSvc.Metrics())
}

func (s *Server) handleAnalyticsJobCancel(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !requireSameOrigin(w, r) {
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/analytics/jobs/")
	if !strings.HasSuffix(rest, "/cancel") {
		writeErr(w, http.StatusNotFound, "unknown analytics job action")
		return
	}
	id := strings.TrimSuffix(rest, "/cancel")
	if hasUnsafeID(id) {
		writeErr(w, http.StatusBadRequest, "invalid job_id")
		return
	}
	if err := s.analyticsSvc.CancelJob(id); err != nil {
		writeErr(w, http.StatusBadRequest, "cancel failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"cancelled": true, "job_id": id})
}

func (s *Server) handleInvestigations(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !requireSameOrigin(w, r) {
		return
	}
	var req agent.InvestigationRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid investigation request")
		return
	}
	rec, err := s.agentEng.Investigate(r.Context(), req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "investigation failed")
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

func (s *Server) handleInvestigationDetail(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/investigations/")
	if strings.HasSuffix(rest, "/cancel") {
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		if !requireSameOrigin(w, r) {
			return
		}
		id := strings.TrimSuffix(rest, "/cancel")
		if hasUnsafeID(id) {
			writeErr(w, http.StatusBadRequest, "invalid investigation_id")
			return
		}
		if err := s.agentEng.Cancel(id); err != nil {
			writeErr(w, http.StatusBadRequest, "cancel failed")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"cancelled": true, "investigation_id": id})
		return
	}
	if !requireGET(w, r) {
		return
	}
	if hasUnsafeID(rest) {
		writeErr(w, http.StatusBadRequest, "invalid investigation_id")
		return
	}
	rec, err := s.agentEng.GetStatus(rest)
	if err != nil {
		writeErr(w, http.StatusNotFound, "investigation not found")
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

func (s *Server) handleKnowledgeStatus(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"records_total": len(s.acqStore.ListRecords("")),
		"rag":           s.ragEng.Stats(),
	})
}

func (s *Server) handleKnowledgeSearch(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if q == "" {
		writeErr(w, http.StatusBadRequest, "query parameter q is required")
		return
	}
	res, err := s.ragEng.Search(r.Context(), q, 6)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "knowledge search failed")
		return
	}
	writeJSON(w, http.StatusOK, res)
}
