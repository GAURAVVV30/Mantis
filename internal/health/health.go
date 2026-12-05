package health

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"sort"
	"sync"
	"time"
)

const (
	StatusOK       = "ok"
	StatusDegraded = "degraded"
	StatusNotReady = "not_ready"

	defaultCheckTimeout = 2 * time.Second
)

// CheckFunc evaluates a single subsystem health or readiness check.
type CheckFunc func(ctx context.Context) error

// CheckResult holds the outcome of a single named health check.
type CheckResult struct {
	Name       string `json:"name"`
	Status     string `json:"status"`
	Error      string `json:"error,omitempty"`
	DurationMS int64  `json:"duration_ms"`
}

// Response is the JSON payload returned by /healthz and /readyz.
type Response struct {
	Status    string                 `json:"status"`
	Timestamp time.Time              `json:"timestamp"`
	Uptime    string                 `json:"uptime"`
	Version   string                 `json:"version,omitempty"`
	Checks    map[string]CheckResult `json:"checks,omitempty"`
}

// Manager coordinates liveness and readiness checks and exposes HTTP handlers.
type Manager struct {
	mu              sync.RWMutex
	version         string
	startedAt       time.Time
	ready           bool
	livenessChecks  map[string]CheckFunc
	readinessChecks map[string]CheckFunc
}

// NewManager creates a health Manager with the supplied build version.
func NewManager(version string) *Manager {
	return &Manager{
		version:         version,
		startedAt:       time.Now().UTC(),
		ready:           false,
		livenessChecks:  make(map[string]CheckFunc),
		readinessChecks: make(map[string]CheckFunc),
	}
}

// SetReady sets the manual readiness gate (used during startup and graceful shutdown).
func (m *Manager) SetReady(ready bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ready = ready
}

// IsReady reports whether the manual readiness gate is open.
func (m *Manager) IsReady() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.ready
}

// RegisterLiveness registers a named liveness check function.
func (m *Manager) RegisterLiveness(name string, fn CheckFunc) {
	if name == "" || fn == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.livenessChecks[name] = fn
}

// RegisterReadiness registers a named readiness check function.
func (m *Manager) RegisterReadiness(name string, fn CheckFunc) {
	if name == "" || fn == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.readinessChecks[name] = fn
}

// Mux returns an http.ServeMux exposing /healthz and /readyz.
func (m *Manager) Mux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.Handle("/healthz", m.LivenessHandler())
	mux.Handle("/readyz", m.ReadinessHandler())
	return mux
}

// LivenessHandler returns the HTTP handler for /healthz.
func (m *Manager) LivenessHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !allowGetOrHead(w, r) {
			return
		}

		m.mu.RLock()
		checks := maps.Clone(m.livenessChecks)
		version := m.version
		startedAt := m.startedAt
		m.mu.RUnlock()

		results, allOK := runChecks(r.Context(), checks)
		status := StatusOK
		code := http.StatusOK
		if !allOK {
			status = StatusDegraded
			code = http.StatusServiceUnavailable
		}

		writeJSONResponse(w, r, code, Response{
			Status:    status,
			Timestamp: time.Now().UTC(),
			Uptime:    time.Since(startedAt).Round(time.Millisecond).String(),
			Version:   version,
			Checks:    results,
		})
	})
}

// ReadinessHandler returns the HTTP handler for /readyz.
func (m *Manager) ReadinessHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !allowGetOrHead(w, r) {
			return
		}

		m.mu.RLock()
		ready := m.ready
		checks := maps.Clone(m.readinessChecks)
		version := m.version
		startedAt := m.startedAt
		m.mu.RUnlock()

		results, allOK := runChecks(r.Context(), checks)
		status := StatusOK
		code := http.StatusOK
		if !ready || !allOK {
			status = StatusNotReady
			code = http.StatusServiceUnavailable
		}

		writeJSONResponse(w, r, code, Response{
			Status:    status,
			Timestamp: time.Now().UTC(),
			Uptime:    time.Since(startedAt).Round(time.Millisecond).String(),
			Version:   version,
			Checks:    results,
		})
	})
}

func allowGetOrHead(w http.ResponseWriter, r *http.Request) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return true
	}
	w.Header().Set("Allow", "GET, HEAD")
	http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
	return false
}

func runChecks(ctx context.Context, checks map[string]CheckFunc) (map[string]CheckResult, bool) {
	if len(checks) == 0 {
		return nil, true
	}

	names := make([]string, 0, len(checks))
	for name := range checks {
		names = append(names, name)
	}
	sort.Strings(names)

	results := make(map[string]CheckResult, len(checks))
	allOK := true

	for _, name := range names {
		fn := checks[name]
		checkCtx, cancel := context.WithTimeout(ctx, defaultCheckTimeout)
		start := time.Now()
		err := fn(checkCtx)
		elapsed := time.Since(start)
		cancel()

		res := CheckResult{
			Name:       name,
			Status:     StatusOK,
			DurationMS: elapsed.Milliseconds(),
		}
		if err != nil {
			allOK = false
			res.Status = StatusDegraded
			res.Error = err.Error()
		}
		results[name] = res
	}

	return results, allOK
}

func writeJSONResponse(w http.ResponseWriter, r *http.Request, code int, payload Response) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	if r.Method == http.MethodHead {
		return
	}
	_ = json.NewEncoder(w).Encode(payload)
}
