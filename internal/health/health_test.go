package health

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestLivenessAndReadinessHandlers(t *testing.T) {
	m := NewManager("0.1.0-test")
	m.RegisterLiveness("proc", func(context.Context) error { return nil })
	m.RegisterReadiness("db", func(context.Context) error { return nil })

	mux := m.Mux()

	// Liveness should be 200.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /healthz status = %d, want 200", rec.Code)
	}
	var resp Response
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode /healthz json: %v", err)
	}
	if resp.Status != StatusOK {
		t.Errorf("/healthz status = %q, want %q", resp.Status, StatusOK)
	}

	// Readiness starts closed (503).
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/readyz", nil)
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET /readyz before ready = %d, want 503", rec.Code)
	}

	// Open readiness gate -> 200.
	m.SetReady(true)
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/readyz", nil)
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /readyz after SetReady(true) = %d, want 200", rec.Code)
	}

	// Failing readiness check -> 503.
	m.RegisterReadiness("broken", func(context.Context) error {
		return errors.New("not connected")
	})
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/readyz", nil)
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET /readyz with failing check = %d, want 503", rec.Code)
	}
}

func TestHealthMethodRestrictionsAndHEAD(t *testing.T) {
	m := NewManager("0.1.0-test")
	mux := m.Mux()

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/healthz", nil)
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /healthz = %d, want 405", rec.Code)
	}
	if allow := rec.Header().Get("Allow"); allow != "GET, HEAD" {
		t.Errorf("Allow header = %q, want 'GET, HEAD'", allow)
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodHead, "/healthz", nil)
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("HEAD /healthz = %d, want 200", rec.Code)
	}
	if rec.Body.Len() != 0 {
		t.Errorf("HEAD /healthz body len = %d, want 0", rec.Body.Len())
	}
}
