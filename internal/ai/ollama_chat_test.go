package ai

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/GAURAVVV30/Mantis/internal/config"
)

func TestPreflightCheckModesAndMalformedChatResponse(t *testing.T) {
	ctx := context.Background()

	// 1. MODEL_NOT_INSTALLED (Ollama up, model absent)
	srvMissing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/tags" {
			_ = json.NewEncoder(w).Encode(map[string]any{"models": []any{}})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srvMissing.Close()

	cfg := config.Default()
	cfg.AI.Backend = "ollama"
	cfg.AI.Endpoint = srvMissing.URL
	b, err := NewBackend(cfg.AI)
	if err != nil {
		t.Fatalf("NewBackend: %v", err)
	}
	pf := PreflightCheck(ctx, b, "granite4.1:3b", ".", 6)
	if pf.ExecutionMode != "MODEL_NOT_INSTALLED" || pf.PullCommand != "ollama pull granite4.1:3b" {
		t.Fatalf("expected MODEL_NOT_INSTALLED, got %+v", pf)
	}

	// 2. GRANITE_ACTIVE (Ollama up, model present)
	srvOK := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/tags":
			_ = json.NewEncoder(w).Encode(map[string]any{"models": []map[string]any{{"name": "granite4.1:3b"}}})
		case "/api/chat":
			_, _ = w.Write([]byte(`{malformed-json`))
		}
	}))
	defer srvOK.Close()

	cfg.AI.Endpoint = srvOK.URL
	bOK, _ := NewBackend(cfg.AI)
	pfOK := PreflightCheck(ctx, bOK, "granite4.1:3b", ".", 6)
	if pfOK.ExecutionMode != "GRANITE_ACTIVE" {
		t.Fatalf("expected GRANITE_ACTIVE, got %+v", pfOK)
	}

	// 3. Malformed /api/chat response returns explicit decode error
	ob := bOK.(*OllamaBackend)
	if _, err := ob.ChatWithTools(ctx, ChatRequest{Model: "granite4.1:3b"}); err == nil {
		t.Fatal("expected malformed /api/chat JSON error")
	}

	// 4. OLLAMA_UNAVAILABLE
	cfg.AI.Endpoint = "http://127.0.0.1:1"
	bDown, _ := NewBackend(cfg.AI)
	pfDown := PreflightCheck(ctx, bDown, "granite4.1:3b", ".", 6)
	if pfDown.ExecutionMode != "OLLAMA_UNAVAILABLE" {
		t.Fatalf("expected OLLAMA_UNAVAILABLE, got %+v", pfDown)
	}
}
