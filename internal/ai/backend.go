package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/config"
)

// ModelInfo describes a locally available model reported by the inference backend.
type ModelInfo struct {
	Name       string    `json:"name"`
	Version    string    `json:"version,omitempty"`
	SizeBytes  int64     `json:"size_bytes,omitempty"`
	ModifiedAt time.Time `json:"modified_at,omitempty"`
	Family     string    `json:"family,omitempty"`
}

// GenerateRequest carries bounded prompts and inference parameters to a local backend.
type GenerateRequest struct {
	Model            string
	SystemPrompt     string
	UserPrompt       string
	Temperature      float64
	MaxContextTokens int
	MaxResponseBytes int
}

// GenerateResponse holds raw model output and observed model metadata.
type GenerateResponse struct {
	Model        string
	ModelVersion string
	RawOutput    string
	DoneReason   string
}

// Backend abstracts local model inference (Ollama or llama.cpp HTTP server) without cloud fallback.
type Backend interface {
	Name() string
	Endpoint() string
	CheckAvailability(ctx context.Context, model string) (available bool, loaded bool, modelVersion string, message string)
	ListModels(ctx context.Context) ([]ModelInfo, error)
	Generate(ctx context.Context, req GenerateRequest) (GenerateResponse, error)
}

// NewBackend constructs the configured local inference backend.
func NewBackend(cfg config.AIConfig) (Backend, error) {
	endpoint := strings.TrimRight(strings.TrimSpace(cfg.Endpoint), "/")
	if endpoint == "" {
		return nil, errors.New("ai.endpoint must not be empty")
	}
	if !cfg.AllowNonLoopback {
		u, err := url.Parse(endpoint)
		if err != nil {
			return nil, fmt.Errorf("invalid ai.endpoint %q: %w", endpoint, err)
		}
		host := u.Hostname()
		if host != "localhost" {
			ip := net.ParseIP(host)
			if ip == nil || !ip.IsLoopback() {
				return nil, fmt.Errorf("ai.endpoint host %q must be loopback when allow_non_loopback is false", host)
			}
		}
	}
	client := &http.Client{
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return errors.New("HTTP redirects are disabled for local AI backend")
		},
	}

	switch strings.ToLower(strings.TrimSpace(cfg.Backend)) {
	case "ollama":
		return &OllamaBackend{endpoint: endpoint, client: client}, nil
	case "llamacpp":
		return &LlamaCppBackend{endpoint: endpoint, client: client}, nil
	default:
		return nil, fmt.Errorf("unsupported local AI backend %q", cfg.Backend)
	}
}

// OllamaBackend talks to a local Ollama HTTP API (default http://127.0.0.1:11434).
type OllamaBackend struct {
	endpoint string
	client   *http.Client
}

func (b *OllamaBackend) Name() string     { return "ollama" }
func (b *OllamaBackend) Endpoint() string { return b.endpoint }

func (b *OllamaBackend) ListModels(ctx context.Context) ([]ModelInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, b.endpoint+"/api/tags", nil)
	if err != nil {
		return nil, err
	}
	resp, err := b.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("connect to ollama %s: %w", b.endpoint, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ollama /api/tags returned HTTP %d", resp.StatusCode)
	}

	var payload struct {
		Models []struct {
			Name       string    `json:"name"`
			Digest     string    `json:"digest"`
			Size       int64     `json:"size"`
			ModifiedAt time.Time `json:"modified_at"`
			Details    struct {
				Family string `json:"family"`
			} `json:"details"`
		} `json:"models"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&payload); err != nil {
		return nil, fmt.Errorf("decode ollama /api/tags: %w", err)
	}

	out := make([]ModelInfo, 0, len(payload.Models))
	for _, m := range payload.Models {
		out = append(out, ModelInfo{
			Name:       m.Name,
			Version:    m.Digest,
			SizeBytes:  m.Size,
			ModifiedAt: m.ModifiedAt,
			Family:     m.Details.Family,
		})
	}
	return out, nil
}

func (b *OllamaBackend) CheckAvailability(ctx context.Context, model string) (bool, bool, string, string) {
	models, err := b.ListModels(ctx)
	if err != nil {
		return false, false, "", fmt.Sprintf("ollama unavailable at %s: %v", b.endpoint, err)
	}
	target := strings.TrimSpace(model)
	for _, m := range models {
		if m.Name == target || strings.TrimSuffix(m.Name, ":latest") == target {
			return true, true, m.Version, fmt.Sprintf("ollama ready; model %q available locally", m.Name)
		}
	}
	return true, false, "", fmt.Sprintf("ollama reachable, but model %q is not present locally (run 'ollama pull %s' manually if authorized)", target, target)
}

func (b *OllamaBackend) Generate(ctx context.Context, req GenerateRequest) (GenerateResponse, error) {
	if err := ValidateModelPolicy(req.Model); err != nil {
		return GenerateResponse{}, err
	}
	bodyMap := map[string]any{
		"model":  req.Model,
		"stream": false,
		"format": "json",
		"messages": []map[string]string{
			{"role": "system", "content": req.SystemPrompt},
			{"role": "user", "content": req.UserPrompt},
		},
		"options": map[string]any{
			"temperature": req.Temperature,
			"num_ctx":     req.MaxContextTokens,
		},
	}
	rawBody, err := json.Marshal(bodyMap)
	if err != nil {
		return GenerateResponse{}, err
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, b.endpoint+"/api/chat", bytes.NewReader(rawBody))
	if err != nil {
		return GenerateResponse{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := b.client.Do(httpReq)
	if err != nil {
		return GenerateResponse{}, fmt.Errorf("ollama /api/chat failed: %w", err)
	}
	defer resp.Body.Close()

	limit := int64(req.MaxResponseBytes)*2 + 4096
	if limit < 8192 {
		limit = 8192
	}
	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	if err != nil {
		return GenerateResponse{}, fmt.Errorf("read ollama response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return GenerateResponse{}, fmt.Errorf("ollama /api/chat returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}

	var decoded struct {
		Model      string `json:"model"`
		DoneReason string `json:"done_reason"`
		Message    struct {
			Content string `json:"content"`
		} `json:"message"`
	}
	if err := json.Unmarshal(respBytes, &decoded); err != nil {
		return GenerateResponse{}, fmt.Errorf("decode ollama /api/chat response: %w", err)
	}
	if strings.TrimSpace(decoded.Model) != "" {
		if err := ValidateModelPolicy(decoded.Model); err != nil {
			return GenerateResponse{}, err
		}
	}
	return GenerateResponse{
		Model:      decoded.Model,
		RawOutput:  decoded.Message.Content,
		DoneReason: decoded.DoneReason,
	}, nil
}

// LlamaCppBackend talks to a local llama.cpp OpenAI-compatible HTTP server.
type LlamaCppBackend struct {
	endpoint string
	client   *http.Client
}

func (b *LlamaCppBackend) Name() string     { return "llamacpp" }
func (b *LlamaCppBackend) Endpoint() string { return b.endpoint }

func (b *LlamaCppBackend) ListModels(ctx context.Context) ([]ModelInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, b.endpoint+"/v1/models", nil)
	if err != nil {
		return nil, err
	}
	resp, err := b.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("connect to llama.cpp %s: %w", b.endpoint, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("llama.cpp /v1/models returned HTTP %d", resp.StatusCode)
	}

	var payload struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&payload); err != nil {
		return nil, fmt.Errorf("decode llama.cpp /v1/models: %w", err)
	}
	out := make([]ModelInfo, 0, len(payload.Data))
	for _, m := range payload.Data {
		out = append(out, ModelInfo{Name: m.ID})
	}
	return out, nil
}

func (b *LlamaCppBackend) CheckAvailability(ctx context.Context, model string) (bool, bool, string, string) {
	models, err := b.ListModels(ctx)
	if err != nil {
		return false, false, "", fmt.Sprintf("llama.cpp unavailable at %s: %v", b.endpoint, err)
	}
	for _, m := range models {
		if m.Name == model || len(models) == 1 {
			return true, true, "", fmt.Sprintf("llama.cpp ready; model %q loaded", m.Name)
		}
	}
	return true, false, "", fmt.Sprintf("llama.cpp reachable, but model %q not listed", model)
}

func (b *LlamaCppBackend) Generate(ctx context.Context, req GenerateRequest) (GenerateResponse, error) {
	bodyMap := map[string]any{
		"model":       req.Model,
		"temperature": req.Temperature,
		"messages": []map[string]string{
			{"role": "system", "content": req.SystemPrompt},
			{"role": "user", "content": req.UserPrompt},
		},
	}
	rawBody, err := json.Marshal(bodyMap)
	if err != nil {
		return GenerateResponse{}, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, b.endpoint+"/v1/chat/completions", bytes.NewReader(rawBody))
	if err != nil {
		return GenerateResponse{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := b.client.Do(httpReq)
	if err != nil {
		return GenerateResponse{}, fmt.Errorf("llama.cpp /v1/chat/completions failed: %w", err)
	}
	defer resp.Body.Close()

	limit := int64(req.MaxResponseBytes)*2 + 4096
	if limit < 8192 {
		limit = 8192
	}
	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	if err != nil {
		return GenerateResponse{}, fmt.Errorf("read llama.cpp response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return GenerateResponse{}, fmt.Errorf("llama.cpp returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}

	var decoded struct {
		Model   string `json:"model"`
		Choices []struct {
			FinishReason string `json:"finish_reason"`
			Message      struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(respBytes, &decoded); err != nil {
		return GenerateResponse{}, fmt.Errorf("decode llama.cpp response: %w", err)
	}
	if len(decoded.Choices) == 0 {
		return GenerateResponse{}, errors.New("llama.cpp returned zero choices")
	}
	return GenerateResponse{
		Model:      decoded.Model,
		RawOutput:  decoded.Choices[0].Message.Content,
		DoneReason: decoded.Choices[0].FinishReason,
	}, nil
}
