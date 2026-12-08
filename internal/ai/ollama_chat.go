package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"syscall"

	"github.com/GAURAVVV30/Mantis/internal/config"
)

// ErrModelPolicyViolation indicates an attempt to use an unapproved LLM model.
var ErrModelPolicyViolation = errors.New("MODEL_POLICY_VIOLATION: only granite4.1:3b is permitted")

// ValidateModelPolicy enforces the Stage 28 single-model policy (granite4.1:3b ONLY).
func ValidateModelPolicy(model string) error {
	if strings.TrimSpace(model) != config.ApprovedGraniteModel {
		return fmt.Errorf("%w: got %q", ErrModelPolicyViolation, model)
	}
	return nil
}

// ChatToolSpec mirrors Ollama /api/chat tool schema without creating an import cycle.
type ChatToolSpec struct {
	Type     string           `json:"type"`
	Function ChatToolFunction `json:"function"`
}

// ChatToolFunction defines the function name, description, and JSON Schema parameters.
type ChatToolFunction struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Parameters  map[string]any `json:"parameters"`
}

// ChatMessage represents a message in Ollama /api/chat conversations.
type ChatMessage struct {
	Role      string     `json:"role"` // system, user, assistant, tool
	Content   string     `json:"content"`
	ToolCalls []ToolCall `json:"tool_calls,omitempty"`
}

// ToolCall represents a Granite tool invocation proposed via Ollama /api/chat.
type ToolCall struct {
	Function ToolCallFunction `json:"function"`
}

// ToolCallFunction carries the function name and JSON arguments proposed by Granite.
type ToolCallFunction struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

// ChatRequest carries conversation history and allowlisted tool specs to Granite.
type ChatRequest struct {
	Model            string         `json:"model"`
	Messages         []ChatMessage  `json:"messages"`
	Tools            []ChatToolSpec `json:"tools,omitempty"`
	Temperature      float64        `json:"temperature"`
	MaxContextTokens int            `json:"max_context_tokens"`
	MaxResponseBytes int            `json:"max_response_bytes"`
}

// ChatResponse returns Granite's assistant message (content and/or tool_calls).
type ChatResponse struct {
	Model      string      `json:"model"`
	Message    ChatMessage `json:"message"`
	Done       bool        `json:"done"`
	DoneReason string      `json:"done_reason,omitempty"`
}

// ChatClient abstracts Granite /api/chat tool-calling for live Ollama or controlled test mocks.
type ChatClient interface {
	ChatWithTools(ctx context.Context, req ChatRequest) (ChatResponse, error)
}

// ChatWithTools invokes local Ollama POST /api/chat with native Granite tool calling.
func (b *OllamaBackend) ChatWithTools(ctx context.Context, req ChatRequest) (ChatResponse, error) {
	if err := ValidateModelPolicy(req.Model); err != nil {
		return ChatResponse{}, err
	}
	body := map[string]any{
		"model":    req.Model,
		"messages": req.Messages,
		"tools":    req.Tools,
		"stream":   false,
		"options": map[string]any{
			"temperature": req.Temperature,
			"num_ctx":     req.MaxContextTokens,
		},
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return ChatResponse{}, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, b.endpoint+"/api/chat", bytes.NewReader(payload))
	if err != nil {
		return ChatResponse{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := b.client.Do(httpReq)
	if err != nil {
		return ChatResponse{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return ChatResponse{}, fmt.Errorf("ollama /api/chat status %d: %s", resp.StatusCode, strings.TrimSpace(string(errBody)))
	}

	limit := int64(req.MaxResponseBytes)
	if limit <= 0 {
		limit = 64 * 1024
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	if err != nil {
		return ChatResponse{}, err
	}
	var out ChatResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return ChatResponse{}, fmt.Errorf("decode ollama /api/chat response: %w", err)
	}
	return out, nil
}

// ModelPreflightReport summarizes local Ollama & model readiness without auto-downloading.
type ModelPreflightReport struct {
	Endpoint        string `json:"endpoint"`
	Model           string `json:"model"`
	ExecutionMode   string `json:"execution_mode"` // GRANITE_ACTIVE, OLLAMA_UNAVAILABLE, MODEL_NOT_INSTALLED, MODEL_LOAD_FAILED
	OllamaReachable bool   `json:"ollama_reachable"`
	ModelAvailable  bool   `json:"model_available"`
	FreeDiskGB      uint64 `json:"free_disk_gb"`
	PullCommand     string `json:"pull_command,omitempty"`
	Detail          string `json:"detail"`
}

// PreflightCheck verifies Ollama availability, model presence, and free disk space without downloading.
func PreflightCheck(ctx context.Context, b Backend, model, storageDir string, minDiskGB uint64) ModelPreflightReport {
	rep := ModelPreflightReport{
		Model:         model,
		ExecutionMode: "OLLAMA_UNAVAILABLE",
	}
	if err := ValidateModelPolicy(model); err != nil {
		rep.ExecutionMode = "MODEL_POLICY_VIOLATION"
		rep.Detail = err.Error()
		return rep
	}
	if b != nil {
		rep.Endpoint = b.Endpoint()
	}
	var st syscall.Statfs_t
	if storageDir == "" {
		storageDir = "."
	}
	if err := syscall.Statfs(storageDir, &st); err == nil {
		rep.FreeDiskGB = (st.Bavail * uint64(st.Bsize)) / (1024 * 1024 * 1024)
	}
	if b == nil {
		rep.Detail = "AI backend not configured"
		return rep
	}
	avail, loaded, ver, msg := b.CheckAvailability(ctx, model)
	rep.OllamaReachable = avail
	rep.ModelAvailable = loaded
	if loaded {
		rep.ExecutionMode = "GRANITE_ACTIVE"
		rep.Detail = fmt.Sprintf("model %s available (version=%s)", model, ver)
		return rep
	}
	rep.PullCommand = "ollama pull " + model
	if !avail {
		rep.ExecutionMode = "OLLAMA_UNAVAILABLE"
		rep.Detail = fmt.Sprintf("Ollama unreachable (%s); start with 'ollama serve' and pull model manually if disk >= %dGB", msg, minDiskGB)
	} else {
		rep.ExecutionMode = "MODEL_NOT_INSTALLED"
		rep.Detail = fmt.Sprintf("model %s missing locally; run '%s' (free_disk=%dGB, min_required=%dGB)", model, rep.PullCommand, rep.FreeDiskGB, minDiskGB)
	}
	return rep
}
