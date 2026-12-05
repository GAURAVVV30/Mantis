package logger

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/GAURAVVV30/Mantis/internal/config"
)

func TestNewJSONLogger(t *testing.T) {
	var buf bytes.Buffer
	log, err := New(config.LoggingConfig{
		Level:  "debug",
		Format: "json",
	}, &buf)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	WithComponent(log, "test-comp").Debug("hello", "k", "v")

	var record map[string]any
	if err := json.Unmarshal(buf.Bytes(), &record); err != nil {
		t.Fatalf("expected valid JSON log line, got %q: %v", buf.String(), err)
	}
	if record["service"] != "mantis" {
		t.Errorf("service = %v, want mantis", record["service"])
	}
	if record["component"] != "test-comp" {
		t.Errorf("component = %v, want test-comp", record["component"])
	}
	if record["msg"] != "hello" {
		t.Errorf("msg = %v, want hello", record["msg"])
	}
}

func TestNewTextLoggerAndErrors(t *testing.T) {
	var buf bytes.Buffer
	log, err := New(config.LoggingConfig{
		Level:  "info",
		Format: "text",
	}, &buf)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	log.Info("started")
	if !strings.Contains(buf.String(), "msg=started") {
		t.Errorf("unexpected text log output: %q", buf.String())
	}

	if _, err := New(config.LoggingConfig{Level: "invalid", Format: "json"}, &buf); err == nil {
		t.Fatal("expected error for invalid log level")
	}
	if _, err := New(config.LoggingConfig{Level: "info", Format: "xml"}, &buf); err == nil {
		t.Fatal("expected error for invalid log format")
	}
}
