package app

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/logger"
)

func TestLifecycleOrderAndRollback(t *testing.T) {
	lc := NewLifecycle()
	var events []string

	_ = lc.Register(Hook{
		Name: "first",
		Start: func(context.Context) error {
			events = append(events, "start:first")
			return nil
		},
		Stop: func(context.Context) error {
			events = append(events, "stop:first")
			return nil
		},
	})
	_ = lc.Register(Hook{
		Name: "second",
		Start: func(context.Context) error {
			events = append(events, "start:second")
			return nil
		},
		Stop: func(context.Context) error {
			events = append(events, "stop:second")
			return nil
		},
	})

	if err := lc.Start(context.Background()); err != nil {
		t.Fatalf("Start() failed: %v", err)
	}
	if lc.State() != StateRunning {
		t.Fatalf("State() = %s, want running", lc.State())
	}
	if err := lc.Stop(context.Background()); err != nil {
		t.Fatalf("Stop() failed: %v", err)
	}
	if lc.State() != StateStopped {
		t.Fatalf("State() = %s, want stopped", lc.State())
	}

	want := []string{"start:first", "start:second", "stop:second", "stop:first"}
	if !slices.Equal(events, want) {
		t.Errorf("events = %v, want %v", events, want)
	}

	// Rollback on partial startup failure.
	lc2 := NewLifecycle()
	var rbEvents []string
	_ = lc2.Register(Hook{
		Name:  "ok",
		Start: func(context.Context) error { rbEvents = append(rbEvents, "start:ok"); return nil },
		Stop:  func(context.Context) error { rbEvents = append(rbEvents, "stop:ok"); return nil },
	})
	_ = lc2.Register(Hook{
		Name:  "fail",
		Start: func(context.Context) error { return errors.New("boom") },
	})

	if err := lc2.Start(context.Background()); err == nil {
		t.Fatal("expected Start() error on failing hook")
	}
	if lc2.State() != StateFailed {
		t.Errorf("State() = %s, want failed", lc2.State())
	}
	if !slices.Equal(rbEvents, []string{"start:ok", "stop:ok"}) {
		t.Errorf("rollback events = %v, want [start:ok stop:ok]", rbEvents)
	}
}

func TestAppRunAndGracefulShutdown(t *testing.T) {
	cfg := config.Default()
	cfg.Server.ListenAddr = "127.0.0.1:0"
	cfg.Server.ShutdownTimeout = 2 * time.Second

	log, err := logger.New(cfg.Logging, io.Discard)
	if err != nil {
		t.Fatalf("logger.New() failed: %v", err)
	}

	a, err := New(cfg, log, DefaultBuildInfo("0.1.0-test", "abc123", "2026-12-05"))
	if err != nil {
		t.Fatalf("app.New() failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- a.Run(ctx)
	}()

	// Wait until server is ready.
	var baseURL string
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if a.Lifecycle().State() == StateRunning && a.Health().IsReady() {
			baseURL = "http://" + a.ListenAddr()
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if baseURL == "" {
		t.Fatal("app did not reach running/ready state in time")
	}

	tr := &http.Transport{}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Timeout:   2 * time.Second,
		Transport: tr,
	}

	resp, err := client.Get(baseURL + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz failed: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("GET /healthz status = %d, want 200", resp.StatusCode)
	}

	resp, err = client.Get(baseURL + "/readyz")
	if err != nil {
		t.Fatalf("GET /readyz failed: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("GET /readyz status = %d, want 200", resp.StatusCode)
	}

	client.CloseIdleConnections()
	cancel()

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("App.Run() returned error on shutdown: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("App.Run() did not shut down within timeout")
	}

	if a.Lifecycle().State() != StateStopped {
		t.Errorf("final lifecycle state = %s, want stopped", a.Lifecycle().State())
	}
	if a.Health().IsReady() {
		t.Error("expected Health.IsReady() to be false after shutdown")
	}
}

func TestRunDoctor(t *testing.T) {
	cfg := config.Default()
	report := RunDoctor(context.Background(), cfg, "", nil)
	if !report.Healthy {
		t.Fatalf("expected Healthy=true for default config, got checks: %+v", report.Checks)
	}

	badReport := RunDoctor(context.Background(), config.Config{}, "missing.yaml", errors.New("not found"))
	if badReport.Healthy {
		t.Fatal("expected Healthy=false when config load failed")
	}
}
