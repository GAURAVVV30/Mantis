package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/analyst"
	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/health"
	"github.com/GAURAVVV30/Mantis/internal/logger"
)

// BuildInfo carries build-time version metadata.
type BuildInfo struct {
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	Date      string `json:"date"`
	GoVersion string `json:"go_version"`
	Platform  string `json:"platform"`
}

// DefaultBuildInfo fills missing fields with runtime metadata.
func DefaultBuildInfo(version, commit, date string) BuildInfo {
	if version == "" {
		version = "0.1.0-dev"
	}
	if commit == "" {
		commit = "unknown"
	}
	if date == "" {
		date = "unknown"
	}
	return BuildInfo{
		Version:   version,
		Commit:    commit,
		Date:      date,
		GoVersion: runtime.Version(),
		Platform:  runtime.GOOS + "/" + runtime.GOARCH,
	}
}

// App is the Stage 1 MANTIS orchestrator application container.
type App struct {
	cfg       config.Config
	log       *slog.Logger
	build     BuildInfo
	health    *health.Manager
	lifecycle *Lifecycle
	server    *http.Server

	mu         sync.RWMutex
	listener   net.Listener
	boundAddr  string
	serveErrCh chan error
}

// New constructs and wires an App instance without starting network listeners.
func New(cfg config.Config, log *slog.Logger, build BuildInfo) (*App, error) {
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid configuration: %w", err)
	}
	if log == nil {
		var err error
		log, err = logger.New(cfg.Logging, os.Stdout)
		if err != nil {
			return nil, fmt.Errorf("initialize logger: %w", err)
		}
	}

	hm := health.NewManager(build.Version)
	lc := NewLifecycle()

	a := &App{
		cfg:        cfg,
		log:        logger.WithComponent(log, "app"),
		build:      build,
		health:     hm,
		lifecycle:  lc,
		serveErrCh: make(chan error, 1),
	}

	handler := http.Handler(hm.Mux())
	if analystSrv, err := analyst.NewServer(cfg, analyst.BuildMetadata{
		Version:  build.Version,
		Commit:   build.Commit,
		Platform: build.Platform,
	}, hm); err == nil {
		handler = analystSrv.Handler()
	}

	a.server = &http.Server{
		Addr:              cfg.Server.ListenAddr,
		Handler:           handler,
		ReadHeaderTimeout: cfg.Server.ReadHeaderTimeout,
		ReadTimeout:       cfg.Server.ReadTimeout,
		WriteTimeout:      cfg.Server.WriteTimeout,
		IdleTimeout:       cfg.Server.IdleTimeout,
		MaxHeaderBytes:    cfg.Server.MaxHeaderBytes,
	}

	hm.RegisterLiveness("process", func(context.Context) error {
		return nil
	})
	hm.RegisterReadiness("lifecycle", func(context.Context) error {
		if st := a.lifecycle.State(); st != StateRunning {
			return fmt.Errorf("lifecycle state is %s", st)
		}
		return nil
	})
	hm.RegisterReadiness("config", func(context.Context) error {
		return a.cfg.Validate()
	})

	if err := lc.Register(Hook{
		Name: "http-server",
		Start: func(ctx context.Context) error {
			return a.startHTTPServer(ctx)
		},
		Stop: func(ctx context.Context) error {
			return a.stopHTTPServer(ctx)
		},
	}); err != nil {
		return nil, fmt.Errorf("register http-server hook: %w", err)
	}

	return a, nil
}

// Health returns the application's health Manager.
func (a *App) Health() *health.Manager {
	return a.health
}

// Handler returns the HTTP handler serving health, analyst APIs, and embedded UI.
func (a *App) Handler() http.Handler {
	return a.server.Handler
}

// Lifecycle returns the application's Lifecycle state machine.
func (a *App) Lifecycle() *Lifecycle {
	return a.lifecycle
}

// ListenAddr returns the bound TCP address once the HTTP server has started.
func (a *App) ListenAddr() string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.boundAddr != "" {
		return a.boundAddr
	}
	return a.cfg.Server.ListenAddr
}

// Start initializes and starts the application components.
func (a *App) Start(ctx context.Context) error {
	a.log.Info("starting mantis orchestrator",
		slog.String("version", a.build.Version),
		slog.String("environment", a.cfg.App.Environment),
		slog.String("listen_addr", a.cfg.Server.ListenAddr),
		slog.Bool("offline_mode", a.cfg.Security.OfflineMode),
	)

	if err := a.lifecycle.Start(ctx); err != nil {
		return err
	}

	a.health.SetReady(true)
	a.log.Info("mantis orchestrator ready",
		slog.String("bound_addr", a.ListenAddr()),
		slog.String("state", string(a.lifecycle.State())),
	)
	return nil
}

// Shutdown marks the service not-ready and stops lifecycle hooks gracefully.
func (a *App) Shutdown(ctx context.Context) error {
	a.health.SetReady(false)
	a.log.Info("shutting down mantis orchestrator")

	err := a.lifecycle.Stop(ctx)
	if err != nil {
		a.log.Error("graceful shutdown encountered errors", slog.String("error", err.Error()))
		return err
	}

	a.log.Info("mantis orchestrator stopped", slog.String("state", string(a.lifecycle.State())))
	return nil
}

// Run starts the orchestrator, blocks until ctx is canceled or the HTTP server fails,
// and performs bounded graceful shutdown.
func (a *App) Run(ctx context.Context) error {
	if err := a.Start(ctx); err != nil {
		return err
	}

	var serveErr error
	select {
	case <-ctx.Done():
		a.log.Info("shutdown signal received")
	case err := <-a.serveErrCh:
		serveErr = err
		a.log.Error("http server exited unexpectedly", slog.String("error", err.Error()))
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), a.cfg.Server.ShutdownTimeout)
	defer cancel()

	shutdownErr := a.Shutdown(shutdownCtx)
	if serveErr != nil {
		return errors.Join(serveErr, shutdownErr)
	}
	return shutdownErr
}

func (a *App) startHTTPServer(ctx context.Context) error {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", a.cfg.Server.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen on %q: %w", a.cfg.Server.ListenAddr, err)
	}

	a.mu.Lock()
	a.listener = ln
	a.boundAddr = ln.Addr().String()
	a.mu.Unlock()

	go func() {
		if err := a.server.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			select {
			case a.serveErrCh <- err:
			default:
			}
		}
	}()

	return nil
}

func (a *App) stopHTTPServer(ctx context.Context) error {
	a.mu.RLock()
	ln := a.listener
	a.mu.RUnlock()

	if ln == nil {
		return nil
	}

	if err := a.server.Shutdown(ctx); err != nil {
		_ = a.server.Close()
		return fmt.Errorf("shutdown http server: %w", err)
	}
	return nil
}

// DoctorCheck describes one passive diagnostic check performed by `mantis doctor`.
type DoctorCheck struct {
	Name        string `json:"name"`
	Status      string `json:"status"` // pass, warn, fail, info
	Required    bool   `json:"required"`
	FutureStage string `json:"future_stage,omitempty"`
	Detail      string `json:"detail"`
}

// DoctorReport summarizes environment and configuration diagnostics.
type DoctorReport struct {
	Healthy bool          `json:"healthy"`
	Checks  []DoctorCheck `json:"checks"`
}

// RunDoctor executes passive Stage 1 foundation diagnostics and informational future-stage checks.
func RunDoctor(ctx context.Context, cfg config.Config, cfgPath string, loadErr error) DoctorReport {
	_ = ctx
	checks := make([]DoctorCheck, 0, 9)
	healthy := true

	checks = append(checks, DoctorCheck{
		Name:     "go_runtime",
		Status:   "pass",
		Required: true,
		Detail:   fmt.Sprintf("%s (%s/%s)", runtime.Version(), runtime.GOOS, runtime.GOARCH),
	})

	if loadErr != nil {
		healthy = false
		checks = append(checks, DoctorCheck{
			Name:     "config_load",
			Status:   "fail",
			Required: true,
			Detail:   loadErr.Error(),
		})
	} else {
		source := "defaults + env"
		if cfgPath != "" {
			source = cfgPath
		}
		if err := cfg.Validate(); err != nil {
			healthy = false
			checks = append(checks, DoctorCheck{
				Name:     "config_validation",
				Status:   "fail",
				Required: true,
				Detail:   err.Error(),
			})
		} else {
			checks = append(checks, DoctorCheck{
				Name:     "config_validation",
				Status:   "pass",
				Required: true,
				Detail:   fmt.Sprintf("valid (%s)", source),
			})
		}
	}

	if loadErr == nil {
		if cfg.Security.RequireLoopbackManagement && !cfg.Server.AllowNonLoopback {
			checks = append(checks, DoctorCheck{
				Name:     "management_bind_policy",
				Status:   "pass",
				Required: true,
				Detail:   fmt.Sprintf("loopback enforced (%s)", cfg.Server.ListenAddr),
			})
		} else {
			checks = append(checks, DoctorCheck{
				Name:     "management_bind_policy",
				Status:   "warn",
				Required: false,
				Detail:   fmt.Sprintf("non-loopback bind permitted (%s)", cfg.Server.ListenAddr),
			})
		}

		checks = append(checks, checkDir("storage_data_dir", cfg.Storage.DataDir))
		checks = append(checks, checkDir("storage_temp_dir", cfg.Storage.TempDir))
	}

	// Informational checks for future stages (never fail Stage 1 foundation).
	checks = append(checks,
		checkDevice("/dev/kvm", "kvm_device", "Stage 4"),
		checkBinary("firecracker", "firecracker_binary", "Stage 4"),
		checkBinary("inetsim", "inetsim_binary", "Stage 5"),
		checkBinary("ollama", "ollama_binary", "Stage 10"),
	)

	return DoctorReport{
		Healthy: healthy,
		Checks:  checks,
	}
}

func checkDir(name, dir string) DoctorCheck {
	info, err := os.Stat(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return DoctorCheck{
				Name:     name,
				Status:   "warn",
				Required: false,
				Detail:   fmt.Sprintf("directory %q does not exist yet", dir),
			}
		}
		return DoctorCheck{
			Name:     name,
			Status:   "warn",
			Required: false,
			Detail:   err.Error(),
		}
	}
	if !info.IsDir() {
		return DoctorCheck{
			Name:     name,
			Status:   "warn",
			Required: false,
			Detail:   fmt.Sprintf("%q exists but is not a directory", dir),
		}
	}
	return DoctorCheck{
		Name:     name,
		Status:   "pass",
		Required: false,
		Detail:   fmt.Sprintf("directory %q present", dir),
	}
}

func checkDevice(path, name, stage string) DoctorCheck {
	_, err := os.Stat(path)
	if err != nil {
		return DoctorCheck{
			Name:        name,
			Status:      "info",
			Required:    false,
			FutureStage: stage,
			Detail:      fmt.Sprintf("%s unavailable (optional in Stage 1)", path),
		}
	}
	return DoctorCheck{
		Name:        name,
		Status:      "pass",
		Required:    false,
		FutureStage: stage,
		Detail:      fmt.Sprintf("%s detected", path),
	}
}

func checkBinary(bin, name, stage string) DoctorCheck {
	path, err := exec.LookPath(bin)
	if err != nil {
		return DoctorCheck{
			Name:        name,
			Status:      "info",
			Required:    false,
			FutureStage: stage,
			Detail:      fmt.Sprintf("%s not found in PATH (optional in Stage 1)", bin),
		}
	}
	return DoctorCheck{
		Name:        name,
		Status:      "pass",
		Required:    false,
		FutureStage: stage,
		Detail:      fmt.Sprintf("%s found at %s", bin, path),
	}
}

// FormatDuration helper ensures consistent uptime/timeout rendering.
func FormatDuration(d time.Duration) string {
	return d.Round(time.Millisecond).String()
}
