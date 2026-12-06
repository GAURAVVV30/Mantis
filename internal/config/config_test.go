package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDefaultValid(t *testing.T) {
	cfg := Default()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Default().Validate() failed: %v", err)
	}
}

func TestLoadFromYAMLAndEnvOverrides(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	yamlContent := `
app:
  name: mantis-test
  environment: staging
server:
  listen_addr: 127.0.0.1:9090
  read_timeout: 12s
logging:
  level: warn
  format: text
storage:
  data_dir: ./var/data
  temp_dir: ./var/tmp
`
	if err := os.WriteFile(cfgPath, []byte(yamlContent), 0o600); err != nil {
		t.Fatalf("write temp config: %v", err)
	}

	env := map[string]string{
		"MANTIS_LOG_LEVEL":            "debug",
		"MANTIS_SERVER_LISTEN_ADDR":   "127.0.0.1:0",
		"MANTIS_SERVER_WRITE_TIMEOUT": "20s",
	}
	getenv := func(k string) string { return env[k] }

	cfg, err := Load(cfgPath, getenv)
	if err != nil {
		t.Fatalf("Load() failed: %v", err)
	}

	if cfg.App.Name != "mantis-test" {
		t.Errorf("App.Name = %q, want mantis-test", cfg.App.Name)
	}
	if cfg.App.Environment != "staging" {
		t.Errorf("App.Environment = %q, want staging", cfg.App.Environment)
	}
	if cfg.Server.ListenAddr != "127.0.0.1:0" {
		t.Errorf("Server.ListenAddr = %q, want 127.0.0.1:0", cfg.Server.ListenAddr)
	}
	if cfg.Server.ReadTimeout != 12*time.Second {
		t.Errorf("Server.ReadTimeout = %v, want 12s", cfg.Server.ReadTimeout)
	}
	if cfg.Server.WriteTimeout != 20*time.Second {
		t.Errorf("Server.WriteTimeout = %v, want 20s", cfg.Server.WriteTimeout)
	}
	if cfg.Logging.Level != "debug" {
		t.Errorf("Logging.Level = %q, want debug", cfg.Logging.Level)
	}
	if cfg.Logging.Format != "text" {
		t.Errorf("Logging.Format = %q, want text", cfg.Logging.Format)
	}
}

func TestLoadDerivesSamplesAndCasesFromDataDir(t *testing.T) {
	env := map[string]string{
		"MANTIS_DATA_DIR":         "/tmp/mantis-custom-data",
		"MANTIS_MAX_SAMPLE_BYTES": "4096",
	}
	cfg, err := Load("", func(k string) string { return env[k] })
	if err != nil {
		t.Fatalf("Load() failed: %v", err)
	}
	if cfg.Storage.SamplesDir != filepath.Join("/tmp/mantis-custom-data", "samples") {
		t.Errorf("SamplesDir = %q", cfg.Storage.SamplesDir)
	}
	if cfg.Storage.CasesDir != filepath.Join("/tmp/mantis-custom-data", "cases") {
		t.Errorf("CasesDir = %q", cfg.Storage.CasesDir)
	}
	if cfg.Storage.EvidenceDir != filepath.Join("/tmp/mantis-custom-data", "evidence") {
		t.Errorf("EvidenceDir = %q", cfg.Storage.EvidenceDir)
	}
	if cfg.Storage.RuntimeDir != filepath.Join("/tmp/mantis-custom-data", "runtime") {
		t.Errorf("RuntimeDir = %q", cfg.Storage.RuntimeDir)
	}
	if cfg.Storage.NetworkDir != filepath.Join("/tmp/mantis-custom-data", "network") {
		t.Errorf("NetworkDir = %q", cfg.Storage.NetworkDir)
	}
	if cfg.Storage.ExecutionDir != filepath.Join("/tmp/mantis-custom-data", "executions") {
		t.Errorf("ExecutionDir = %q", cfg.Storage.ExecutionDir)
	}
	if cfg.Storage.TelemetryDir != filepath.Join("/tmp/mantis-custom-data", "telemetry") {
		t.Errorf("TelemetryDir = %q", cfg.Storage.TelemetryDir)
	}
	if cfg.Storage.ProcessingDir != filepath.Join("/tmp/mantis-custom-data", "processing") {
		t.Errorf("ProcessingDir = %q", cfg.Storage.ProcessingDir)
	}
	if cfg.Ingestion.MaxSampleBytes != 4096 {
		t.Errorf("MaxSampleBytes = %d, want 4096", cfg.Ingestion.MaxSampleBytes)
	}
}

func TestLoadRejectsUnknownYAMLFields(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(cfgPath, []byte("unknown_field: true\n"), 0o600); err != nil {
		t.Fatalf("write temp config: %v", err)
	}

	_, err := Load(cfgPath, func(string) string { return "" })
	if err == nil {
		t.Fatal("expected error for unknown YAML field, got nil")
	}
}

func TestLoadRejectsMultipleYAMLDocuments(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "multi.yaml")
	content := "app:\n  name: mantis\n---\napp:\n  name: other\n"
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write temp config: %v", err)
	}

	_, err := Load(cfgPath, func(string) string { return "" })
	if err == nil {
		t.Fatal("expected error for multi-document YAML, got nil")
	}
}

func TestValidationSecurityPolicies(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*Config)
		wantErr string
	}{
		{
			name: "reject wildcard bind by default",
			mutate: func(c *Config) {
				c.Server.ListenAddr = "0.0.0.0:8080"
			},
			wantErr: "must be loopback",
		},
		{
			name: "reject non-loopback IP by default",
			mutate: func(c *Config) {
				c.Server.ListenAddr = "192.168.1.50:8080"
			},
			wantErr: "must be loopback",
		},
		{
			name: "allow non-loopback when explicitly permitted",
			mutate: func(c *Config) {
				c.Server.ListenAddr = "0.0.0.0:8080"
				c.Server.AllowNonLoopback = true
			},
			wantErr: "",
		},
		{
			name: "reject path traversal in data_dir",
			mutate: func(c *Config) {
				c.Storage.DataDir = "../escape"
			},
			wantErr: "traversal",
		},
		{
			name: "reject colliding data_dir and temp_dir",
			mutate: func(c *Config) {
				c.Storage.DataDir = "./shared"
				c.Storage.TempDir = "shared"
			},
			wantErr: "same path",
		},
		{
			name: "reject invalid log level",
			mutate: func(c *Config) {
				c.Logging.Level = "trace"
			},
			wantErr: "logging.level",
		},
		{
			name: "reject non-positive shutdown timeout",
			mutate: func(c *Config) {
				c.Server.ShutdownTimeout = 0
			},
			wantErr: "shutdown_timeout",
		},
		{
			name: "reject non-positive max_sample_bytes",
			mutate: func(c *Config) {
				c.Ingestion.MaxSampleBytes = 0
			},
			wantErr: "max_sample_bytes",
		},
		{
			name: "reject traversal in allowed_base_dir",
			mutate: func(c *Config) {
				c.Ingestion.AllowedBaseDir = "../outside"
			},
			wantErr: "traversal",
		},
		{
			name: "reject colliding samples_dir and cases_dir",
			mutate: func(c *Config) {
				c.Storage.SamplesDir = "./same"
				c.Storage.CasesDir = "./same"
			},
			wantErr: "same path",
		},
		{
			name: "reject non-positive max_evidence_bytes",
			mutate: func(c *Config) {
				c.Evidence.MaxEvidenceBytes = 0
			},
			wantErr: "max_evidence_bytes",
		},
		{
			name: "reject negative retention_days",
			mutate: func(c *Config) {
				c.Evidence.RetentionDays = -1
			},
			wantErr: "retention_days",
		},
		{
			name: "reject weaker or unknown sandbox runtime",
			mutate: func(c *Config) {
				c.Sandbox.Runtime = "docker"
			},
			wantErr: "sandbox.runtime",
		},
		{
			name: "reject jailer root uid",
			mutate: func(c *Config) {
				c.Sandbox.RequireJailer = true
				c.Sandbox.JailerUID = 0
			},
			wantErr: "jailer_uid",
		},
		{
			name: "reject max_vcpus below default_vcpus",
			mutate: func(c *Config) {
				c.Sandbox.DefaultVCPUs = 4
				c.Sandbox.MaxVCPUs = 2
			},
			wantErr: "max_vcpus",
		},
		{
			name: "reject unsupported firewall backend",
			mutate: func(c *Config) {
				c.Network.FirewallBackend = "ufw"
			},
			wantErr: "firewall_backend",
		},
		{
			name: "reject loopback network subnet_cidr",
			mutate: func(c *Config) {
				c.Network.SubnetCIDR = "127.0.0.0/24"
				c.Network.SimulationBindIP = "127.0.0.1"
			},
			wantErr: "loopback",
		},
		{
			name: "reject simulation_bind_ip outside subnet_cidr",
			mutate: func(c *Config) {
				c.Network.SimulationBindIP = "10.0.0.1"
			},
			wantErr: "within network.subnet_cidr",
		},
		{
			name: "reject unsupported allowed_service",
			mutate: func(c *Config) {
				c.Network.AllowedServices = []string{"ssh"}
			},
			wantErr: "unsupported service",
		},
		{
			name: "reject execution max_timeout below default_timeout",
			mutate: func(c *Config) {
				c.Execution.DefaultTimeout = 120 * 1e9
				c.Execution.MaxTimeout = 30 * 1e9
			},
			wantErr: "max_timeout",
		},
		{
			name: "reject unsupported telemetry source",
			mutate: func(c *Config) {
				c.Telemetry.EnabledSources = []string{"arbitrary_shell"}
			},
			wantErr: "unsupported source",
		},
		{
			name: "reject telemetry max_event_bytes above max_session_bytes",
			mutate: func(c *Config) {
				c.Telemetry.MaxEventBytes = 1024
				c.Telemetry.MaxSessionBytes = 512
			},
			wantErr: "max_event_bytes",
		},
		{
			name: "reject non-positive processing correlation_window",
			mutate: func(c *Config) {
				c.Processing.CorrelationWindow = 0
			},
			wantErr: "correlation_window",
		},
		{
			name: "reject online intel fetch in offline mode",
			mutate: func(c *Config) {
				c.Security.OfflineMode = true
				c.Intel.AllowOnlineFetch = true
			},
			wantErr: "allow_online_fetch",
		},
		{
			name: "reject intel max_feed_records below max_records_per_import",
			mutate: func(c *Config) {
				c.Intel.MaxRecordsPerImport = 100
				c.Intel.MaxFeedRecords = 50
			},
			wantErr: "max_feed_records",
		},
		{
			name: "reject non-loopback ai endpoint by default",
			mutate: func(c *Config) {
				c.AI.Endpoint = "https://api.openai.com/v1"
			},
			wantErr: "loopback",
		},
		{
			name: "reject unsupported ai backend",
			mutate: func(c *Config) {
				c.AI.Backend = "openai"
			},
			wantErr: "ai.backend",
		},
		{
			name: "reject non-positive attack max_dataset_bytes",
			mutate: func(c *Config) {
				c.Attack.MaxDatasetBytes = 0
			},
			wantErr: "attack.max_dataset_bytes",
		},
		{
			name: "reject non-positive risk min_observations",
			mutate: func(c *Config) {
				c.Risk.MinObservations = 0
			},
			wantErr: "risk.min_observations",
		},
		{
			name: "reject non-positive report max_report_bytes",
			mutate: func(c *Config) {
				c.Report.MaxReportBytes = 0
			},
			wantErr: "report.max_report_bytes",
		},
		{
			name: "reject unsupported intake archive format",
			mutate: func(c *Config) {
				c.Intake.AllowedFormats = []string{"rar"}
			},
			wantErr: "intake.allowed_formats",
		},
		{
			name: "reject guest_extract max_entry_bytes above max_total_extracted_bytes",
			mutate: func(c *Config) {
				c.GuestExtract.MaxEntryBytes = 1024
				c.GuestExtract.MaxTotalExtractedBytes = 512
			},
			wantErr: "guest_extract.max_entry_bytes",
		},
		{
			name: "reject static_analysis min_string_len below 2",
			mutate: func(c *Config) {
				c.StaticAnalysis.MinStringLen = 1
			},
			wantErr: "static_analysis.min_string_len",
		},
		{
			name: "reject detonation max_timeout below default_timeout",
			mutate: func(c *Config) {
				c.Detonation.DefaultTimeout = 60 * 1e9
				c.Detonation.MaxTimeout = 10 * 1e9
			},
			wantErr: "detonation.max_timeout",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Default()
			tc.mutate(&cfg)
			err := cfg.Validate()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.wantErr)
			}
		})
	}
}
