package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Load reads YAML configuration from path (if non-empty), applies MANTIS_*
// environment variable overrides, and validates the resulting Config.
func Load(path string, getenv func(string) string) (Config, error) {
	if getenv == nil {
		getenv = os.Getenv
	}

	cfg := Default()

	if path != "" {
		if err := decodeYAMLFile(path, &cfg); err != nil {
			return Config{}, err
		}
	}

	if err := applyEnvOverrides(&cfg, getenv); err != nil {
		return Config{}, err
	}

	def := Default()
	if cfg.Storage.DataDir != def.Storage.DataDir {
		if cfg.Storage.SamplesDir == def.Storage.SamplesDir {
			cfg.Storage.SamplesDir = filepath.Join(cfg.Storage.DataDir, "samples")
		}
		if cfg.Storage.CasesDir == def.Storage.CasesDir {
			cfg.Storage.CasesDir = filepath.Join(cfg.Storage.DataDir, "cases")
		}
		if cfg.Storage.EvidenceDir == def.Storage.EvidenceDir {
			cfg.Storage.EvidenceDir = filepath.Join(cfg.Storage.DataDir, "evidence")
		}
		if cfg.Storage.RuntimeDir == def.Storage.RuntimeDir {
			cfg.Storage.RuntimeDir = filepath.Join(cfg.Storage.DataDir, "runtime")
		}
		if cfg.Storage.NetworkDir == def.Storage.NetworkDir {
			cfg.Storage.NetworkDir = filepath.Join(cfg.Storage.DataDir, "network")
		}
		if cfg.Storage.ExecutionDir == def.Storage.ExecutionDir {
			cfg.Storage.ExecutionDir = filepath.Join(cfg.Storage.DataDir, "executions")
		}
		if cfg.Storage.TelemetryDir == def.Storage.TelemetryDir {
			cfg.Storage.TelemetryDir = filepath.Join(cfg.Storage.DataDir, "telemetry")
		}
		if cfg.Storage.ProcessingDir == def.Storage.ProcessingDir {
			cfg.Storage.ProcessingDir = filepath.Join(cfg.Storage.DataDir, "processing")
		}
		if cfg.Storage.IntelDir == def.Storage.IntelDir {
			cfg.Storage.IntelDir = filepath.Join(cfg.Storage.DataDir, "intel")
		}
		if cfg.Storage.AIDir == def.Storage.AIDir {
			cfg.Storage.AIDir = filepath.Join(cfg.Storage.DataDir, "ai")
		}
		if cfg.Storage.AttackDir == def.Storage.AttackDir {
			cfg.Storage.AttackDir = filepath.Join(cfg.Storage.DataDir, "attack")
		}
		if cfg.Storage.RiskDir == def.Storage.RiskDir {
			cfg.Storage.RiskDir = filepath.Join(cfg.Storage.DataDir, "risk")
		}
		if cfg.Storage.ReportDir == def.Storage.ReportDir {
			cfg.Storage.ReportDir = filepath.Join(cfg.Storage.DataDir, "reports")
		}
		if cfg.Storage.IntakeDir == def.Storage.IntakeDir {
			cfg.Storage.IntakeDir = filepath.Join(cfg.Storage.DataDir, "intake")
		}
		if cfg.Storage.DetonationDir == def.Storage.DetonationDir {
			cfg.Storage.DetonationDir = filepath.Join(cfg.Storage.DataDir, "detonation")
		}
		if cfg.Storage.KernelDir == def.Storage.KernelDir {
			cfg.Storage.KernelDir = filepath.Join(cfg.Storage.DataDir, "kernel")
		}
		if cfg.Storage.DataLakeDir == def.Storage.DataLakeDir {
			cfg.Storage.DataLakeDir = filepath.Join(cfg.Storage.DataDir, "datalake")
		}
		if cfg.Storage.AnalyticsDir == def.Storage.AnalyticsDir {
			cfg.Storage.AnalyticsDir = filepath.Join(cfg.Storage.DataDir, "analytics")
		}
	}

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}

	return cfg, nil
}

func decodeYAMLFile(path string, cfg *Config) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read config file %q: %w", path, err)
	}

	if len(bytes.TrimSpace(data)) == 0 {
		return nil
	}

	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)

	if err := dec.Decode(cfg); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return fmt.Errorf("parse yaml config %q: %w", path, err)
	}

	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return fmt.Errorf("parse yaml config %q: multiple YAML documents are not allowed", path)
		}
		return fmt.Errorf("parse yaml config %q: trailing content: %w", path, err)
	}

	return nil
}

func applyEnvOverrides(cfg *Config, getenv func(string) string) error {
	if v := strings.TrimSpace(getenv("MANTIS_APP_NAME")); v != "" {
		cfg.App.Name = v
	}
	if v := strings.TrimSpace(getenv("MANTIS_ENV")); v != "" {
		cfg.App.Environment = v
	}
	if v := strings.TrimSpace(getenv("MANTIS_APP_ENVIRONMENT")); v != "" {
		cfg.App.Environment = v
	}

	if v := strings.TrimSpace(getenv("MANTIS_SERVER_LISTEN_ADDR")); v != "" {
		cfg.Server.ListenAddr = v
	}
	if err := applyBoolEnv(getenv, "MANTIS_SERVER_ALLOW_NON_LOOPBACK", &cfg.Server.AllowNonLoopback); err != nil {
		return err
	}
	if err := applyDurationEnv(getenv, "MANTIS_SERVER_READ_HEADER_TIMEOUT", &cfg.Server.ReadHeaderTimeout); err != nil {
		return err
	}
	if err := applyDurationEnv(getenv, "MANTIS_SERVER_READ_TIMEOUT", &cfg.Server.ReadTimeout); err != nil {
		return err
	}
	if err := applyDurationEnv(getenv, "MANTIS_SERVER_WRITE_TIMEOUT", &cfg.Server.WriteTimeout); err != nil {
		return err
	}
	if err := applyDurationEnv(getenv, "MANTIS_SERVER_IDLE_TIMEOUT", &cfg.Server.IdleTimeout); err != nil {
		return err
	}
	if err := applyDurationEnv(getenv, "MANTIS_SERVER_SHUTDOWN_TIMEOUT", &cfg.Server.ShutdownTimeout); err != nil {
		return err
	}
	if err := applyIntEnv(getenv, "MANTIS_SERVER_MAX_HEADER_BYTES", &cfg.Server.MaxHeaderBytes); err != nil {
		return err
	}

	if v := strings.TrimSpace(getenv("MANTIS_LOG_LEVEL")); v != "" {
		cfg.Logging.Level = v
	}
	if v := strings.TrimSpace(getenv("MANTIS_LOG_FORMAT")); v != "" {
		cfg.Logging.Format = v
	}
	if err := applyBoolEnv(getenv, "MANTIS_LOG_ADD_SOURCE", &cfg.Logging.AddSource); err != nil {
		return err
	}

	if v := strings.TrimSpace(getenv("MANTIS_DATA_DIR")); v != "" {
		cfg.Storage.DataDir = v
	}
	if v := strings.TrimSpace(getenv("MANTIS_TEMP_DIR")); v != "" {
		cfg.Storage.TempDir = v
	}
	if v := strings.TrimSpace(getenv("MANTIS_SAMPLES_DIR")); v != "" {
		cfg.Storage.SamplesDir = v
	}
	if v := strings.TrimSpace(getenv("MANTIS_CASES_DIR")); v != "" {
		cfg.Storage.CasesDir = v
	}
	if v := strings.TrimSpace(getenv("MANTIS_EVIDENCE_DIR")); v != "" {
		cfg.Storage.EvidenceDir = v
	}
	if v := strings.TrimSpace(getenv("MANTIS_RUNTIME_DIR")); v != "" {
		cfg.Storage.RuntimeDir = v
	}
	if v := strings.TrimSpace(getenv("MANTIS_NETWORK_DIR")); v != "" {
		cfg.Storage.NetworkDir = v
	}
	if v := strings.TrimSpace(getenv("MANTIS_EXECUTION_DIR")); v != "" {
		cfg.Storage.ExecutionDir = v
	}
	if v := strings.TrimSpace(getenv("MANTIS_TELEMETRY_DIR")); v != "" {
		cfg.Storage.TelemetryDir = v
	}
	if v := strings.TrimSpace(getenv("MANTIS_PROCESSING_DIR")); v != "" {
		cfg.Storage.ProcessingDir = v
	}
	if v := strings.TrimSpace(getenv("MANTIS_INTEL_DIR")); v != "" {
		cfg.Storage.IntelDir = v
	}
	if v := strings.TrimSpace(getenv("MANTIS_AI_DIR")); v != "" {
		cfg.Storage.AIDir = v
	}
	if v := strings.TrimSpace(getenv("MANTIS_ATTACK_DIR")); v != "" {
		cfg.Storage.AttackDir = v
	}
	if v := strings.TrimSpace(getenv("MANTIS_RISK_DIR")); v != "" {
		cfg.Storage.RiskDir = v
	}
	if v := strings.TrimSpace(getenv("MANTIS_REPORT_DIR")); v != "" {
		cfg.Storage.ReportDir = v
	}
	if v := strings.TrimSpace(getenv("MANTIS_INTAKE_DIR")); v != "" {
		cfg.Storage.IntakeDir = v
	}
	if v := strings.TrimSpace(getenv("MANTIS_DETONATION_DIR")); v != "" {
		cfg.Storage.DetonationDir = v
	}
	if v := strings.TrimSpace(getenv("MANTIS_KERNEL_DIR")); v != "" {
		cfg.Storage.KernelDir = v
	}
	if v := strings.TrimSpace(getenv("MANTIS_DATALAKE_DIR")); v != "" {
		cfg.Storage.DataLakeDir = v
	}
	if v := strings.TrimSpace(getenv("MANTIS_ANALYTICS_DIR")); v != "" {
		cfg.Storage.AnalyticsDir = v
	}

	if err := applyInt64Env(getenv, "MANTIS_MAX_SAMPLE_BYTES", &cfg.Ingestion.MaxSampleBytes); err != nil {
		return err
	}
	if err := applyBoolEnv(getenv, "MANTIS_ALLOW_EMPTY_SAMPLES", &cfg.Ingestion.AllowEmptySamples); err != nil {
		return err
	}
	if v := strings.TrimSpace(getenv("MANTIS_ALLOWED_BASE_DIR")); v != "" {
		cfg.Ingestion.AllowedBaseDir = v
	}

	if err := applyInt64Env(getenv, "MANTIS_MAX_EVIDENCE_BYTES", &cfg.Evidence.MaxEvidenceBytes); err != nil {
		return err
	}
	if err := applyIntEnv(getenv, "MANTIS_EVIDENCE_RETENTION_DAYS", &cfg.Evidence.RetentionDays); err != nil {
		return err
	}

	if v := strings.TrimSpace(getenv("MANTIS_SANDBOX_RUNTIME")); v != "" {
		cfg.Sandbox.Runtime = v
	}
	if v := strings.TrimSpace(getenv("MANTIS_SANDBOX_FIRECRACKER_BIN")); v != "" {
		cfg.Sandbox.FirecrackerBin = v
	}
	if v := strings.TrimSpace(getenv("MANTIS_SANDBOX_JAILER_BIN")); v != "" {
		cfg.Sandbox.JailerBin = v
	}
	if err := applyBoolEnv(getenv, "MANTIS_SANDBOX_REQUIRE_JAILER", &cfg.Sandbox.RequireJailer); err != nil {
		return err
	}
	if v := strings.TrimSpace(getenv("MANTIS_SANDBOX_KERNEL_PATH")); v != "" {
		cfg.Sandbox.KernelPath = v
	}
	if v := strings.TrimSpace(getenv("MANTIS_SANDBOX_ROOTFS_PATH")); v != "" {
		cfg.Sandbox.RootfsPath = v
	}
	if err := applyIntEnv(getenv, "MANTIS_SANDBOX_DEFAULT_VCPUS", &cfg.Sandbox.DefaultVCPUs); err != nil {
		return err
	}
	if err := applyIntEnv(getenv, "MANTIS_SANDBOX_DEFAULT_MEMORY_MB", &cfg.Sandbox.DefaultMemoryMB); err != nil {
		return err
	}
	if err := applyIntEnv(getenv, "MANTIS_SANDBOX_MAX_VCPUS", &cfg.Sandbox.MaxVCPUs); err != nil {
		return err
	}
	if err := applyIntEnv(getenv, "MANTIS_SANDBOX_MAX_MEMORY_MB", &cfg.Sandbox.MaxMemoryMB); err != nil {
		return err
	}
	if err := applyIntEnv(getenv, "MANTIS_SANDBOX_MAX_DISK_MB", &cfg.Sandbox.MaxDiskMB); err != nil {
		return err
	}
	if err := applyDurationEnv(getenv, "MANTIS_SANDBOX_STARTUP_TIMEOUT", &cfg.Sandbox.StartupTimeout); err != nil {
		return err
	}
	if err := applyDurationEnv(getenv, "MANTIS_SANDBOX_SHUTDOWN_TIMEOUT", &cfg.Sandbox.ShutdownTimeout); err != nil {
		return err
	}
	if err := applyDurationEnv(getenv, "MANTIS_SANDBOX_API_TIMEOUT", &cfg.Sandbox.APITimeout); err != nil {
		return err
	}
	if err := applyBoolEnv(getenv, "MANTIS_SANDBOX_DISABLE_SMT", &cfg.Sandbox.DisableSMT); err != nil {
		return err
	}

	if err := applyBoolEnv(getenv, "MANTIS_NETWORK_ISOLATION_REQUIRED", &cfg.Network.IsolationRequired); err != nil {
		return err
	}
	if v := strings.TrimSpace(getenv("MANTIS_NETWORK_FIREWALL_BACKEND")); v != "" {
		cfg.Network.FirewallBackend = v
	}
	if v := strings.TrimSpace(getenv("MANTIS_NETWORK_SUBNET_CIDR")); v != "" {
		cfg.Network.SubnetCIDR = v
	}
	if v := strings.TrimSpace(getenv("MANTIS_NETWORK_SIMULATION_BIND_IP")); v != "" {
		cfg.Network.SimulationBindIP = v
	}
	if v := strings.TrimSpace(getenv("MANTIS_NETWORK_INETSIM_BIN")); v != "" {
		cfg.Network.INetSimBin = v
	}
	if v := strings.TrimSpace(getenv("MANTIS_NETWORK_INETSIM_CONFIG_PATH")); v != "" {
		cfg.Network.INetSimConfigPath = v
	}
	if v := strings.TrimSpace(getenv("MANTIS_NETWORK_ALLOWED_SERVICES")); v != "" {
		parts := strings.Split(v, ",")
		svcs := make([]string, 0, len(parts))
		for _, p := range parts {
			if trimmed := strings.TrimSpace(p); trimmed != "" {
				svcs = append(svcs, trimmed)
			}
		}
		cfg.Network.AllowedServices = svcs
	}
	if err := applyDurationEnv(getenv, "MANTIS_NETWORK_STARTUP_TIMEOUT", &cfg.Network.StartupTimeout); err != nil {
		return err
	}
	if err := applyDurationEnv(getenv, "MANTIS_NETWORK_SHUTDOWN_TIMEOUT", &cfg.Network.ShutdownTimeout); err != nil {
		return err
	}
	if err := applyDurationEnv(getenv, "MANTIS_NETWORK_VERIFY_TIMEOUT", &cfg.Network.VerifyTimeout); err != nil {
		return err
	}

	if err := applyDurationEnv(getenv, "MANTIS_EXECUTION_DEFAULT_TIMEOUT", &cfg.Execution.DefaultTimeout); err != nil {
		return err
	}
	if err := applyDurationEnv(getenv, "MANTIS_EXECUTION_MAX_TIMEOUT", &cfg.Execution.MaxTimeout); err != nil {
		return err
	}
	if err := applyInt64Env(getenv, "MANTIS_EXECUTION_MAX_STAGING_BYTES", &cfg.Execution.MaxStagingBytes); err != nil {
		return err
	}
	if err := applyInt64Env(getenv, "MANTIS_EXECUTION_MAX_ARTIFACT_BYTES", &cfg.Execution.MaxArtifactBytes); err != nil {
		return err
	}
	if err := applyBoolEnv(getenv, "MANTIS_EXECUTION_ALLOW_CONCURRENT_PER_CASE", &cfg.Execution.AllowConcurrentPerCase); err != nil {
		return err
	}

	if err := applyBoolEnv(getenv, "MANTIS_TELEMETRY_ENABLED", &cfg.Telemetry.Enabled); err != nil {
		return err
	}
	if err := applyIntEnv(getenv, "MANTIS_TELEMETRY_BUFFER_CAPACITY", &cfg.Telemetry.BufferCapacity); err != nil {
		return err
	}
	if err := applyIntEnv(getenv, "MANTIS_TELEMETRY_MAX_EVENT_BYTES", &cfg.Telemetry.MaxEventBytes); err != nil {
		return err
	}
	if err := applyInt64Env(getenv, "MANTIS_TELEMETRY_MAX_SESSION_BYTES", &cfg.Telemetry.MaxSessionBytes); err != nil {
		return err
	}
	if err := applyIntEnv(getenv, "MANTIS_TELEMETRY_MAX_EVENTS_PER_SEC", &cfg.Telemetry.MaxEventsPerSec); err != nil {
		return err
	}
	if err := applyDurationEnv(getenv, "MANTIS_TELEMETRY_FLUSH_INTERVAL", &cfg.Telemetry.FlushInterval); err != nil {
		return err
	}
	if err := applyDurationEnv(getenv, "MANTIS_TELEMETRY_SHUTDOWN_TIMEOUT", &cfg.Telemetry.ShutdownTimeout); err != nil {
		return err
	}
	if err := applyIntEnv(getenv, "MANTIS_TELEMETRY_MAX_CONCURRENT_SESSIONS", &cfg.Telemetry.MaxConcurrentSessions); err != nil {
		return err
	}

	if err := applyInt64Env(getenv, "MANTIS_PROCESSING_MAX_INPUT_BYTES", &cfg.Processing.MaxInputBytes); err != nil {
		return err
	}
	if err := applyIntEnv(getenv, "MANTIS_PROCESSING_MAX_EVENTS", &cfg.Processing.MaxEvents); err != nil {
		return err
	}
	if err := applyIntEnv(getenv, "MANTIS_PROCESSING_MAX_LINE_BYTES", &cfg.Processing.MaxLineBytes); err != nil {
		return err
	}
	if err := applyIntEnv(getenv, "MANTIS_PROCESSING_MAX_DERIVED_RECORDS", &cfg.Processing.MaxDerivedRecords); err != nil {
		return err
	}
	if err := applyDurationEnv(getenv, "MANTIS_PROCESSING_CORRELATION_WINDOW", &cfg.Processing.CorrelationWindow); err != nil {
		return err
	}
	if err := applyDurationEnv(getenv, "MANTIS_PROCESSING_MAX_CLOCK_SKEW", &cfg.Processing.MaxClockSkew); err != nil {
		return err
	}
	if err := applyDurationEnv(getenv, "MANTIS_PROCESSING_TIMEOUT", &cfg.Processing.ProcessingTimeout); err != nil {
		return err
	}
	if err := applyIntEnv(getenv, "MANTIS_PROCESSING_MAX_CONCURRENT_JOBS", &cfg.Processing.MaxConcurrentJobs); err != nil {
		return err
	}

	if err := applyInt64Env(getenv, "MANTIS_INTEL_MAX_IMPORT_BYTES", &cfg.Intel.MaxImportBytes); err != nil {
		return err
	}
	if err := applyIntEnv(getenv, "MANTIS_INTEL_MAX_RECORDS_PER_IMPORT", &cfg.Intel.MaxRecordsPerImport); err != nil {
		return err
	}
	if err := applyIntEnv(getenv, "MANTIS_INTEL_MAX_FEED_RECORDS", &cfg.Intel.MaxFeedRecords); err != nil {
		return err
	}
	if err := applyIntEnv(getenv, "MANTIS_INTEL_MAX_STRING_LEN", &cfg.Intel.MaxStringLen); err != nil {
		return err
	}
	if err := applyBoolEnv(getenv, "MANTIS_INTEL_ALLOW_ONLINE_FETCH", &cfg.Intel.AllowOnlineFetch); err != nil {
		return err
	}
	if err := applyBoolEnv(getenv, "MANTIS_INTEL_REQUIRE_VERIFIED_SOURCES", &cfg.Intel.RequireVerifiedSources); err != nil {
		return err
	}

	if v := strings.TrimSpace(getenv("MANTIS_AI_BACKEND")); v != "" {
		cfg.AI.Backend = v
	}
	if v := strings.TrimSpace(getenv("MANTIS_AI_ENDPOINT")); v != "" {
		cfg.AI.Endpoint = v
	}
	if err := applyBoolEnv(getenv, "MANTIS_AI_ALLOW_NON_LOOPBACK", &cfg.AI.AllowNonLoopback); err != nil {
		return err
	}
	if v := strings.TrimSpace(getenv("MANTIS_AI_MODEL")); v != "" {
		cfg.AI.Model = v
	}
	if v := strings.TrimSpace(getenv("MANTIS_AI_MODEL_VERSION")); v != "" {
		cfg.AI.ModelVersion = v
	}
	if err := applyIntEnv(getenv, "MANTIS_AI_MAX_CONTEXT_TOKENS", &cfg.AI.MaxContextTokens); err != nil {
		return err
	}
	if err := applyIntEnv(getenv, "MANTIS_AI_MAX_PROMPT_BYTES", &cfg.AI.MaxPromptBytes); err != nil {
		return err
	}
	if err := applyIntEnv(getenv, "MANTIS_AI_MAX_RESPONSE_BYTES", &cfg.AI.MaxResponseBytes); err != nil {
		return err
	}
	if err := applyIntEnv(getenv, "MANTIS_AI_MAX_RETRIEVED_ITEMS", &cfg.AI.MaxRetrievedItems); err != nil {
		return err
	}
	if err := applyIntEnv(getenv, "MANTIS_AI_MAX_EVIDENCE_ITEM_BYTES", &cfg.AI.MaxEvidenceItemBytes); err != nil {
		return err
	}
	if err := applyDurationEnv(getenv, "MANTIS_AI_ANALYSIS_TIMEOUT", &cfg.AI.AnalysisTimeout); err != nil {
		return err
	}
	if err := applyIntEnv(getenv, "MANTIS_AI_MAX_CONCURRENT_ANALYSES", &cfg.AI.MaxConcurrentAnalyses); err != nil {
		return err
	}

	if err := applyInt64Env(getenv, "MANTIS_ATTACK_MAX_DATASET_BYTES", &cfg.Attack.MaxDatasetBytes); err != nil {
		return err
	}
	if err := applyIntEnv(getenv, "MANTIS_ATTACK_MAX_TECHNIQUES", &cfg.Attack.MaxTechniques); err != nil {
		return err
	}
	if err := applyBoolEnv(getenv, "MANTIS_ATTACK_ALLOW_AI_SUGGESTIONS", &cfg.Attack.AllowAISuggest); err != nil {
		return err
	}
	if err := applyIntEnv(getenv, "MANTIS_RISK_MIN_OBSERVATIONS", &cfg.Risk.MinObservations); err != nil {
		return err
	}
	if err := applyBoolEnv(getenv, "MANTIS_RISK_ALLOW_STALE_INTEL", &cfg.Risk.AllowStaleIntel); err != nil {
		return err
	}

	if err := applyInt64Env(getenv, "MANTIS_REPORT_MAX_BYTES", &cfg.Report.MaxReportBytes); err != nil {
		return err
	}
	if err := applyIntEnv(getenv, "MANTIS_REPORT_MAX_FINDINGS", &cfg.Report.MaxFindings); err != nil {
		return err
	}
	if err := applyIntEnv(getenv, "MANTIS_REPORT_MAX_EVENTS_SUMMARY", &cfg.Report.MaxEventsSummary); err != nil {
		return err
	}

	if err := applyInt64Env(getenv, "MANTIS_INTAKE_MAX_UPLOAD_BYTES", &cfg.Intake.MaxUploadBytes); err != nil {
		return err
	}
	if err := applyBoolEnv(getenv, "MANTIS_INTAKE_ALLOW_ENCRYPTED", &cfg.Intake.AllowEncrypted); err != nil {
		return err
	}
	if err := applyIntEnv(getenv, "MANTIS_INTAKE_MAX_ARCHIVE_ENTRIES", &cfg.Intake.MaxArchiveEntries); err != nil {
		return err
	}
	if err := applyInt64Env(getenv, "MANTIS_INTAKE_MAX_DECLARED_UNCOMPRESSED_BYTES", &cfg.Intake.MaxDeclaredUncompressedBytes); err != nil {
		return err
	}
	if err := applyIntEnv(getenv, "MANTIS_INTAKE_TRANSFER_CHUNK_BYTES", &cfg.Intake.TransferChunkBytes); err != nil {
		return err
	}
	if err := applyDurationEnv(getenv, "MANTIS_INTAKE_TRANSFER_TIMEOUT", &cfg.Intake.TransferTimeout); err != nil {
		return err
	}
	if err := applyIntEnv(getenv, "MANTIS_INTAKE_MAX_TRANSFER_RETRIES", &cfg.Intake.MaxTransferRetries); err != nil {
		return err
	}

	if err := applyInt64Env(getenv, "MANTIS_GUEST_EXTRACT_MAX_TOTAL_BYTES", &cfg.GuestExtract.MaxTotalExtractedBytes); err != nil {
		return err
	}
	if err := applyInt64Env(getenv, "MANTIS_GUEST_EXTRACT_MAX_ENTRY_BYTES", &cfg.GuestExtract.MaxEntryBytes); err != nil {
		return err
	}
	if err := applyIntEnv(getenv, "MANTIS_GUEST_EXTRACT_MAX_ENTRIES", &cfg.GuestExtract.MaxEntries); err != nil {
		return err
	}
	if err := applyIntEnv(getenv, "MANTIS_GUEST_EXTRACT_MAX_NESTED_DEPTH", &cfg.GuestExtract.MaxNestedDepth); err != nil {
		return err
	}
	if err := applyDurationEnv(getenv, "MANTIS_GUEST_EXTRACT_TIMEOUT", &cfg.GuestExtract.ProcessingTimeout); err != nil {
		return err
	}

	if err := applyInt64Env(getenv, "MANTIS_STATIC_MAX_ARTIFACT_BYTES", &cfg.StaticAnalysis.MaxArtifactBytes); err != nil {
		return err
	}
	if err := applyIntEnv(getenv, "MANTIS_STATIC_MAX_STRINGS", &cfg.StaticAnalysis.MaxStrings); err != nil {
		return err
	}
	if err := applyIntEnv(getenv, "MANTIS_STATIC_MIN_STRING_LEN", &cfg.StaticAnalysis.MinStringLen); err != nil {
		return err
	}
	if err := applyDurationEnv(getenv, "MANTIS_STATIC_PER_ARTIFACT_TIMEOUT", &cfg.StaticAnalysis.PerArtifactTimeout); err != nil {
		return err
	}
	if err := applyIntEnv(getenv, "MANTIS_STATIC_MAX_CONCURRENT", &cfg.StaticAnalysis.MaxConcurrentAnalyzers); err != nil {
		return err
	}

	if err := applyIntEnv(getenv, "MANTIS_DETONATION_MAX_CONCURRENT_JOBS", &cfg.Detonation.MaxConcurrentJobs); err != nil {
		return err
	}
	if err := applyDurationEnv(getenv, "MANTIS_DETONATION_DEFAULT_TIMEOUT", &cfg.Detonation.DefaultTimeout); err != nil {
		return err
	}
	if err := applyDurationEnv(getenv, "MANTIS_DETONATION_MAX_TIMEOUT", &cfg.Detonation.MaxTimeout); err != nil {
		return err
	}
	if err := applyBoolEnv(getenv, "MANTIS_DETONATION_REQUIRE_VERIFIED_ISOLATION", &cfg.Detonation.RequireVerifiedIsolation); err != nil {
		return err
	}
	if v := strings.TrimSpace(getenv("MANTIS_KERNEL_DEFAULT_PROFILE_ID")); v != "" {
		cfg.Kernel.DefaultProfileID = v
	}
	if err := applyIntEnv(getenv, "MANTIS_KERNEL_MAX_CONCURRENT_JOBS", &cfg.Kernel.MaxConcurrentJobs); err != nil {
		return err
	}
	if err := applyDurationEnv(getenv, "MANTIS_KERNEL_DEFAULT_TIMEOUT", &cfg.Kernel.DefaultTimeout); err != nil {
		return err
	}
	if err := applyDurationEnv(getenv, "MANTIS_KERNEL_MAX_TIMEOUT", &cfg.Kernel.MaxTimeout); err != nil {
		return err
	}
	if err := applyBoolEnv(getenv, "MANTIS_KERNEL_REQUIRE_VERIFIED_ISOLATION", &cfg.Kernel.RequireVerifiedIsolation); err != nil {
		return err
	}
	if err := applyBoolEnv(getenv, "MANTIS_KERNEL_REQUIRE_COMPATIBILITY_CHECK", &cfg.Kernel.RequireCompatibilityCheck); err != nil {
		return err
	}
	if err := applyIntEnv(getenv, "MANTIS_DATALAKE_QUEUE_CAPACITY", &cfg.DataLake.QueueCapacity); err != nil {
		return err
	}
	if err := applyIntEnv(getenv, "MANTIS_DATALAKE_BATCH_SIZE", &cfg.DataLake.BatchSize); err != nil {
		return err
	}
	if v := strings.TrimSpace(getenv("MANTIS_DATALAKE_COMPRESSION")); v != "" {
		cfg.DataLake.Compression = v
	}
	if v := strings.TrimSpace(getenv("MANTIS_ANALYTICS_ENGINE_MODE")); v != "" {
		cfg.Analytics.EngineMode = v
	}
	if err := applyIntEnv(getenv, "MANTIS_ANALYTICS_MEMORY_LIMIT_MB", &cfg.Analytics.MemoryLimitMB); err != nil {
		return err
	}
	if err := applyDurationEnv(getenv, "MANTIS_ANALYTICS_QUERY_TIMEOUT", &cfg.Analytics.QueryTimeout); err != nil {
		return err
	}
	if err := applyIntEnv(getenv, "MANTIS_ANALYTICS_MAX_RESULT_ROWS", &cfg.Analytics.MaxResultRows); err != nil {
		return err
	}

	if err := applyBoolEnv(getenv, "MANTIS_OFFLINE_MODE", &cfg.Security.OfflineMode); err != nil {
		return err
	}
	if err := applyBoolEnv(getenv, "MANTIS_REQUIRE_LOOPBACK_MANAGEMENT", &cfg.Security.RequireLoopbackManagement); err != nil {
		return err
	}

	return nil
}

func applyBoolEnv(getenv func(string) string, key string, dst *bool) error {
	v := strings.TrimSpace(getenv(key))
	if v == "" {
		return nil
	}
	parsed, err := strconv.ParseBool(v)
	if err != nil {
		return fmt.Errorf("invalid boolean for %s (%q): %w", key, v, err)
	}
	*dst = parsed
	return nil
}

func applyIntEnv(getenv func(string) string, key string, dst *int) error {
	v := strings.TrimSpace(getenv(key))
	if v == "" {
		return nil
	}
	parsed, err := strconv.Atoi(v)
	if err != nil {
		return fmt.Errorf("invalid integer for %s (%q): %w", key, v, err)
	}
	*dst = parsed
	return nil
}

func applyInt64Env(getenv func(string) string, key string, dst *int64) error {
	v := strings.TrimSpace(getenv(key))
	if v == "" {
		return nil
	}
	parsed, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return fmt.Errorf("invalid int64 for %s (%q): %w", key, v, err)
	}
	*dst = parsed
	return nil
}

func applyDurationEnv(getenv func(string) string, key string, dst *time.Duration) error {
	v := strings.TrimSpace(getenv(key))
	if v == "" {
		return nil
	}
	parsed, err := time.ParseDuration(v)
	if err != nil {
		return fmt.Errorf("invalid duration for %s (%q): %w", key, v, err)
	}
	*dst = parsed
	return nil
}
