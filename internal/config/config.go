package config

import "time"

// ApprovedGraniteModel is the sole permitted LLM model identifier under Stage 28 policy.
const ApprovedGraniteModel = "granite4.1:3b"

// Config holds orchestrator configuration values.
type Config struct {
	App            AppConfig            `yaml:"app"`
	Server         ServerConfig         `yaml:"server"`
	Logging        LoggingConfig        `yaml:"logging"`
	Storage        StorageConfig        `yaml:"storage"`
	Ingestion      IngestionConfig      `yaml:"ingestion"`
	Evidence       EvidenceConfig       `yaml:"evidence"`
	Sandbox        SandboxConfig        `yaml:"sandbox"`
	Network        NetworkConfig        `yaml:"network"`
	Execution      ExecutionConfig      `yaml:"execution"`
	Telemetry      TelemetryConfig      `yaml:"telemetry"`
	Processing     ProcessingConfig     `yaml:"processing"`
	Intel          IntelConfig          `yaml:"intel"`
	AI             AIConfig             `yaml:"ai"`
	Attack         AttackConfig         `yaml:"attack"`
	Risk           RiskConfig           `yaml:"risk"`
	Report         ReportConfig         `yaml:"report"`
	Intake         IntakeConfig         `yaml:"intake"`
	GuestExtract   GuestExtractConfig   `yaml:"guest_extract"`
	StaticAnalysis StaticAnalysisConfig `yaml:"static_analysis"`
	Detonation     DetonationConfig     `yaml:"detonation"`
	Kernel         KernelConfig         `yaml:"kernel"`
	DataLake       DataLakeConfig       `yaml:"datalake"`
	Analytics      AnalyticsConfig      `yaml:"analytics"`
	Security       SecurityConfig       `yaml:"security"`
}

// AppConfig defines application identity and environment settings.
type AppConfig struct {
	Name        string `yaml:"name"`
	Environment string `yaml:"environment"`
}

// ServerConfig defines local management HTTP server settings.
type ServerConfig struct {
	ListenAddr        string        `yaml:"listen_addr"`
	AllowNonLoopback  bool          `yaml:"allow_non_loopback"`
	ReadHeaderTimeout time.Duration `yaml:"read_header_timeout"`
	ReadTimeout       time.Duration `yaml:"read_timeout"`
	WriteTimeout      time.Duration `yaml:"write_timeout"`
	IdleTimeout       time.Duration `yaml:"idle_timeout"`
	ShutdownTimeout   time.Duration `yaml:"shutdown_timeout"`
	MaxHeaderBytes    int           `yaml:"max_header_bytes"`
}

// LoggingConfig defines structured logging configuration.
type LoggingConfig struct {
	Level     string `yaml:"level"`
	Format    string `yaml:"format"`
	AddSource bool   `yaml:"add_source"`
}

// StorageConfig defines local directory paths used by the orchestrator.
type StorageConfig struct {
	DataDir       string `yaml:"data_dir"`
	TempDir       string `yaml:"temp_dir"`
	SamplesDir    string `yaml:"samples_dir"`
	CasesDir      string `yaml:"cases_dir"`
	EvidenceDir   string `yaml:"evidence_dir"`
	RuntimeDir    string `yaml:"runtime_dir"`
	NetworkDir    string `yaml:"network_dir"`
	ExecutionDir  string `yaml:"execution_dir"`
	TelemetryDir  string `yaml:"telemetry_dir"`
	ProcessingDir string `yaml:"processing_dir"`
	IntelDir      string `yaml:"intel_dir"`
	AIDir         string `yaml:"ai_dir"`
	AttackDir     string `yaml:"attack_dir"`
	RiskDir       string `yaml:"risk_dir"`
	ReportDir     string `yaml:"report_dir"`
	IntakeDir     string `yaml:"intake_dir"`
	DetonationDir string `yaml:"detonation_dir"`
	KernelDir     string `yaml:"kernel_dir"`
	DataLakeDir   string `yaml:"datalake_dir"`
	AnalyticsDir  string `yaml:"analytics_dir"`
}

// IngestionConfig defines Stage 2 sample ingestion limits and path policies.
type IngestionConfig struct {
	MaxSampleBytes    int64  `yaml:"max_sample_bytes"`
	AllowEmptySamples bool   `yaml:"allow_empty_samples"`
	AllowedBaseDir    string `yaml:"allowed_base_dir"`
}

// EvidenceConfig defines Stage 3 evidence storage limits and retention configuration.
type EvidenceConfig struct {
	MaxEvidenceBytes int64 `yaml:"max_evidence_bytes"`
	RetentionDays    int   `yaml:"retention_days"`
}

// SandboxConfig defines Stage 4 microVM runtime and Firecracker configuration.
type SandboxConfig struct {
	Runtime         string        `yaml:"runtime"`
	FirecrackerBin  string        `yaml:"firecracker_bin"`
	JailerBin       string        `yaml:"jailer_bin"`
	RequireJailer   bool          `yaml:"require_jailer"`
	JailerUID       int           `yaml:"jailer_uid"`
	JailerGID       int           `yaml:"jailer_gid"`
	KernelPath      string        `yaml:"kernel_path"`
	RootfsPath      string        `yaml:"rootfs_path"`
	KernelArgs      string        `yaml:"kernel_args"`
	DefaultVCPUs    int           `yaml:"default_vcpus"`
	DefaultMemoryMB int           `yaml:"default_memory_mb"`
	MaxVCPUs        int           `yaml:"max_vcpus"`
	MaxMemoryMB     int           `yaml:"max_memory_mb"`
	MaxDiskMB       int           `yaml:"max_disk_mb"`
	StartupTimeout  time.Duration `yaml:"startup_timeout"`
	ShutdownTimeout time.Duration `yaml:"shutdown_timeout"`
	APITimeout      time.Duration `yaml:"api_timeout"`
	DisableSMT      bool          `yaml:"disable_smt"`
	CgroupParent    string        `yaml:"cgroup_parent"`
}

// NetworkConfig defines Stage 5 isolated analysis network and INetSim settings.
type NetworkConfig struct {
	IsolationRequired bool          `yaml:"isolation_required"`
	FirewallBackend   string        `yaml:"firewall_backend"`
	SubnetCIDR        string        `yaml:"subnet_cidr"`
	SimulationBindIP  string        `yaml:"simulation_bind_ip"`
	IPBinary          string        `yaml:"ip_binary"`
	NFTBinary         string        `yaml:"nft_binary"`
	INetSimBin        string        `yaml:"inetsim_bin"`
	INetSimConfigPath string        `yaml:"inetsim_config_path"`
	AllowedServices   []string      `yaml:"allowed_services"`
	StartupTimeout    time.Duration `yaml:"startup_timeout"`
	ShutdownTimeout   time.Duration `yaml:"shutdown_timeout"`
	VerifyTimeout     time.Duration `yaml:"verify_timeout"`
	ResourcePrefix    string        `yaml:"resource_prefix"`
	VerifyOnProvision bool          `yaml:"verify_on_provision"`
}

// ExecutionConfig defines Stage 6 controlled detonation timeouts and bounds.
type ExecutionConfig struct {
	DefaultTimeout         time.Duration `yaml:"default_timeout"`
	MaxTimeout             time.Duration `yaml:"max_timeout"`
	MaxStagingBytes        int64         `yaml:"max_staging_bytes"`
	MaxArtifactBytes       int64         `yaml:"max_artifact_bytes"`
	AllowConcurrentPerCase bool          `yaml:"allow_concurrent_per_case"`
}

// TelemetryConfig defines Stage 7 bounded telemetry collection settings.
type TelemetryConfig struct {
	Enabled               bool          `yaml:"enabled"`
	BufferCapacity        int           `yaml:"buffer_capacity"`
	MaxEventBytes         int           `yaml:"max_event_bytes"`
	MaxSessionBytes       int64         `yaml:"max_session_bytes"`
	MaxEventsPerSec       int           `yaml:"max_events_per_sec"`
	FlushInterval         time.Duration `yaml:"flush_interval"`
	ShutdownTimeout       time.Duration `yaml:"shutdown_timeout"`
	MaxConcurrentSessions int           `yaml:"max_concurrent_sessions"`
	RequireGuestAuth      bool          `yaml:"require_guest_auth"`
	EnabledSources        []string      `yaml:"enabled_sources"`
}

// ProcessingConfig defines Stage 8 telemetry normalization and correlation limits.
type ProcessingConfig struct {
	MaxInputBytes     int64         `yaml:"max_input_bytes"`
	MaxEvents         int           `yaml:"max_events"`
	MaxLineBytes      int           `yaml:"max_line_bytes"`
	MaxDerivedRecords int           `yaml:"max_derived_records"`
	CorrelationWindow time.Duration `yaml:"correlation_window"`
	MaxClockSkew      time.Duration `yaml:"max_clock_skew"`
	ProcessingTimeout time.Duration `yaml:"processing_timeout"`
	MaxConcurrentJobs int           `yaml:"max_concurrent_jobs"`
}

// IntelConfig defines offline-first threat intelligence knowledge base limits (Stage 9).
type IntelConfig struct {
	MaxImportBytes         int64 `yaml:"max_import_bytes"`
	MaxRecordsPerImport    int   `yaml:"max_records_per_import"`
	MaxFeedRecords         int   `yaml:"max_feed_records"`
	MaxStringLen           int   `yaml:"max_string_len"`
	AllowOnlineFetch       bool  `yaml:"allow_online_fetch"`
	RequireVerifiedSources bool  `yaml:"require_verified_sources"`
}

// AIConfig defines local AI inference and bounded RAG settings (Stage 10).
type AIConfig struct {
	Backend               string        `yaml:"backend"`
	Endpoint              string        `yaml:"endpoint"`
	AllowNonLoopback      bool          `yaml:"allow_non_loopback"`
	Model                 string        `yaml:"model"`
	ModelVersion          string        `yaml:"model_version"`
	PromptVersion         string        `yaml:"prompt_version"`
	RetrievalVersion      string        `yaml:"retrieval_version"`
	Temperature           float64       `yaml:"temperature"`
	MaxContextTokens      int           `yaml:"max_context_tokens"`
	MaxPromptBytes        int           `yaml:"max_prompt_bytes"`
	MaxResponseBytes      int           `yaml:"max_response_bytes"`
	MaxRetrievedItems     int           `yaml:"max_retrieved_items"`
	MaxEvidenceItemBytes  int           `yaml:"max_evidence_item_bytes"`
	AnalysisTimeout       time.Duration `yaml:"analysis_timeout"`
	MaxConcurrentAnalyses int           `yaml:"max_concurrent_analyses"`
}

// AttackConfig defines Stage 11 local MITRE ATT&CK dataset and mapping bounds.
type AttackConfig struct {
	MaxDatasetBytes int64  `yaml:"max_dataset_bytes"`
	MaxTechniques   int    `yaml:"max_techniques"`
	RuleVersion     string `yaml:"rule_version"`
	AllowAISuggest  bool   `yaml:"allow_ai_suggestions"`
}

// RiskConfig defines Stage 11 explainable risk assessment model settings.
type RiskConfig struct {
	ModelVersion       string `yaml:"model_version"`
	MinObservations    int    `yaml:"min_observations"`
	AllowStaleIntel    bool   `yaml:"allow_stale_intel"`
	MaxFactorsPerScore int    `yaml:"max_factors_per_score"`
}

// ReportConfig defines Stage 12 XML forensic report generation and validation bounds.
type ReportConfig struct {
	SchemaVersion    string `yaml:"schema_version"`
	GeneratorVersion string `yaml:"generator_version"`
	MaxReportBytes   int64  `yaml:"max_report_bytes"`
	MaxFindings      int    `yaml:"max_findings"`
	MaxEventsSummary int    `yaml:"max_events_summary"`
}

// IntakeConfig defines Stage 17 compressed archive intake and controlled guest transfer bounds.
type IntakeConfig struct {
	MaxUploadBytes               int64         `yaml:"max_upload_bytes"`
	AllowedFormats               []string      `yaml:"allowed_formats"`
	AllowEncrypted               bool          `yaml:"allow_encrypted"`
	MaxArchiveEntries            int           `yaml:"max_archive_entries"`
	MaxDeclaredUncompressedBytes int64         `yaml:"max_declared_uncompressed_bytes"`
	TransferChunkBytes           int           `yaml:"transfer_chunk_bytes"`
	TransferTimeout              time.Duration `yaml:"transfer_timeout"`
	MaxTransferRetries           int           `yaml:"max_transfer_retries"`
}

// GuestExtractConfig defines Stage 18 hard resource limits enforced inside the disposable guest.
type GuestExtractConfig struct {
	MaxTotalExtractedBytes int64         `yaml:"max_total_extracted_bytes"`
	MaxEntryBytes          int64         `yaml:"max_entry_bytes"`
	MaxEntries             int           `yaml:"max_entries"`
	MaxDirectoryDepth      int           `yaml:"max_directory_depth"`
	MaxNestedDepth         int           `yaml:"max_nested_depth"`
	MaxNestedArchives      int           `yaml:"max_nested_archives"`
	ProcessingTimeout      time.Duration `yaml:"processing_timeout"`
}

// StaticAnalysisConfig defines Stage 19 bounded static analysis limits inside the guest.
type StaticAnalysisConfig struct {
	MaxArtifactBytes       int64         `yaml:"max_artifact_bytes"`
	MaxStrings             int           `yaml:"max_strings"`
	MinStringLen           int           `yaml:"min_string_len"`
	MaxStringOutputBytes   int           `yaml:"max_string_output_bytes"`
	PerArtifactTimeout     time.Duration `yaml:"per_artifact_timeout"`
	MaxConcurrentAnalyzers int           `yaml:"max_concurrent_analyzers"`
}

// DetonationConfig defines Stage 20 controlled dynamic analysis and detonation limits.
type DetonationConfig struct {
	PolicyVersion            string        `yaml:"policy_version"`
	DefaultMode              string        `yaml:"default_mode"`
	MaxConcurrentJobs        int           `yaml:"max_concurrent_jobs"`
	DefaultTimeout           time.Duration `yaml:"default_timeout"`
	MaxTimeout               time.Duration `yaml:"max_timeout"`
	RequireVerifiedIsolation bool          `yaml:"require_verified_isolation"`
	AbortOnTelemetryLoss     bool          `yaml:"abort_on_telemetry_loss"`
}

// KernelConfig defines Stage 21 kernel malware analysis profile and containment limits.
type KernelConfig struct {
	DefaultProfileID          string        `yaml:"default_profile_id"`
	MaxConcurrentJobs         int           `yaml:"max_concurrent_jobs"`
	DefaultTimeout            time.Duration `yaml:"default_timeout"`
	MaxTimeout                time.Duration `yaml:"max_timeout"`
	RequireVerifiedIsolation  bool          `yaml:"require_verified_isolation"`
	RequireCompatibilityCheck bool          `yaml:"require_compatibility_check"`
}

// DataLakeConfig defines Stage 22 telemetry data lake and Parquet storage bounds.
type DataLakeConfig struct {
	SchemaVersion           string `yaml:"schema_version"`
	QueueCapacity           int    `yaml:"queue_capacity"`
	BatchSize               int    `yaml:"batch_size"`
	MaxRowsPerRowGroup      int    `yaml:"max_rows_per_row_group"`
	MaxFileBytes            int64  `yaml:"max_file_bytes"`
	MaxBufferedBytes        int64  `yaml:"max_buffered_bytes"`
	Compression             string `yaml:"compression"` // gzip or uncompressed
	Workers                 int    `yaml:"workers"`
	MaxRetries              int    `yaml:"max_retries"`
	RawRetentionDays        int    `yaml:"raw_retention_days"`
	NormalizedRetentionDays int    `yaml:"normalized_retention_days"`
}

// AnalyticsConfig defines Stage 23 DuckDB + Polars telemetry analytics bounds.
type AnalyticsConfig struct {
	EngineMode             string        `yaml:"engine_mode"` // auto, python_duckdb_polars, native_go
	PythonBin              string        `yaml:"python_bin"`
	MemoryLimitMB          int           `yaml:"memory_limit_mb"`
	TempDiskLimitMB        int           `yaml:"temp_disk_limit_mb"`
	MaxThreads             int           `yaml:"max_threads"`
	QueryTimeout           time.Duration `yaml:"query_timeout"`
	MaxResultRows          int           `yaml:"max_result_rows"`
	MaxOutputBytes         int64         `yaml:"max_output_bytes"`
	MaxConcurrentJobs      int           `yaml:"max_concurrent_jobs"`
	FeatureSchemaVersion   string        `yaml:"feature_schema_version"`
	CorrelationRuleVersion string        `yaml:"correlation_rule_version"`
	AllowArbitrarySQL      bool          `yaml:"allow_arbitrary_sql"`
}

// SecurityConfig defines Stage 1 foundational security policies.
type SecurityConfig struct {
	OfflineMode               bool `yaml:"offline_mode"`
	RequireLoopbackManagement bool `yaml:"require_loopback_management"`
}

// Default returns a secure baseline Config for Stage 1 operation.
func Default() Config {
	return Config{
		App: AppConfig{
			Name:        "mantis",
			Environment: "development",
		},
		Server: ServerConfig{
			ListenAddr:        "127.0.0.1:8080",
			AllowNonLoopback:  false,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      10 * time.Second,
			IdleTimeout:       60 * time.Second,
			ShutdownTimeout:   15 * time.Second,
			MaxHeaderBytes:    1 << 20, // 1 MiB
		},
		Logging: LoggingConfig{
			Level:     "info",
			Format:    "json",
			AddSource: false,
		},
		Storage: StorageConfig{
			DataDir:       "./data",
			TempDir:       "./tmp",
			SamplesDir:    "./data/samples",
			CasesDir:      "./data/cases",
			EvidenceDir:   "./data/evidence",
			RuntimeDir:    "./data/runtime",
			NetworkDir:    "./data/network",
			ExecutionDir:  "./data/executions",
			TelemetryDir:  "./data/telemetry",
			ProcessingDir: "./data/processing",
			IntelDir:      "./data/intel",
			AIDir:         "./data/ai",
			AttackDir:     "./data/attack",
			RiskDir:       "./data/risk",
			ReportDir:     "./data/reports",
			IntakeDir:     "./data/intake",
			DetonationDir: "./data/detonation",
			KernelDir:     "./data/kernel",
			DataLakeDir:   "./data/datalake",
			AnalyticsDir:  "./data/analytics",
		},
		Ingestion: IngestionConfig{
			MaxSampleBytes:    100 << 20, // 100 MiB
			AllowEmptySamples: false,
			AllowedBaseDir:    "",
		},
		Evidence: EvidenceConfig{
			MaxEvidenceBytes: 512 << 20, // 512 MiB
			RetentionDays:    90,
		},
		Sandbox: SandboxConfig{
			Runtime:         "firecracker",
			FirecrackerBin:  "firecracker",
			JailerBin:       "jailer",
			RequireJailer:   false,
			JailerUID:       1000,
			JailerGID:       1000,
			KernelPath:      "",
			RootfsPath:      "",
			KernelArgs:      "console=ttyS0 reboot=k panic=1 pci=off",
			DefaultVCPUs:    1,
			DefaultMemoryMB: 256,
			MaxVCPUs:        4,
			MaxMemoryMB:     2048,
			MaxDiskMB:       1024,
			StartupTimeout:  15 * time.Second,
			ShutdownTimeout: 10 * time.Second,
			APITimeout:      5 * time.Second,
			DisableSMT:      true,
			CgroupParent:    "",
		},
		Network: NetworkConfig{
			IsolationRequired: true,
			FirewallBackend:   "nftables",
			SubnetCIDR:        "172.30.0.0/24",
			SimulationBindIP:  "172.30.0.1",
			IPBinary:          "ip",
			NFTBinary:         "nft",
			INetSimBin:        "inetsim",
			INetSimConfigPath: "",
			AllowedServices:   []string{"dns", "http", "https", "smtp", "ftp"},
			StartupTimeout:    15 * time.Second,
			ShutdownTimeout:   10 * time.Second,
			VerifyTimeout:     5 * time.Second,
			ResourcePrefix:    "mantis",
			VerifyOnProvision: true,
		},
		Execution: ExecutionConfig{
			DefaultTimeout:         60 * time.Second,
			MaxTimeout:             300 * time.Second,
			MaxStagingBytes:        100 << 20, // 100 MiB
			MaxArtifactBytes:       64 << 20,  // 64 MiB
			AllowConcurrentPerCase: false,
		},
		Telemetry: TelemetryConfig{
			Enabled:               true,
			BufferCapacity:        1024,
			MaxEventBytes:         16384,
			MaxSessionBytes:       32 << 20, // 32 MiB
			MaxEventsPerSec:       500,
			FlushInterval:         250 * time.Millisecond,
			ShutdownTimeout:       5 * time.Second,
			MaxConcurrentSessions: 8,
			RequireGuestAuth:      true,
			EnabledSources:        []string{"host_runtime", "network_boundary", "execution_lifecycle", "guest_vsock"},
		},
		Processing: ProcessingConfig{
			MaxInputBytes:     64 << 20, // 64 MiB
			MaxEvents:         50000,
			MaxLineBytes:      65536,
			MaxDerivedRecords: 5000,
			CorrelationWindow: 5 * time.Second,
			MaxClockSkew:      2 * time.Second,
			ProcessingTimeout: 30 * time.Second,
			MaxConcurrentJobs: 4,
		},
		Intel: IntelConfig{
			MaxImportBytes:         16 << 20, // 16 MiB
			MaxRecordsPerImport:    10000,
			MaxFeedRecords:         50000,
			MaxStringLen:           2048,
			AllowOnlineFetch:       false,
			RequireVerifiedSources: false,
		},
		AI: AIConfig{
			Backend:               "ollama",
			Endpoint:              "http://127.0.0.1:11434",
			AllowNonLoopback:      false,
			Model:                 ApprovedGraniteModel,
			ModelVersion:          "",
			PromptVersion:         "mantis.stage10.prompt/v1",
			RetrievalVersion:      "mantis.stage10.rag/v1",
			Temperature:           0.0,
			MaxContextTokens:      4096,
			MaxPromptBytes:        24576,
			MaxResponseBytes:      16384,
			MaxRetrievedItems:     64,
			MaxEvidenceItemBytes:  2048,
			AnalysisTimeout:       60 * time.Second,
			MaxConcurrentAnalyses: 2,
		},
		Attack: AttackConfig{
			MaxDatasetBytes: 32 << 20, // 32 MiB
			MaxTechniques:   10000,
			RuleVersion:     "mantis.stage11.rules/v1",
			AllowAISuggest:  true,
		},
		Risk: RiskConfig{
			ModelVersion:       "mantis.stage11.risk/v1",
			MinObservations:    1,
			AllowStaleIntel:    false,
			MaxFactorsPerScore: 16,
		},
		Report: ReportConfig{
			SchemaVersion:    "mantis.stage12.report/v1",
			GeneratorVersion: "1.0.0",
			MaxReportBytes:   16 << 20, // 16 MiB
			MaxFindings:      256,
			MaxEventsSummary: 500,
		},
		Intake: IntakeConfig{
			MaxUploadBytes:               50 << 20, // 50 MiB
			AllowedFormats:               []string{"zip", "tar", "gzip"},
			AllowEncrypted:               false,
			MaxArchiveEntries:            4096,
			MaxDeclaredUncompressedBytes: 512 << 20, // 512 MiB
			TransferChunkBytes:           32 * 1024,
			TransferTimeout:              30 * time.Second,
			MaxTransferRetries:           2,
		},
		GuestExtract: GuestExtractConfig{
			MaxTotalExtractedBytes: 256 << 20, // 256 MiB
			MaxEntryBytes:          64 << 20,  // 64 MiB
			MaxEntries:             4096,
			MaxDirectoryDepth:      16,
			MaxNestedDepth:         3,
			MaxNestedArchives:      16,
			ProcessingTimeout:      60 * time.Second,
		},
		StaticAnalysis: StaticAnalysisConfig{
			MaxArtifactBytes:       64 << 20, // 64 MiB
			MaxStrings:             2000,
			MinStringLen:           4,
			MaxStringOutputBytes:   512 << 10, // 512 KiB
			PerArtifactTimeout:     15 * time.Second,
			MaxConcurrentAnalyzers: 2,
		},
		Detonation: DetonationConfig{
			PolicyVersion:            "mantis.stage20.policy/v1",
			DefaultMode:              "observe_only",
			MaxConcurrentJobs:        2,
			DefaultTimeout:           30 * time.Second,
			MaxTimeout:               120 * time.Second,
			RequireVerifiedIsolation: true,
			AbortOnTelemetryLoss:     false,
		},
		Kernel: KernelConfig{
			DefaultProfileID:          "linux-6.1-lts-x86_64-kprobes-v1",
			MaxConcurrentJobs:         1,
			DefaultTimeout:            45 * time.Second,
			MaxTimeout:                180 * time.Second,
			RequireVerifiedIsolation:  true,
			RequireCompatibilityCheck: true,
		},
		DataLake: DataLakeConfig{
			SchemaVersion:           "mantis.stage22.telemetry/v1",
			QueueCapacity:           256,
			BatchSize:               64,
			MaxRowsPerRowGroup:      1024,
			MaxFileBytes:            32 << 20, // 32 MiB
			MaxBufferedBytes:        16 << 20, // 16 MiB
			Compression:             "gzip",
			Workers:                 2,
			MaxRetries:              2,
			RawRetentionDays:        90,
			NormalizedRetentionDays: 30,
		},
		Analytics: AnalyticsConfig{
			EngineMode:             "auto",
			PythonBin:              "python3",
			MemoryLimitMB:          512,
			TempDiskLimitMB:        256,
			MaxThreads:             2,
			QueryTimeout:           30 * time.Second,
			MaxResultRows:          10000,
			MaxOutputBytes:         16 << 20, // 16 MiB
			MaxConcurrentJobs:      2,
			FeatureSchemaVersion:   "mantis.stage23.features/v1",
			CorrelationRuleVersion: "mantis.stage23.corr/v1",
			AllowArbitrarySQL:      false,
		},
		Security: SecurityConfig{
			OfflineMode:               true,
			RequireLoopbackManagement: true,
		},
	}
}
