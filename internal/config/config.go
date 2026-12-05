package config

import "time"

// Config holds orchestrator configuration values.
type Config struct {
	App        AppConfig        `yaml:"app"`
	Server     ServerConfig     `yaml:"server"`
	Logging    LoggingConfig    `yaml:"logging"`
	Storage    StorageConfig    `yaml:"storage"`
	Ingestion  IngestionConfig  `yaml:"ingestion"`
	Evidence   EvidenceConfig   `yaml:"evidence"`
	Sandbox    SandboxConfig    `yaml:"sandbox"`
	Network    NetworkConfig    `yaml:"network"`
	Execution  ExecutionConfig  `yaml:"execution"`
	Telemetry  TelemetryConfig  `yaml:"telemetry"`
	Processing ProcessingConfig `yaml:"processing"`
	Security   SecurityConfig   `yaml:"security"`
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
		Security: SecurityConfig{
			OfflineMode:               true,
			RequireLoopbackManagement: true,
		},
	}
}
