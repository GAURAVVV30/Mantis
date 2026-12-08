package config

import (
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	minHeaderBytes = 1024
	maxHeaderBytes = 16 << 20 // 16 MiB
)

// Validate checks all configuration fields and enforces Stage 1 security policies.
func (c Config) Validate() error {
	var errs []error

	if strings.TrimSpace(c.App.Name) == "" {
		errs = append(errs, errors.New("app.name must not be empty"))
	}

	switch strings.ToLower(strings.TrimSpace(c.App.Environment)) {
	case "development", "staging", "production", "test":
	default:
		errs = append(errs, fmt.Errorf("app.environment %q must be one of development, staging, production, test", c.App.Environment))
	}

	errs = append(errs, validateServer(c.Server, c.Security)...)
	errs = append(errs, validateLogging(c.Logging)...)
	errs = append(errs, validateStorage(c.Storage)...)
	errs = append(errs, validateIngestion(c.Ingestion)...)
	errs = append(errs, validateEvidence(c.Evidence)...)
	errs = append(errs, validateSandbox(c.Sandbox)...)
	errs = append(errs, validateNetwork(c.Network, c.Server)...)
	errs = append(errs, validateExecution(c.Execution)...)
	errs = append(errs, validateTelemetry(c.Telemetry)...)
	errs = append(errs, validateProcessing(c.Processing)...)
	errs = append(errs, validateIntel(c.Intel, c.Security)...)
	errs = append(errs, validateAI(c.AI)...)
	errs = append(errs, validateAttack(c.Attack)...)
	errs = append(errs, validateRisk(c.Risk)...)
	errs = append(errs, validateReport(c.Report)...)
	errs = append(errs, validateIntake(c.Intake)...)
	errs = append(errs, validateGuestExtract(c.GuestExtract)...)
	errs = append(errs, validateStaticAnalysis(c.StaticAnalysis)...)
	errs = append(errs, validateDetonation(c.Detonation)...)
	errs = append(errs, validateKernel(c.Kernel)...)
	errs = append(errs, validateDataLake(c.DataLake)...)
	errs = append(errs, validateAnalytics(c.Analytics)...)

	return errors.Join(errs...)
}

func validateServer(s ServerConfig, sec SecurityConfig) []error {
	var errs []error

	host, portStr, err := net.SplitHostPort(strings.TrimSpace(s.ListenAddr))
	if err != nil {
		errs = append(errs, fmt.Errorf("server.listen_addr %q is invalid: %w", s.ListenAddr, err))
	} else {
		port, portErr := strconv.Atoi(portStr)
		if portErr != nil || port < 0 || port > 65535 {
			errs = append(errs, fmt.Errorf("server.listen_addr port %q must be between 0 and 65535", portStr))
		}
		if sec.RequireLoopbackManagement && !s.AllowNonLoopback && !isLoopbackHost(host) {
			errs = append(errs, fmt.Errorf("server.listen_addr host %q must be loopback when security.require_loopback_management is enabled", host))
		}
	}

	if s.ReadHeaderTimeout <= 0 {
		errs = append(errs, errors.New("server.read_header_timeout must be greater than 0"))
	}
	if s.ReadTimeout <= 0 {
		errs = append(errs, errors.New("server.read_timeout must be greater than 0"))
	}
	if s.WriteTimeout <= 0 {
		errs = append(errs, errors.New("server.write_timeout must be greater than 0"))
	}
	if s.IdleTimeout <= 0 {
		errs = append(errs, errors.New("server.idle_timeout must be greater than 0"))
	}
	if s.ShutdownTimeout <= 0 {
		errs = append(errs, errors.New("server.shutdown_timeout must be greater than 0"))
	}
	if s.MaxHeaderBytes < minHeaderBytes || s.MaxHeaderBytes > maxHeaderBytes {
		errs = append(errs, fmt.Errorf("server.max_header_bytes (%d) must be between %d and %d", s.MaxHeaderBytes, minHeaderBytes, maxHeaderBytes))
	}

	return errs
}

func validateLogging(l LoggingConfig) []error {
	var errs []error

	switch strings.ToLower(strings.TrimSpace(l.Level)) {
	case "debug", "info", "warn", "error":
	default:
		errs = append(errs, fmt.Errorf("logging.level %q must be one of debug, info, warn, error", l.Level))
	}

	switch strings.ToLower(strings.TrimSpace(l.Format)) {
	case "json", "text":
	default:
		errs = append(errs, fmt.Errorf("logging.format %q must be one of json, text", l.Format))
	}

	return errs
}

func validateStorage(st StorageConfig) []error {
	var errs []error

	if err := validateDirPath("storage.data_dir", st.DataDir); err != nil {
		errs = append(errs, err)
	}
	if err := validateDirPath("storage.temp_dir", st.TempDir); err != nil {
		errs = append(errs, err)
	}
	if err := validateDirPath("storage.samples_dir", st.SamplesDir); err != nil {
		errs = append(errs, err)
	}
	if err := validateDirPath("storage.cases_dir", st.CasesDir); err != nil {
		errs = append(errs, err)
	}
	if err := validateDirPath("storage.evidence_dir", st.EvidenceDir); err != nil {
		errs = append(errs, err)
	}
	if err := validateDirPath("storage.runtime_dir", st.RuntimeDir); err != nil {
		errs = append(errs, err)
	}
	if err := validateDirPath("storage.network_dir", st.NetworkDir); err != nil {
		errs = append(errs, err)
	}
	if err := validateDirPath("storage.execution_dir", st.ExecutionDir); err != nil {
		errs = append(errs, err)
	}
	if err := validateDirPath("storage.telemetry_dir", st.TelemetryDir); err != nil {
		errs = append(errs, err)
	}
	if err := validateDirPath("storage.processing_dir", st.ProcessingDir); err != nil {
		errs = append(errs, err)
	}
	if err := validateDirPath("storage.intel_dir", st.IntelDir); err != nil {
		errs = append(errs, err)
	}
	if err := validateDirPath("storage.ai_dir", st.AIDir); err != nil {
		errs = append(errs, err)
	}
	if err := validateDirPath("storage.attack_dir", st.AttackDir); err != nil {
		errs = append(errs, err)
	}
	if err := validateDirPath("storage.risk_dir", st.RiskDir); err != nil {
		errs = append(errs, err)
	}
	if err := validateDirPath("storage.report_dir", st.ReportDir); err != nil {
		errs = append(errs, err)
	}
	if err := validateDirPath("storage.intake_dir", st.IntakeDir); err != nil {
		errs = append(errs, err)
	}
	if err := validateDirPath("storage.detonation_dir", st.DetonationDir); err != nil {
		errs = append(errs, err)
	}
	if err := validateDirPath("storage.kernel_dir", st.KernelDir); err != nil {
		errs = append(errs, err)
	}
	if err := validateDirPath("storage.datalake_dir", st.DataLakeDir); err != nil {
		errs = append(errs, err)
	}
	if err := validateDirPath("storage.analytics_dir", st.AnalyticsDir); err != nil {
		errs = append(errs, err)
	}

	if st.DataDir != "" && st.TempDir != "" && filepath.Clean(st.DataDir) == filepath.Clean(st.TempDir) {
		errs = append(errs, errors.New("storage.data_dir and storage.temp_dir must not resolve to the same path"))
	}
	if st.SamplesDir != "" && st.CasesDir != "" && filepath.Clean(st.SamplesDir) == filepath.Clean(st.CasesDir) {
		errs = append(errs, errors.New("storage.samples_dir and storage.cases_dir must not resolve to the same path"))
	}
	if st.SamplesDir != "" && st.TempDir != "" && filepath.Clean(st.SamplesDir) == filepath.Clean(st.TempDir) {
		errs = append(errs, errors.New("storage.samples_dir and storage.temp_dir must not resolve to the same path"))
	}
	if st.CasesDir != "" && st.TempDir != "" && filepath.Clean(st.CasesDir) == filepath.Clean(st.TempDir) {
		errs = append(errs, errors.New("storage.cases_dir and storage.temp_dir must not resolve to the same path"))
	}
	if st.EvidenceDir != "" && st.TempDir != "" && filepath.Clean(st.EvidenceDir) == filepath.Clean(st.TempDir) {
		errs = append(errs, errors.New("storage.evidence_dir and storage.temp_dir must not resolve to the same path"))
	}
	if st.EvidenceDir != "" && st.SamplesDir != "" && filepath.Clean(st.EvidenceDir) == filepath.Clean(st.SamplesDir) {
		errs = append(errs, errors.New("storage.evidence_dir and storage.samples_dir must not resolve to the same path"))
	}
	if st.EvidenceDir != "" && st.CasesDir != "" && filepath.Clean(st.EvidenceDir) == filepath.Clean(st.CasesDir) {
		errs = append(errs, errors.New("storage.evidence_dir and storage.cases_dir must not resolve to the same path"))
	}
	if st.RuntimeDir != "" && st.TempDir != "" && filepath.Clean(st.RuntimeDir) == filepath.Clean(st.TempDir) {
		errs = append(errs, errors.New("storage.runtime_dir and storage.temp_dir must not resolve to the same path"))
	}
	if st.RuntimeDir != "" && st.EvidenceDir != "" && filepath.Clean(st.RuntimeDir) == filepath.Clean(st.EvidenceDir) {
		errs = append(errs, errors.New("storage.runtime_dir and storage.evidence_dir must not resolve to the same path"))
	}
	if st.RuntimeDir != "" && st.SamplesDir != "" && filepath.Clean(st.RuntimeDir) == filepath.Clean(st.SamplesDir) {
		errs = append(errs, errors.New("storage.runtime_dir and storage.samples_dir must not resolve to the same path"))
	}
	if st.NetworkDir != "" && st.TempDir != "" && filepath.Clean(st.NetworkDir) == filepath.Clean(st.TempDir) {
		errs = append(errs, errors.New("storage.network_dir and storage.temp_dir must not resolve to the same path"))
	}
	if st.NetworkDir != "" && st.EvidenceDir != "" && filepath.Clean(st.NetworkDir) == filepath.Clean(st.EvidenceDir) {
		errs = append(errs, errors.New("storage.network_dir and storage.evidence_dir must not resolve to the same path"))
	}
	if st.NetworkDir != "" && st.RuntimeDir != "" && filepath.Clean(st.NetworkDir) == filepath.Clean(st.RuntimeDir) {
		errs = append(errs, errors.New("storage.network_dir and storage.runtime_dir must not resolve to the same path"))
	}
	if st.ExecutionDir != "" && st.TempDir != "" && filepath.Clean(st.ExecutionDir) == filepath.Clean(st.TempDir) {
		errs = append(errs, errors.New("storage.execution_dir and storage.temp_dir must not resolve to the same path"))
	}
	if st.ExecutionDir != "" && st.EvidenceDir != "" && filepath.Clean(st.ExecutionDir) == filepath.Clean(st.EvidenceDir) {
		errs = append(errs, errors.New("storage.execution_dir and storage.evidence_dir must not resolve to the same path"))
	}
	if st.TelemetryDir != "" && st.TempDir != "" && filepath.Clean(st.TelemetryDir) == filepath.Clean(st.TempDir) {
		errs = append(errs, errors.New("storage.telemetry_dir and storage.temp_dir must not resolve to the same path"))
	}
	if st.TelemetryDir != "" && st.EvidenceDir != "" && filepath.Clean(st.TelemetryDir) == filepath.Clean(st.EvidenceDir) {
		errs = append(errs, errors.New("storage.telemetry_dir and storage.evidence_dir must not resolve to the same path"))
	}
	if st.ProcessingDir != "" && st.TempDir != "" && filepath.Clean(st.ProcessingDir) == filepath.Clean(st.TempDir) {
		errs = append(errs, errors.New("storage.processing_dir and storage.temp_dir must not resolve to the same path"))
	}
	if st.ProcessingDir != "" && st.EvidenceDir != "" && filepath.Clean(st.ProcessingDir) == filepath.Clean(st.EvidenceDir) {
		errs = append(errs, errors.New("storage.processing_dir and storage.evidence_dir must not resolve to the same path"))
	}
	if st.IntelDir != "" && st.TempDir != "" && filepath.Clean(st.IntelDir) == filepath.Clean(st.TempDir) {
		errs = append(errs, errors.New("storage.intel_dir and storage.temp_dir must not resolve to the same path"))
	}
	if st.IntelDir != "" && st.EvidenceDir != "" && filepath.Clean(st.IntelDir) == filepath.Clean(st.EvidenceDir) {
		errs = append(errs, errors.New("storage.intel_dir and storage.evidence_dir must not resolve to the same path"))
	}
	if st.AIDir != "" && st.TempDir != "" && filepath.Clean(st.AIDir) == filepath.Clean(st.TempDir) {
		errs = append(errs, errors.New("storage.ai_dir and storage.temp_dir must not resolve to the same path"))
	}
	if st.AIDir != "" && st.EvidenceDir != "" && filepath.Clean(st.AIDir) == filepath.Clean(st.EvidenceDir) {
		errs = append(errs, errors.New("storage.ai_dir and storage.evidence_dir must not resolve to the same path"))
	}
	if st.AttackDir != "" && st.TempDir != "" && filepath.Clean(st.AttackDir) == filepath.Clean(st.TempDir) {
		errs = append(errs, errors.New("storage.attack_dir and storage.temp_dir must not resolve to the same path"))
	}
	if st.AttackDir != "" && st.EvidenceDir != "" && filepath.Clean(st.AttackDir) == filepath.Clean(st.EvidenceDir) {
		errs = append(errs, errors.New("storage.attack_dir and storage.evidence_dir must not resolve to the same path"))
	}
	if st.RiskDir != "" && st.TempDir != "" && filepath.Clean(st.RiskDir) == filepath.Clean(st.TempDir) {
		errs = append(errs, errors.New("storage.risk_dir and storage.temp_dir must not resolve to the same path"))
	}
	if st.RiskDir != "" && st.EvidenceDir != "" && filepath.Clean(st.RiskDir) == filepath.Clean(st.EvidenceDir) {
		errs = append(errs, errors.New("storage.risk_dir and storage.evidence_dir must not resolve to the same path"))
	}
	if st.ReportDir != "" && st.TempDir != "" && filepath.Clean(st.ReportDir) == filepath.Clean(st.TempDir) {
		errs = append(errs, errors.New("storage.report_dir and storage.temp_dir must not resolve to the same path"))
	}
	if st.ReportDir != "" && st.EvidenceDir != "" && filepath.Clean(st.ReportDir) == filepath.Clean(st.EvidenceDir) {
		errs = append(errs, errors.New("storage.report_dir and storage.evidence_dir must not resolve to the same path"))
	}
	if st.IntakeDir != "" && st.TempDir != "" && filepath.Clean(st.IntakeDir) == filepath.Clean(st.TempDir) {
		errs = append(errs, errors.New("storage.intake_dir and storage.temp_dir must not resolve to the same path"))
	}
	if st.IntakeDir != "" && st.EvidenceDir != "" && filepath.Clean(st.IntakeDir) == filepath.Clean(st.EvidenceDir) {
		errs = append(errs, errors.New("storage.intake_dir and storage.evidence_dir must not resolve to the same path"))
	}
	if st.DetonationDir != "" && st.TempDir != "" && filepath.Clean(st.DetonationDir) == filepath.Clean(st.TempDir) {
		errs = append(errs, errors.New("storage.detonation_dir and storage.temp_dir must not resolve to the same path"))
	}
	if st.DetonationDir != "" && st.EvidenceDir != "" && filepath.Clean(st.DetonationDir) == filepath.Clean(st.EvidenceDir) {
		errs = append(errs, errors.New("storage.detonation_dir and storage.evidence_dir must not resolve to the same path"))
	}
	if st.KernelDir != "" && st.TempDir != "" && filepath.Clean(st.KernelDir) == filepath.Clean(st.TempDir) {
		errs = append(errs, errors.New("storage.kernel_dir and storage.temp_dir must not resolve to the same path"))
	}
	if st.KernelDir != "" && st.EvidenceDir != "" && filepath.Clean(st.KernelDir) == filepath.Clean(st.EvidenceDir) {
		errs = append(errs, errors.New("storage.kernel_dir and storage.evidence_dir must not resolve to the same path"))
	}
	if st.DataLakeDir != "" && st.TempDir != "" && filepath.Clean(st.DataLakeDir) == filepath.Clean(st.TempDir) {
		errs = append(errs, errors.New("storage.datalake_dir and storage.temp_dir must not resolve to the same path"))
	}
	if st.DataLakeDir != "" && st.EvidenceDir != "" && filepath.Clean(st.DataLakeDir) == filepath.Clean(st.EvidenceDir) {
		errs = append(errs, errors.New("storage.datalake_dir and storage.evidence_dir must not resolve to the same path"))
	}
	if st.AnalyticsDir != "" && st.TempDir != "" && filepath.Clean(st.AnalyticsDir) == filepath.Clean(st.TempDir) {
		errs = append(errs, errors.New("storage.analytics_dir and storage.temp_dir must not resolve to the same path"))
	}
	if st.AnalyticsDir != "" && st.EvidenceDir != "" && filepath.Clean(st.AnalyticsDir) == filepath.Clean(st.EvidenceDir) {
		errs = append(errs, errors.New("storage.analytics_dir and storage.evidence_dir must not resolve to the same path"))
	}

	return errs
}

func validateIngestion(ing IngestionConfig) []error {
	var errs []error

	if ing.MaxSampleBytes <= 0 {
		errs = append(errs, errors.New("ingestion.max_sample_bytes must be greater than 0"))
	}
	if strings.TrimSpace(ing.AllowedBaseDir) != "" {
		if err := validateDirPath("ingestion.allowed_base_dir", ing.AllowedBaseDir); err != nil {
			errs = append(errs, err)
		}
	}

	return errs
}

func validateEvidence(ev EvidenceConfig) []error {
	var errs []error

	if ev.MaxEvidenceBytes <= 0 {
		errs = append(errs, errors.New("evidence.max_evidence_bytes must be greater than 0"))
	}
	if ev.RetentionDays < 0 {
		errs = append(errs, errors.New("evidence.retention_days must be greater than or equal to 0"))
	}

	return errs
}

func validateSandbox(sb SandboxConfig) []error {
	var errs []error

	if !strings.EqualFold(strings.TrimSpace(sb.Runtime), "firecracker") {
		errs = append(errs, fmt.Errorf("sandbox.runtime %q must be 'firecracker' in Stage 4", sb.Runtime))
	}
	if err := validateDirPath("sandbox.firecracker_bin", sb.FirecrackerBin); err != nil {
		errs = append(errs, err)
	}
	if sb.RequireJailer {
		if err := validateDirPath("sandbox.jailer_bin", sb.JailerBin); err != nil {
			errs = append(errs, err)
		}
		if sb.JailerUID <= 0 {
			errs = append(errs, errors.New("sandbox.jailer_uid must be > 0 (non-root) when require_jailer is enabled"))
		}
		if sb.JailerGID <= 0 {
			errs = append(errs, errors.New("sandbox.jailer_gid must be > 0 (non-root) when require_jailer is enabled"))
		}
	}
	if strings.TrimSpace(sb.KernelPath) != "" {
		if err := validateDirPath("sandbox.kernel_path", sb.KernelPath); err != nil {
			errs = append(errs, err)
		}
	}
	if strings.TrimSpace(sb.RootfsPath) != "" {
		if err := validateDirPath("sandbox.rootfs_path", sb.RootfsPath); err != nil {
			errs = append(errs, err)
		}
	}
	if sb.DefaultVCPUs <= 0 {
		errs = append(errs, errors.New("sandbox.default_vcpus must be greater than 0"))
	}
	if sb.MaxVCPUs < sb.DefaultVCPUs {
		errs = append(errs, errors.New("sandbox.max_vcpus must be >= sandbox.default_vcpus"))
	}
	if sb.DefaultMemoryMB <= 0 {
		errs = append(errs, errors.New("sandbox.default_memory_mb must be greater than 0"))
	}
	if sb.MaxMemoryMB < sb.DefaultMemoryMB {
		errs = append(errs, errors.New("sandbox.max_memory_mb must be >= sandbox.default_memory_mb"))
	}
	if sb.MaxDiskMB <= 0 {
		errs = append(errs, errors.New("sandbox.max_disk_mb must be greater than 0"))
	}
	if sb.StartupTimeout <= 0 {
		errs = append(errs, errors.New("sandbox.startup_timeout must be greater than 0"))
	}
	if sb.ShutdownTimeout <= 0 {
		errs = append(errs, errors.New("sandbox.shutdown_timeout must be greater than 0"))
	}
	if sb.APITimeout <= 0 {
		errs = append(errs, errors.New("sandbox.api_timeout must be greater than 0"))
	}

	return errs
}

func validateNetwork(nw NetworkConfig, srv ServerConfig) []error {
	var errs []error

	if !strings.EqualFold(strings.TrimSpace(nw.FirewallBackend), "nftables") {
		errs = append(errs, fmt.Errorf("network.firewall_backend %q must be 'nftables'", nw.FirewallBackend))
	}

	ip, ipNet, cidrErr := net.ParseCIDR(strings.TrimSpace(nw.SubnetCIDR))
	if cidrErr != nil {
		errs = append(errs, fmt.Errorf("network.subnet_cidr %q is invalid: %w", nw.SubnetCIDR, cidrErr))
	} else {
		ip4 := ip.To4()
		ones, bits := ipNet.Mask.Size()
		if ip4 == nil || bits != 32 {
			errs = append(errs, fmt.Errorf("network.subnet_cidr %q must be an IPv4 CIDR", nw.SubnetCIDR))
		} else {
			if ones < 16 || ones > 28 {
				errs = append(errs, fmt.Errorf("network.subnet_cidr prefix /%d must be between /16 and /28", ones))
			}
			if ip4.IsLoopback() || ip4.IsLinkLocalUnicast() || ip4.IsMulticast() || ip4.IsUnspecified() {
				errs = append(errs, fmt.Errorf("network.subnet_cidr %q must not use loopback, link-local, multicast, or unspecified space", nw.SubnetCIDR))
			}
			if host, _, splitErr := net.SplitHostPort(strings.TrimSpace(srv.ListenAddr)); splitErr == nil {
				if srvIP := net.ParseIP(host); srvIP != nil && ipNet.Contains(srvIP) {
					errs = append(errs, fmt.Errorf("network.subnet_cidr %q must not overlap server.listen_addr %q", nw.SubnetCIDR, srv.ListenAddr))
				}
			}
		}

		simIP := net.ParseIP(strings.TrimSpace(nw.SimulationBindIP)).To4()
		if simIP == nil {
			errs = append(errs, fmt.Errorf("network.simulation_bind_ip %q must be a valid IPv4 address", nw.SimulationBindIP))
		} else if !ipNet.Contains(simIP) {
			errs = append(errs, fmt.Errorf("network.simulation_bind_ip %q must reside within network.subnet_cidr %q", nw.SimulationBindIP, nw.SubnetCIDR))
		}
	}

	if err := validateDirPath("network.ip_binary", nw.IPBinary); err != nil {
		errs = append(errs, err)
	}
	if err := validateDirPath("network.nft_binary", nw.NFTBinary); err != nil {
		errs = append(errs, err)
	}
	if err := validateDirPath("network.inetsim_bin", nw.INetSimBin); err != nil {
		errs = append(errs, err)
	}
	if strings.TrimSpace(nw.INetSimConfigPath) != "" {
		if err := validateDirPath("network.inetsim_config_path", nw.INetSimConfigPath); err != nil {
			errs = append(errs, err)
		}
	}

	if len(nw.AllowedServices) == 0 {
		errs = append(errs, errors.New("network.allowed_services must contain at least one simulated service"))
	} else {
		seen := make(map[string]struct{}, len(nw.AllowedServices))
		for _, svc := range nw.AllowedServices {
			norm := strings.ToLower(strings.TrimSpace(svc))
			switch norm {
			case "dns", "http", "https", "smtp", "ftp":
			default:
				errs = append(errs, fmt.Errorf("network.allowed_services contains unsupported service %q", svc))
			}
			if _, dup := seen[norm]; dup {
				errs = append(errs, fmt.Errorf("network.allowed_services contains duplicate service %q", svc))
			}
			seen[norm] = struct{}{}
		}
	}

	prefix := strings.TrimSpace(nw.ResourcePrefix)
	if prefix == "" || len(prefix) > 12 {
		errs = append(errs, errors.New("network.resource_prefix must be between 1 and 12 characters"))
	} else {
		for _, r := range prefix {
			if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_') {
				errs = append(errs, fmt.Errorf("network.resource_prefix %q must contain only lowercase alphanumeric or '_'", nw.ResourcePrefix))
				break
			}
		}
	}

	if nw.StartupTimeout <= 0 {
		errs = append(errs, errors.New("network.startup_timeout must be greater than 0"))
	}
	if nw.ShutdownTimeout <= 0 {
		errs = append(errs, errors.New("network.shutdown_timeout must be greater than 0"))
	}
	if nw.VerifyTimeout <= 0 {
		errs = append(errs, errors.New("network.verify_timeout must be greater than 0"))
	}

	return errs
}

func validateExecution(ex ExecutionConfig) []error {
	var errs []error

	if ex.DefaultTimeout <= 0 {
		errs = append(errs, errors.New("execution.default_timeout must be greater than 0"))
	}
	if ex.MaxTimeout < ex.DefaultTimeout {
		errs = append(errs, errors.New("execution.max_timeout must be >= execution.default_timeout"))
	}
	if ex.MaxStagingBytes <= 0 {
		errs = append(errs, errors.New("execution.max_staging_bytes must be greater than 0"))
	}
	if ex.MaxArtifactBytes <= 0 {
		errs = append(errs, errors.New("execution.max_artifact_bytes must be greater than 0"))
	}

	return errs
}

func validateTelemetry(tel TelemetryConfig) []error {
	var errs []error

	if tel.BufferCapacity <= 0 {
		errs = append(errs, errors.New("telemetry.buffer_capacity must be greater than 0"))
	}
	if tel.MaxEventBytes <= 0 {
		errs = append(errs, errors.New("telemetry.max_event_bytes must be greater than 0"))
	}
	if tel.MaxSessionBytes <= 0 {
		errs = append(errs, errors.New("telemetry.max_session_bytes must be greater than 0"))
	}
	if tel.MaxEventBytes > 0 && tel.MaxSessionBytes > 0 && int64(tel.MaxEventBytes) > tel.MaxSessionBytes {
		errs = append(errs, errors.New("telemetry.max_event_bytes must be <= telemetry.max_session_bytes"))
	}
	if tel.MaxEventsPerSec <= 0 {
		errs = append(errs, errors.New("telemetry.max_events_per_sec must be greater than 0"))
	}
	if tel.FlushInterval <= 0 {
		errs = append(errs, errors.New("telemetry.flush_interval must be greater than 0"))
	}
	if tel.ShutdownTimeout <= 0 {
		errs = append(errs, errors.New("telemetry.shutdown_timeout must be greater than 0"))
	}
	if tel.MaxConcurrentSessions <= 0 {
		errs = append(errs, errors.New("telemetry.max_concurrent_sessions must be greater than 0"))
	}

	seen := make(map[string]struct{}, len(tel.EnabledSources))
	for _, src := range tel.EnabledSources {
		norm := strings.ToLower(strings.TrimSpace(src))
		switch norm {
		case "host_runtime", "network_boundary", "execution_lifecycle", "guest_vsock":
		default:
			errs = append(errs, fmt.Errorf("telemetry.enabled_sources contains unsupported source %q", src))
		}
		if _, dup := seen[norm]; dup {
			errs = append(errs, fmt.Errorf("telemetry.enabled_sources contains duplicate source %q", src))
		}
		seen[norm] = struct{}{}
	}

	return errs
}

func validateProcessing(p ProcessingConfig) []error {
	var errs []error

	if p.MaxInputBytes <= 0 {
		errs = append(errs, errors.New("processing.max_input_bytes must be greater than 0"))
	}
	if p.MaxEvents <= 0 {
		errs = append(errs, errors.New("processing.max_events must be greater than 0"))
	}
	if p.MaxLineBytes <= 0 {
		errs = append(errs, errors.New("processing.max_line_bytes must be greater than 0"))
	}
	if p.MaxDerivedRecords <= 0 {
		errs = append(errs, errors.New("processing.max_derived_records must be greater than 0"))
	}
	if p.CorrelationWindow <= 0 {
		errs = append(errs, errors.New("processing.correlation_window must be greater than 0"))
	}
	if p.MaxClockSkew < 0 {
		errs = append(errs, errors.New("processing.max_clock_skew must be >= 0"))
	}
	if p.ProcessingTimeout <= 0 {
		errs = append(errs, errors.New("processing.processing_timeout must be greater than 0"))
	}
	if p.MaxConcurrentJobs <= 0 {
		errs = append(errs, errors.New("processing.max_concurrent_jobs must be greater than 0"))
	}

	return errs
}

func validateIntel(intel IntelConfig, sec SecurityConfig) []error {
	var errs []error

	if intel.MaxImportBytes <= 0 {
		errs = append(errs, errors.New("intel.max_import_bytes must be greater than 0"))
	}
	if intel.MaxRecordsPerImport <= 0 {
		errs = append(errs, errors.New("intel.max_records_per_import must be greater than 0"))
	}
	if intel.MaxFeedRecords <= 0 {
		errs = append(errs, errors.New("intel.max_feed_records must be greater than 0"))
	}
	if intel.MaxRecordsPerImport > 0 && intel.MaxFeedRecords > 0 && intel.MaxFeedRecords < intel.MaxRecordsPerImport {
		errs = append(errs, errors.New("intel.max_feed_records must be >= intel.max_records_per_import"))
	}
	if intel.MaxStringLen < 64 {
		errs = append(errs, errors.New("intel.max_string_len must be >= 64"))
	}
	if sec.OfflineMode && intel.AllowOnlineFetch {
		errs = append(errs, errors.New("intel.allow_online_fetch must be false when security.offline_mode is enabled"))
	}

	return errs
}

func validateAI(ai AIConfig) []error {
	var errs []error
	if strings.TrimSpace(ai.Model) != ApprovedGraniteModel {
		errs = append(errs, fmt.Errorf("MODEL_POLICY_VIOLATION: ai.model must be %q (got %q)", ApprovedGraniteModel, ai.Model))
	}

	switch strings.ToLower(strings.TrimSpace(ai.Backend)) {
	case "ollama", "llamacpp":
	default:
		errs = append(errs, fmt.Errorf("ai.backend %q must be one of ollama, llamacpp", ai.Backend))
	}
	if strings.TrimSpace(ai.Endpoint) == "" {
		errs = append(errs, errors.New("ai.endpoint must not be empty"))
	} else {
		ep := strings.TrimSpace(ai.Endpoint)
		if !strings.HasPrefix(ep, "http://") && !strings.HasPrefix(ep, "https://") {
			errs = append(errs, fmt.Errorf("ai.endpoint %q must use http:// or https://", ai.Endpoint))
		} else if !ai.AllowNonLoopback {
			hostPort := strings.TrimPrefix(strings.TrimPrefix(ep, "http://"), "https://")
			if idx := strings.IndexByte(hostPort, '/'); idx >= 0 {
				hostPort = hostPort[:idx]
			}
			host := hostPort
			if h, _, err := net.SplitHostPort(hostPort); err == nil {
				host = h
			}
			if !isLoopbackHost(host) {
				errs = append(errs, fmt.Errorf("ai.endpoint host %q must be loopback when ai.allow_non_loopback is false", host))
			}
		}
	}
	if strings.TrimSpace(ai.Model) == "" {
		errs = append(errs, errors.New("ai.model must not be empty"))
	}
	if ai.Temperature < 0 || ai.Temperature > 2 {
		errs = append(errs, errors.New("ai.temperature must be between 0 and 2"))
	}
	if ai.MaxContextTokens <= 0 {
		errs = append(errs, errors.New("ai.max_context_tokens must be greater than 0"))
	}
	if ai.MaxPromptBytes <= 0 {
		errs = append(errs, errors.New("ai.max_prompt_bytes must be greater than 0"))
	}
	if ai.MaxResponseBytes <= 0 {
		errs = append(errs, errors.New("ai.max_response_bytes must be greater than 0"))
	}
	if ai.MaxRetrievedItems <= 0 {
		errs = append(errs, errors.New("ai.max_retrieved_items must be greater than 0"))
	}
	if ai.MaxEvidenceItemBytes <= 0 {
		errs = append(errs, errors.New("ai.max_evidence_item_bytes must be greater than 0"))
	}
	if ai.AnalysisTimeout <= 0 {
		errs = append(errs, errors.New("ai.analysis_timeout must be greater than 0"))
	}
	if ai.MaxConcurrentAnalyses <= 0 {
		errs = append(errs, errors.New("ai.max_concurrent_analyses must be greater than 0"))
	}

	return errs
}

func validateAttack(a AttackConfig) []error {
	var errs []error
	if a.MaxDatasetBytes <= 0 {
		errs = append(errs, errors.New("attack.max_dataset_bytes must be greater than 0"))
	}
	if a.MaxTechniques <= 0 {
		errs = append(errs, errors.New("attack.max_techniques must be greater than 0"))
	}
	if strings.TrimSpace(a.RuleVersion) == "" {
		errs = append(errs, errors.New("attack.rule_version must not be empty"))
	}
	return errs
}

func validateRisk(r RiskConfig) []error {
	var errs []error
	if strings.TrimSpace(r.ModelVersion) == "" {
		errs = append(errs, errors.New("risk.model_version must not be empty"))
	}
	if r.MinObservations <= 0 {
		errs = append(errs, errors.New("risk.min_observations must be greater than 0"))
	}
	if r.MaxFactorsPerScore <= 0 {
		errs = append(errs, errors.New("risk.max_factors_per_score must be greater than 0"))
	}
	return errs
}

func validateReport(rep ReportConfig) []error {
	var errs []error
	if strings.TrimSpace(rep.SchemaVersion) == "" {
		errs = append(errs, errors.New("report.schema_version must not be empty"))
	}
	if strings.TrimSpace(rep.GeneratorVersion) == "" {
		errs = append(errs, errors.New("report.generator_version must not be empty"))
	}
	if rep.MaxReportBytes <= 0 {
		errs = append(errs, errors.New("report.max_report_bytes must be greater than 0"))
	}
	if rep.MaxFindings <= 0 {
		errs = append(errs, errors.New("report.max_findings must be greater than 0"))
	}
	if rep.MaxEventsSummary <= 0 {
		errs = append(errs, errors.New("report.max_events_summary must be greater than 0"))
	}
	return errs
}

func validateIntake(in IntakeConfig) []error {
	var errs []error
	if in.MaxUploadBytes <= 0 {
		errs = append(errs, errors.New("intake.max_upload_bytes must be greater than 0"))
	}
	if len(in.AllowedFormats) == 0 {
		errs = append(errs, errors.New("intake.allowed_formats must not be empty"))
	}
	for _, f := range in.AllowedFormats {
		switch strings.ToLower(strings.TrimSpace(f)) {
		case "zip", "tar", "gzip":
		default:
			errs = append(errs, fmt.Errorf("intake.allowed_formats contains unsupported format %q", f))
		}
	}
	if in.MaxArchiveEntries <= 0 {
		errs = append(errs, errors.New("intake.max_archive_entries must be greater than 0"))
	}
	if in.MaxDeclaredUncompressedBytes <= 0 {
		errs = append(errs, errors.New("intake.max_declared_uncompressed_bytes must be greater than 0"))
	}
	if in.TransferChunkBytes < 1024 {
		errs = append(errs, errors.New("intake.transfer_chunk_bytes must be >= 1024"))
	}
	if in.TransferTimeout <= 0 {
		errs = append(errs, errors.New("intake.transfer_timeout must be greater than 0"))
	}
	if in.MaxTransferRetries < 0 {
		errs = append(errs, errors.New("intake.max_transfer_retries must be >= 0"))
	}
	return errs
}

func validateGuestExtract(g GuestExtractConfig) []error {
	var errs []error
	if g.MaxTotalExtractedBytes <= 0 {
		errs = append(errs, errors.New("guest_extract.max_total_extracted_bytes must be greater than 0"))
	}
	if g.MaxEntryBytes <= 0 {
		errs = append(errs, errors.New("guest_extract.max_entry_bytes must be greater than 0"))
	}
	if g.MaxEntryBytes > g.MaxTotalExtractedBytes {
		errs = append(errs, errors.New("guest_extract.max_entry_bytes must be <= guest_extract.max_total_extracted_bytes"))
	}
	if g.MaxEntries <= 0 {
		errs = append(errs, errors.New("guest_extract.max_entries must be greater than 0"))
	}
	if g.MaxDirectoryDepth <= 0 {
		errs = append(errs, errors.New("guest_extract.max_directory_depth must be greater than 0"))
	}
	if g.MaxNestedDepth < 0 {
		errs = append(errs, errors.New("guest_extract.max_nested_depth must be >= 0"))
	}
	if g.MaxNestedArchives < 0 {
		errs = append(errs, errors.New("guest_extract.max_nested_archives must be >= 0"))
	}
	if g.ProcessingTimeout <= 0 {
		errs = append(errs, errors.New("guest_extract.processing_timeout must be greater than 0"))
	}
	return errs
}

func validateStaticAnalysis(s StaticAnalysisConfig) []error {
	var errs []error
	if s.MaxArtifactBytes <= 0 {
		errs = append(errs, errors.New("static_analysis.max_artifact_bytes must be greater than 0"))
	}
	if s.MaxStrings <= 0 {
		errs = append(errs, errors.New("static_analysis.max_strings must be greater than 0"))
	}
	if s.MinStringLen < 2 {
		errs = append(errs, errors.New("static_analysis.min_string_len must be >= 2"))
	}
	if s.MaxStringOutputBytes <= 0 {
		errs = append(errs, errors.New("static_analysis.max_string_output_bytes must be greater than 0"))
	}
	if s.PerArtifactTimeout <= 0 {
		errs = append(errs, errors.New("static_analysis.per_artifact_timeout must be greater than 0"))
	}
	if s.MaxConcurrentAnalyzers <= 0 {
		errs = append(errs, errors.New("static_analysis.max_concurrent_analyzers must be greater than 0"))
	}
	return errs
}

func validateDetonation(d DetonationConfig) []error {
	var errs []error
	if strings.TrimSpace(d.PolicyVersion) == "" {
		errs = append(errs, errors.New("detonation.policy_version must not be empty"))
	}
	if d.MaxConcurrentJobs <= 0 {
		errs = append(errs, errors.New("detonation.max_concurrent_jobs must be greater than 0"))
	}
	if d.DefaultTimeout <= 0 {
		errs = append(errs, errors.New("detonation.default_timeout must be greater than 0"))
	}
	if d.MaxTimeout <= 0 || d.MaxTimeout < d.DefaultTimeout {
		errs = append(errs, errors.New("detonation.max_timeout must be >= detonation.default_timeout"))
	}
	return errs
}

func validateKernel(k KernelConfig) []error {
	var errs []error
	if strings.TrimSpace(k.DefaultProfileID) == "" {
		errs = append(errs, errors.New("kernel.default_profile_id must not be empty"))
	}
	if k.MaxConcurrentJobs <= 0 {
		errs = append(errs, errors.New("kernel.max_concurrent_jobs must be greater than 0"))
	}
	if k.DefaultTimeout <= 0 {
		errs = append(errs, errors.New("kernel.default_timeout must be greater than 0"))
	}
	if k.MaxTimeout <= 0 || k.MaxTimeout < k.DefaultTimeout {
		errs = append(errs, errors.New("kernel.max_timeout must be >= kernel.default_timeout"))
	}
	return errs
}

func validateDataLake(d DataLakeConfig) []error {
	var errs []error
	if strings.TrimSpace(d.SchemaVersion) == "" {
		errs = append(errs, errors.New("datalake.schema_version must not be empty"))
	}
	if d.QueueCapacity <= 0 {
		errs = append(errs, errors.New("datalake.queue_capacity must be greater than 0"))
	}
	if d.BatchSize <= 0 {
		errs = append(errs, errors.New("datalake.batch_size must be greater than 0"))
	}
	if d.MaxRowsPerRowGroup <= 0 {
		errs = append(errs, errors.New("datalake.max_rows_per_row_group must be greater than 0"))
	}
	if d.MaxFileBytes <= 0 {
		errs = append(errs, errors.New("datalake.max_file_bytes must be greater than 0"))
	}
	if d.Workers <= 0 {
		errs = append(errs, errors.New("datalake.workers must be greater than 0"))
	}
	switch strings.ToLower(strings.TrimSpace(d.Compression)) {
	case "gzip", "uncompressed":
	default:
		errs = append(errs, fmt.Errorf("datalake.compression %q must be gzip or uncompressed", d.Compression))
	}
	return errs
}

func validateAnalytics(a AnalyticsConfig) []error {
	var errs []error
	switch strings.ToLower(strings.TrimSpace(a.EngineMode)) {
	case "auto", "python_duckdb_polars", "native_go":
	default:
		errs = append(errs, fmt.Errorf("analytics.engine_mode %q must be auto, python_duckdb_polars, or native_go", a.EngineMode))
	}
	if a.MemoryLimitMB <= 0 {
		errs = append(errs, errors.New("analytics.memory_limit_mb must be greater than 0"))
	}
	if a.TempDiskLimitMB <= 0 {
		errs = append(errs, errors.New("analytics.temp_disk_limit_mb must be greater than 0"))
	}
	if a.MaxThreads <= 0 {
		errs = append(errs, errors.New("analytics.max_threads must be greater than 0"))
	}
	if a.QueryTimeout <= 0 {
		errs = append(errs, errors.New("analytics.query_timeout must be greater than 0"))
	}
	if a.MaxResultRows <= 0 {
		errs = append(errs, errors.New("analytics.max_result_rows must be greater than 0"))
	}
	if a.MaxConcurrentJobs <= 0 {
		errs = append(errs, errors.New("analytics.max_concurrent_jobs must be greater than 0"))
	}
	if a.AllowArbitrarySQL {
		errs = append(errs, errors.New("analytics.allow_arbitrary_sql must remain false"))
	}
	return errs
}

func validateDirPath(field, raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return fmt.Errorf("%s must not be empty", field)
	}
	if strings.ContainsRune(trimmed, '\x00') {
		return fmt.Errorf("%s contains invalid NUL byte", field)
	}
	normalized := strings.ReplaceAll(trimmed, "\\", "/")
	for _, segment := range strings.Split(normalized, "/") {
		if segment == ".." {
			return fmt.Errorf("%s %q must not contain '..' traversal segments", field, raw)
		}
	}
	return nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
