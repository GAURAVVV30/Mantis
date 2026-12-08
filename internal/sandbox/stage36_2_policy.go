package sandbox

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/config"
)

// LiveSecurityProfile enforces mandatory non-permissive requirements for live Firecracker execution.
type LiveSecurityProfile struct {
	RequireJailer       bool   `json:"require_jailer"`
	JailerBin           string `json:"jailer_bin"`
	FirecrackerBin      string `json:"firecracker_bin"`
	JailerUID           int    `json:"jailer_uid"`
	JailerGID           int    `json:"jailer_gid"`
	RequireNetIsolation bool   `json:"require_net_isolation"`
	NoHostFSExposure    bool   `json:"no_host_fs_exposure"`
	NoPublicEgress      bool   `json:"no_public_egress"`
	SeccompRequired     bool   `json:"seccomp_required"`
	ProfileDigest       string `json:"profile_digest"`
}

// BuildLiveSecurityProfile constructs and validates an explicit live security profile.
// Never inherits permissive defaults: require_jailer=false or missing UID/GID/isolation fails closed.
func BuildLiveSecurityProfile(sb config.SandboxConfig, netCfg config.NetworkConfig) (LiveSecurityProfile, error) {
	if !sb.RequireJailer {
		return LiveSecurityProfile{}, fmt.Errorf("LIVE_PROFILE_BLOCKED: sandbox.require_jailer must be true")
	}
	if strings.TrimSpace(sb.JailerBin) == "" || strings.TrimSpace(sb.FirecrackerBin) == "" {
		return LiveSecurityProfile{}, fmt.Errorf("LIVE_PROFILE_BLOCKED: jailer_bin and firecracker_bin must be configured")
	}
	if sb.JailerUID <= 0 || sb.JailerGID <= 0 {
		return LiveSecurityProfile{}, fmt.Errorf("LIVE_PROFILE_BLOCKED: jailer_uid and jailer_gid must be non-root (>0)")
	}
	if !netCfg.IsolationRequired {
		return LiveSecurityProfile{}, fmt.Errorf("LIVE_PROFILE_BLOCKED: network.isolation_required must be true")
	}
	p := LiveSecurityProfile{
		RequireJailer:       true,
		JailerBin:           sb.JailerBin,
		FirecrackerBin:      sb.FirecrackerBin,
		JailerUID:           sb.JailerUID,
		JailerGID:           sb.JailerGID,
		RequireNetIsolation: true,
		NoHostFSExposure:    true,
		NoPublicEgress:      true,
		SeccompRequired:     true,
	}
	raw, _ := json.Marshal(p)
	sum := sha256.Sum256(raw)
	p.ProfileDigest = hex.EncodeToString(sum[:])
	return p, nil
}

// ResourcePolicy defines explicit bounded limits for future benign microVM execution.
type ResourcePolicy struct {
	VCPUs                  int    `json:"vcpus"`
	MemoryMB               int    `json:"memory_mb"`
	BootTimeoutMS          int64  `json:"boot_timeout_ms"`
	TotalRuntimeTimeoutMS  int64  `json:"total_runtime_timeout_ms"`
	SerialOutputLimitBytes int    `json:"serial_output_limit_bytes"`
	TelemetryEventLimit    int    `json:"telemetry_event_limit"`
	APITimeoutMS           int64  `json:"api_timeout_ms"`
	ShutdownGraceMS        int64  `json:"shutdown_grace_ms"`
	CleanupTimeoutMS       int64  `json:"cleanup_timeout_ms"`
	MaxConcurrentVMs       int    `json:"max_concurrent_vms"`
	MaxDiskMB              int    `json:"max_disk_mb"`
	PolicyDigest           string `json:"policy_digest"`
}

// DefaultStrictResourcePolicy returns conservative bounded limits.
func DefaultStrictResourcePolicy() ResourcePolicy {
	p, _ := ValidateResourcePolicy(ResourcePolicy{
		VCPUs:                  1,
		MemoryMB:               256,
		BootTimeoutMS:          15000,
		TotalRuntimeTimeoutMS:  60000,
		SerialOutputLimitBytes: 64 * 1024,
		TelemetryEventLimit:    500,
		APITimeoutMS:           5000,
		ShutdownGraceMS:        5000,
		CleanupTimeoutMS:       5000,
		MaxConcurrentVMs:       1,
		MaxDiskMB:              256,
	})
	return p
}

// ValidateResourcePolicy rejects zero, negative, or excessive limits and computes a deterministic digest.
func ValidateResourcePolicy(p ResourcePolicy) (ResourcePolicy, error) {
	if p.VCPUs < 1 || p.VCPUs > 4 {
		return ResourcePolicy{}, fmt.Errorf("RESOURCE_POLICY_INVALID: vcpus=%d (allowed 1..4)", p.VCPUs)
	}
	if p.MemoryMB < 64 || p.MemoryMB > 4096 {
		return ResourcePolicy{}, fmt.Errorf("RESOURCE_POLICY_INVALID: memory_mb=%d (allowed 64..4096)", p.MemoryMB)
	}
	if p.BootTimeoutMS < 1000 || p.BootTimeoutMS > 60000 {
		return ResourcePolicy{}, fmt.Errorf("RESOURCE_POLICY_INVALID: boot_timeout_ms=%d (allowed 1000..60000)", p.BootTimeoutMS)
	}
	if p.TotalRuntimeTimeoutMS < p.BootTimeoutMS || p.TotalRuntimeTimeoutMS > 300000 {
		return ResourcePolicy{}, fmt.Errorf("RESOURCE_POLICY_INVALID: total_runtime_timeout_ms=%d", p.TotalRuntimeTimeoutMS)
	}
	if p.SerialOutputLimitBytes < 1024 || p.SerialOutputLimitBytes > (1<<20) {
		return ResourcePolicy{}, fmt.Errorf("RESOURCE_POLICY_INVALID: serial_output_limit_bytes=%d", p.SerialOutputLimitBytes)
	}
	if p.TelemetryEventLimit < 1 || p.TelemetryEventLimit > 1000 {
		return ResourcePolicy{}, fmt.Errorf("RESOURCE_POLICY_INVALID: telemetry_event_limit=%d", p.TelemetryEventLimit)
	}
	if p.APITimeoutMS < 100 || p.APITimeoutMS > 30000 {
		return ResourcePolicy{}, fmt.Errorf("RESOURCE_POLICY_INVALID: api_timeout_ms=%d", p.APITimeoutMS)
	}
	if p.ShutdownGraceMS < 100 || p.ShutdownGraceMS > 30000 {
		return ResourcePolicy{}, fmt.Errorf("RESOURCE_POLICY_INVALID: shutdown_grace_ms=%d", p.ShutdownGraceMS)
	}
	if p.CleanupTimeoutMS < 100 || p.CleanupTimeoutMS > 30000 {
		return ResourcePolicy{}, fmt.Errorf("RESOURCE_POLICY_INVALID: cleanup_timeout_ms=%d", p.CleanupTimeoutMS)
	}
	if p.MaxConcurrentVMs < 1 || p.MaxConcurrentVMs > 4 {
		return ResourcePolicy{}, fmt.Errorf("RESOURCE_POLICY_INVALID: max_concurrent_vms=%d", p.MaxConcurrentVMs)
	}
	if p.MaxDiskMB < 32 || p.MaxDiskMB > 2048 {
		return ResourcePolicy{}, fmt.Errorf("RESOURCE_POLICY_INVALID: max_disk_mb=%d", p.MaxDiskMB)
	}
	p.PolicyDigest = ""
	raw, _ := json.Marshal(p)
	sum := sha256.Sum256(raw)
	p.PolicyDigest = hex.EncodeToString(sum[:])
	return p, nil
}

// NetworkIsolationContract separates planned network configuration from runtime-observed enforcement.
type NetworkIsolationContract struct {
	NetworkMode          NetworkMode `json:"network_mode"`
	NoPublicEgress       bool        `json:"no_public_egress"`
	NoImplicitBridge     bool        `json:"no_implicit_bridge"`
	INetSimPresent       bool        `json:"inetsim_present"`
	INetSimIsNotIsolated bool        `json:"inetsim_is_not_isolation"`
	ConfigDigest         string      `json:"config_digest"`
	RuntimeEnforced      bool        `json:"runtime_enforced"` // Always false until live netns verified
	RuntimeTimestamp     *time.Time  `json:"runtime_timestamp,omitempty"`
}

// BuildNetworkIsolationContract builds a fail-closed network contract.
func BuildNetworkIsolationContract(mode NetworkMode, inetsimPresent bool) (NetworkIsolationContract, error) {
	if mode != NetModeOffline && mode != NetModeDeceptionINetSim && mode != NetModeRestrictedApproved {
		return NetworkIsolationContract{}, fmt.Errorf("INVALID_NETWORK_MODE: %q", mode)
	}
	c := NetworkIsolationContract{
		NetworkMode:          mode,
		NoPublicEgress:       true,
		NoImplicitBridge:     true,
		INetSimPresent:       inetsimPresent,
		INetSimIsNotIsolated: true,
		RuntimeEnforced:      false,
	}
	raw, _ := json.Marshal(c)
	sum := sha256.Sum256(raw)
	c.ConfigDigest = hex.EncodeToString(sum[:])
	return c, nil
}
