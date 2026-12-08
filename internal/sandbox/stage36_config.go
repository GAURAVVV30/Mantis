package sandbox

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// NetworkMode explicitly declares microVM network isolation posture.
type NetworkMode string

const (
	NetModeOffline            NetworkMode = "offline"
	NetModeDeceptionINetSim   NetworkMode = "deception_inetsim"
	NetModeRestrictedApproved NetworkMode = "restricted_approved"
)

// StagedArtifact represents an immutable, content-addressed read-only (0400) copy of a verified artifact.
// Threat model: eliminates TOCTOU content-in-place modification between digest verification and runtime use.
type StagedArtifact struct {
	SourcePath string `json:"source_path"`
	StagedPath string `json:"staged_path"`
	SHA256     string `json:"sha256"`
	Size       int64  `json:"size"`
	ReadOnly   bool   `json:"read_only"`
}

// StageImmutableArtifact verifies srcPath (no symlinks, no traversal, not world-writable),
// streams its opened file descriptor once into a 0400 content-addressed staging file while hashing,
// and fails closed on SHA-256 mismatch.
func StageImmutableArtifact(srcPath, expectedSHA256, stagingDir string, maxBytes int64) (StagedArtifact, error) {
	if strings.TrimSpace(srcPath) == "" || strings.Contains(srcPath, "..") {
		return StagedArtifact{}, fmt.Errorf("UNSAFE_ARTIFACT_PATH: %q", srcPath)
	}
	cleanSrc := filepath.Clean(srcPath)
	if !filepath.IsAbs(cleanSrc) {
		return StagedArtifact{}, fmt.Errorf("UNSAFE_ARTIFACT_PATH: %q must be absolute", srcPath)
	}
	if len(strings.TrimSpace(expectedSHA256)) != 64 {
		return StagedArtifact{}, fmt.Errorf("UNVERIFIED_DIGEST: expected 64-char sha256")
	}
	lst, err := os.Lstat(cleanSrc)
	if err != nil {
		return StagedArtifact{}, err
	}
	if lst.Mode()&os.ModeSymlink != 0 {
		return StagedArtifact{}, fmt.Errorf("SYMLINK_REJECTED: %q", cleanSrc)
	}
	if !lst.Mode().IsRegular() {
		return StagedArtifact{}, fmt.Errorf("NOT_REGULAR_FILE: %q", cleanSrc)
	}
	if lst.Mode().Perm()&0o002 != 0 {
		return StagedArtifact{}, fmt.Errorf("INSECURE_PERMISSIONS: %q is world-writable", cleanSrc)
	}

	if err := os.MkdirAll(filepath.Clean(stagingDir), 0o750); err != nil {
		return StagedArtifact{}, err
	}
	srcFile, err := os.Open(cleanSrc)
	if err != nil {
		return StagedArtifact{}, err
	}
	defer srcFile.Close()

	tmp, err := os.CreateTemp(filepath.Clean(stagingDir), ".stage-*.tmp")
	if err != nil {
		return StagedArtifact{}, err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	if maxBytes <= 0 {
		maxBytes = 512 << 20
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(srcFile, maxBytes+1))
	if err != nil {
		_ = tmp.Close()
		return StagedArtifact{}, err
	}
	if n > maxBytes {
		_ = tmp.Close()
		return StagedArtifact{}, fmt.Errorf("ARTIFACT_TOO_LARGE: exceeds %d bytes", maxBytes)
	}
	actual := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(actual, strings.TrimSpace(expectedSHA256)) {
		_ = tmp.Close()
		return StagedArtifact{}, fmt.Errorf("DIGEST_MISMATCH: expected %s got %s", expectedSHA256, actual)
	}
	if err := tmp.Chmod(0o400); err != nil {
		_ = tmp.Close()
		return StagedArtifact{}, err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return StagedArtifact{}, err
	}
	if err := tmp.Close(); err != nil {
		return StagedArtifact{}, err
	}

	stagedPath := filepath.Join(filepath.Clean(stagingDir), actual+".staged")
	if err := os.Rename(tmpName, stagedPath); err != nil {
		return StagedArtifact{}, err
	}
	return StagedArtifact{
		SourcePath: cleanSrc,
		StagedPath: stagedPath,
		SHA256:     actual,
		Size:       n,
		ReadOnly:   true,
	}, nil
}

// MicroVMConfig is a deterministic, policy-checked Firecracker microVM configuration.
type MicroVMConfig struct {
	VMID              string      `json:"vm_id"`
	CaseID            string      `json:"case_id"`
	RunID             string      `json:"run_id"`
	VCPUs             int         `json:"vcpus"`
	MemoryMB          int         `json:"memory_mb"`
	KernelDigest      string      `json:"kernel_digest"`
	RootfsDigest      string      `json:"rootfs_digest"`
	BootArgs          string      `json:"boot_args"`
	NetworkMode       NetworkMode `json:"network_mode"`
	TelemetryChannel  string      `json:"telemetry_channel"`
	ShutdownTimeoutMS int64       `json:"shutdown_timeout_ms"`
	MaxEvents         int         `json:"max_events"`
	IsolationPolicy   string      `json:"isolation_policy"`
	RuntimeVersion    string      `json:"runtime_version"`
	ApprovalRef       string      `json:"approval_ref"`
	HostFSExposed     bool        `json:"host_fs_exposed"`
	PublicEgress      bool        `json:"public_egress"`
	ConfigDigest      string      `json:"config_digest"`
}

// BuildMicroVMConfig validates bounds and isolation policy, then computes a deterministic ConfigDigest.
func BuildMicroVMConfig(cfg MicroVMConfig) (MicroVMConfig, error) {
	if strings.TrimSpace(cfg.VMID) == "" || strings.TrimSpace(cfg.CaseID) == "" || strings.TrimSpace(cfg.RunID) == "" {
		return MicroVMConfig{}, fmt.Errorf("vm_id, case_id, and run_id are required")
	}
	if cfg.VCPUs <= 0 || cfg.VCPUs > 4 || cfg.MemoryMB < 64 || cfg.MemoryMB > 4096 {
		return MicroVMConfig{}, fmt.Errorf("INVALID_RESOURCE_BOUNDS: vcpus=%d memory_mb=%d", cfg.VCPUs, cfg.MemoryMB)
	}
	if len(strings.TrimSpace(cfg.KernelDigest)) != 64 || len(strings.TrimSpace(cfg.RootfsDigest)) != 64 {
		return MicroVMConfig{}, fmt.Errorf("MISSING_ARTIFACT_DIGEST: kernel and rootfs 64-char sha256 required")
	}
	if cfg.HostFSExposed || cfg.PublicEgress {
		return MicroVMConfig{}, fmt.Errorf("ISOLATION_POLICY_VIOLATION: host_fs_exposed and public_egress must be false")
	}
	switch cfg.NetworkMode {
	case NetModeOffline, NetModeDeceptionINetSim, NetModeRestrictedApproved:
	default:
		return MicroVMConfig{}, fmt.Errorf("UNSUPPORTED_NETWORK_MODE: %q", cfg.NetworkMode)
	}
	if strings.TrimSpace(cfg.ApprovalRef) == "" {
		return MicroVMConfig{}, fmt.Errorf("APPROVAL_REQUIRED: approval_ref must be set")
	}
	if cfg.ShutdownTimeoutMS <= 0 {
		cfg.ShutdownTimeoutMS = int64((10 * time.Second).Milliseconds())
	}
	if cfg.MaxEvents <= 0 || cfg.MaxEvents > 1000 {
		cfg.MaxEvents = 1000
	}
	if cfg.IsolationPolicy == "" {
		cfg.IsolationPolicy = "firecracker-jailer-strict-v1"
	}

	cfg.ConfigDigest = ""
	raw, err := json.Marshal(cfg)
	if err != nil {
		return MicroVMConfig{}, err
	}
	sum := sha256.Sum256(raw)
	cfg.ConfigDigest = hex.EncodeToString(sum[:])
	return cfg, nil
}
