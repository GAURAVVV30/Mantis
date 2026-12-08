package sandbox

import (
	"context"
	"debug/elf"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/GAURAVVV30/Mantis/internal/config"
)

const (
	DefaultGuestManifestPath = "/var/lib/mantis/guest/manifest.json"
	GuestManifestSchema      = "mantis.guest.artifacts/v1"
	ext4SuperblockOffset     = 1024
	ext4MagicOffset          = 0x38
	ext4Magic                = 0xEF53
)

// AuditStatus represents Stage 36.1 deterministic check outcomes.
type AuditStatus string

const (
	AuditPass       AuditStatus = "PASS"
	AuditFail       AuditStatus = "FAIL"
	AuditUnknown    AuditStatus = "UNKNOWN"
	AuditNotChecked AuditStatus = "NOT_CHECKED"
)

// GuestManifestArtifact describes one kernel or rootfs entry in manifest.json.
type GuestManifestArtifact struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Base   string `json:"base,omitempty"`
}

// GuestManifestFile models /var/lib/mantis/guest/manifest.json.
type GuestManifestFile struct {
	Schema string                `json:"schema"`
	Arch   string                `json:"arch"`
	Kernel GuestManifestArtifact `json:"kernel"`
	Rootfs GuestManifestArtifact `json:"rootfs"`
}

// PreflightReport summarizes read-only kernel, rootfs, staging, and config checks.
type PreflightReport struct {
	ManifestPath        string                 `json:"manifest_path"`
	StagingDir          string                 `json:"staging_dir,omitempty"`
	ManifestIntegrity   AuditStatus            `json:"manifest_integrity"`
	ImmutableStaging    AuditStatus            `json:"immutable_staging"`
	KernelCompatibility AuditStatus            `json:"kernel_compatibility"`
	RootfsIntegrity     AuditStatus            `json:"rootfs_integrity"`
	KernelArch          string                 `json:"kernel_arch,omitempty"`
	Ext4MagicValid      bool                   `json:"ext4_magic_valid"`
	StagedKernel        *StagedArtifact        `json:"staged_kernel,omitempty"`
	StagedRootfs        *StagedArtifact        `json:"staged_rootfs,omitempty"`
	ConfigAudit         map[string]AuditStatus `json:"config_audit"`
	Blockers            []string               `json:"blockers"`
}

// LoadAndVerifyGuestManifest parses manifestPath safely (no symlinks/traversal) and validates schema + digests.
func LoadAndVerifyGuestManifest(manifestPath string) (GuestManifestFile, error) {
	if strings.TrimSpace(manifestPath) == "" || strings.Contains(manifestPath, "..") {
		return GuestManifestFile{}, fmt.Errorf("UNSAFE_MANIFEST_PATH: %q", manifestPath)
	}
	clean := filepath.Clean(manifestPath)
	if !filepath.IsAbs(clean) {
		return GuestManifestFile{}, fmt.Errorf("UNSAFE_MANIFEST_PATH: %q must be absolute", manifestPath)
	}
	lst, err := os.Lstat(clean)
	if err != nil {
		return GuestManifestFile{}, err
	}
	if lst.Mode()&os.ModeSymlink != 0 || !lst.Mode().IsRegular() {
		return GuestManifestFile{}, fmt.Errorf("UNSAFE_MANIFEST_FILE: %q must be a regular non-symlink file", clean)
	}
	raw, err := os.ReadFile(clean)
	if err != nil {
		return GuestManifestFile{}, err
	}
	var m GuestManifestFile
	if err := json.Unmarshal(raw, &m); err != nil {
		return GuestManifestFile{}, fmt.Errorf("INVALID_MANIFEST_JSON: %w", err)
	}
	if m.Schema != GuestManifestSchema {
		return GuestManifestFile{}, fmt.Errorf("INVALID_MANIFEST_SCHEMA: got %q want %q", m.Schema, GuestManifestSchema)
	}
	if m.Arch != "amd64" {
		return GuestManifestFile{}, fmt.Errorf("UNSUPPORTED_ARCH: %q", m.Arch)
	}
	if len(strings.TrimSpace(m.Kernel.SHA256)) != 64 || len(strings.TrimSpace(m.Rootfs.SHA256)) != 64 {
		return GuestManifestFile{}, fmt.Errorf("INVALID_MANIFEST_DIGESTS")
	}
	return m, nil
}

// InspectELFKernelArch verifies vmlinux ELF64 x86_64 header without running strings heuristics.
func InspectELFKernelArch(path string) (string, error) {
	ef, err := elf.Open(path)
	if err != nil {
		return "", fmt.Errorf("NOT_VALID_ELF: %w", err)
	}
	defer ef.Close()
	if ef.Class != elf.ELFCLASS64 || ef.Machine != elf.EM_X86_64 {
		return "", fmt.Errorf("UNSUPPORTED_ELF_ARCH: class=%v machine=%v", ef.Class, ef.Machine)
	}
	return "x86_64", nil
}

// InspectExt4Superblock verifies the ext4 superblock magic (0xEF53) read-only without repairing.
func InspectExt4Superblock(path string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	buf := make([]byte, 2)
	if _, err := f.ReadAt(buf, ext4SuperblockOffset+ext4MagicOffset); err != nil {
		return false, fmt.Errorf("READ_EXT4_SUPERBLOCK: %w", err)
	}
	magic := binary.LittleEndian.Uint16(buf)
	return magic == ext4Magic, nil
}

// AuditFirecrackerConfig inspects the actual Firecracker & Jailer config without optimistic assumptions.
func AuditFirecrackerConfig(cfg config.SandboxConfig, netCfg config.NetworkConfig, assets BootAssets) map[string]AuditStatus {
	res := map[string]AuditStatus{
		"kernel_image_path":          AuditFail,
		"rootfs_block_device":        AuditFail,
		"boot_arguments":             AuditFail,
		"serial_console":             AuditFail,
		"machine_resource_limits":    AuditFail,
		"no_host_fs_sharing":         AuditPass,
		"no_host_device_passthrough": AuditPass,
		"network_isolation":          AuditNotChecked, // Never PASS solely from config flag
		"jailer_confinement":         AuditNotChecked, // Runtime confinement requires live proof
	}
	if filepath.IsAbs(assets.KernelPath) && !strings.Contains(assets.KernelPath, "..") {
		res["kernel_image_path"] = AuditPass
	}
	if filepath.IsAbs(assets.RootfsPath) && !strings.Contains(assets.RootfsPath, "..") {
		res["rootfs_block_device"] = AuditPass
	}
	if strings.Contains(assets.KernelArgs, "root=/dev/vda") {
		res["boot_arguments"] = AuditPass
	}
	if strings.Contains(assets.KernelArgs, "console=ttyS0") {
		res["serial_console"] = AuditPass
	}
	if cfg.MaxVCPUs > 0 && cfg.MaxVCPUs <= 4 && cfg.MaxMemoryMB >= 64 && cfg.MaxMemoryMB <= 4096 && cfg.ShutdownTimeout > 0 {
		res["machine_resource_limits"] = AuditPass
	}
	if !netCfg.IsolationRequired {
		res["network_isolation"] = AuditFail
	}
	if !cfg.RequireJailer {
		res["jailer_confinement"] = AuditFail
	} else if _, err := exec.LookPath("jailer"); err != nil {
		res["jailer_confinement"] = AuditFail
	}
	return res
}

// RunGuestPreflight executes read-only manifest, ELF, ext4, staging, and config audits.
func RunGuestPreflight(ctx context.Context, cfg config.Config, manifestPath, stagingDir string) PreflightReport {
	_ = ctx
	rep := PreflightReport{
		ManifestPath:        manifestPath,
		StagingDir:          stagingDir,
		ManifestIntegrity:   AuditFail,
		ImmutableStaging:    AuditNotChecked,
		KernelCompatibility: AuditUnknown,
		RootfsIntegrity:     AuditFail,
		Blockers:            []string{},
	}

	m, err := LoadAndVerifyGuestManifest(manifestPath)
	if err != nil {
		rep.Blockers = append(rep.Blockers, err.Error())
		rep.ConfigAudit = AuditFirecrackerConfig(cfg.Sandbox, cfg.Network, BootAssets{
			KernelPath: cfg.Sandbox.KernelPath, RootfsPath: cfg.Sandbox.RootfsPath, KernelArgs: cfg.Sandbox.KernelArgs,
		})
		return rep
	}
	rep.ManifestIntegrity = AuditPass

	if stagingDir != "" {
		kStaged, kErr := StageImmutableArtifact(m.Kernel.Path, m.Kernel.SHA256, stagingDir, 256<<20)
		rStaged, rErr := StageImmutableArtifact(m.Rootfs.Path, m.Rootfs.SHA256, stagingDir, 1024<<20)
		if kErr != nil || rErr != nil {
			rep.ImmutableStaging = AuditFail
			if kErr != nil {
				rep.Blockers = append(rep.Blockers, "kernel staging: "+kErr.Error())
			}
			if rErr != nil {
				rep.Blockers = append(rep.Blockers, "rootfs staging: "+rErr.Error())
			}
		} else {
			rep.ImmutableStaging = AuditPass
			rep.StagedKernel = &kStaged
			rep.StagedRootfs = &rStaged
			if arch, aErr := InspectELFKernelArch(kStaged.StagedPath); aErr == nil {
				rep.KernelArch = arch
			} else {
				rep.Blockers = append(rep.Blockers, aErr.Error())
			}
			if ok, eErr := InspectExt4Superblock(rStaged.StagedPath); eErr == nil && ok {
				rep.Ext4MagicValid = true
				rep.RootfsIntegrity = AuditPass
			} else {
				rep.Blockers = append(rep.Blockers, fmt.Sprintf("ext4 validation failed: valid=%v err=%v", ok, eErr))
			}
		}
	}

	// VirtIO compatibility cannot be inferred from strings; remains UNKNOWN until bounded benign boot succeeds.
	rep.Blockers = append(rep.Blockers, "VirtIO block/serial compatibility for guest kernel is UNKNOWN until approved bounded benign boot")
	rep.ConfigAudit = AuditFirecrackerConfig(cfg.Sandbox, cfg.Network, BootAssets{
		KernelPath: m.Kernel.Path, RootfsPath: m.Rootfs.Path, KernelArgs: cfg.Sandbox.KernelArgs,
	})
	return rep
}
