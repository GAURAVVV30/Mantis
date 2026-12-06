package kernelprofile

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/config"
)

// Registry manages the controlled set of guest Linux kernel analysis profiles.
// Profiles are immutable once registered and never modify the host kernel.
type Registry struct {
	mu       sync.RWMutex
	profiles map[string]KernelProfile
}

// NewRegistry initializes the Stage 21 kernel profile registry with reproducible guest profiles.
func NewRegistry(cfg config.Config) *Registry {
	kernelPath := strings.TrimSpace(cfg.Sandbox.KernelPath)
	if kernelPath == "" {
		kernelPath = "/var/lib/mantis/kernels/vmlinux-6.1-lts-x86_64"
	}
	rootfsPath := strings.TrimSpace(cfg.Sandbox.RootfsPath)
	if rootfsPath == "" {
		rootfsPath = "/var/lib/mantis/images/mantis-kernel-guest-6.1.ext4"
	}
	kernelArgs := strings.TrimSpace(cfg.Sandbox.KernelArgs)
	if kernelArgs == "" {
		kernelArgs = "console=ttyS0 reboot=k panic=1 pci=off nomodule_sig_enforce=0"
	}

	r := &Registry{
		profiles: make(map[string]KernelProfile),
	}

	defaults := []KernelProfile{
		{
			ProfileID:              "linux-6.1-lts-x86_64-kprobes-v1",
			ProfileVersion:         "mantis.stage21.profile/v1",
			Name:                   "Linux 6.1 LTS x86_64 (kprobes/tracepoints/audit)",
			Description:            "Reproducible Firecracker guest kernel 6.1 LTS with tracepoints, kprobes, auditd, and module notifier telemetry.",
			KernelVersion:          "6.1.90",
			KernelBuildID:          "fc-6.1.90-mantis-kprobes-v1",
			KernelConfigRef:        "configs/kernels/linux-6.1-lts-x86_64.config",
			KernelSourceProvenance: "upstream-linux-6.1.90-reproducible-defconfig",
			KernelPath:             kernelPath,
			KernelSHA256:           "0000000000000000000000000000000000000000000000000000000000006190",
			GuestImageID:           "mantis-kernel-rootfs-6.1-v1",
			GuestImageSHA256:       "0000000000000000000000000000000000000000000000000000000000001001",
			RootfsPath:             rootfsPath,
			KernelArgs:             kernelArgs,
			Architecture:           "x86_64",
			AvailableInstrumentation: []string{
				"tracepoints",
				"kprobes",
				"ftrace_syscalls",
				"auditd",
				"module_notifier",
				"proc_connector",
				"inetsim_boundary",
			},
			SecurityMitigations: []string{
				"KASLR",
				"SMEP",
				"SMAP",
				"KPTI",
				"CONFIG_STRICT_KERNEL_RWX",
			},
			SupportedArtifactClasses: []ArtifactClass{
				ClassKernelModule,
				ClassELFKernelObject,
				ClassKernelDriver,
				ClassKernelExploit,
				ClassUserspaceKernelExploit,
			},
			AllowedModes: []KernelExecutionMode{
				ModeObserveOnly,
				ModeLoadModuleIsolated,
				ModeExecExploitIsolated,
				ModeDriverProbeIsolated,
			},
			MinVCPUs:                 1,
			MaxVCPUs:                 2,
			MinMemoryMB:              256,
			MaxMemoryMB:              1024,
			DiskMB:                   1024,
			DefaultTimeout:           45 * time.Second,
			MaxTimeout:               180 * time.Second,
			NetworkSimulationPolicy:  "inetsim_isolated_mandatory",
			TelemetryPolicy:          "host_authoritative_guest_untrusted",
			CompatibilityConstraints: "Requires x86_64 ELF; kernel modules must match vermagic 6.1.* unless explicitly observed as incompatible.",
			KnownLimitations: []string{
				"eBPF CO-RE BTF ringbuf may be unavailable on minimal 6.1 Firecracker guest builds; falls back to tracepoints/kprobes.",
				"Compromised guest kernel can hide modules from in-guest lsmod/procfs.",
			},
		},
		{
			ProfileID:              "linux-6.6-lts-x86_64-ebpf-v1",
			ProfileVersion:         "mantis.stage21.profile/v1",
			Name:                   "Linux 6.6 LTS x86_64 (eBPF BTF/LSM/tracepoints)",
			Description:            "Reproducible Firecracker guest kernel 6.6 LTS with BTF, eBPF tracepoints, KRSI/BPF LSM hooks, and auditd.",
			KernelVersion:          "6.6.45",
			KernelBuildID:          "fc-6.6.45-mantis-ebpf-v1",
			KernelConfigRef:        "configs/kernels/linux-6.6-lts-x86_64.config",
			KernelSourceProvenance: "upstream-linux-6.6.45-reproducible-btf-defconfig",
			KernelPath:             kernelPath,
			KernelSHA256:           "0000000000000000000000000000000000000000000000000000000000006645",
			GuestImageID:           "mantis-kernel-rootfs-6.6-v1",
			GuestImageSHA256:       "0000000000000000000000000000000000000000000000000000000000001002",
			RootfsPath:             rootfsPath,
			KernelArgs:             kernelArgs,
			Architecture:           "x86_64",
			AvailableInstrumentation: []string{
				"ebpf_tracepoints",
				"ebpf_lsm",
				"tracepoints",
				"ftrace_syscalls",
				"auditd",
				"module_notifier",
				"inetsim_boundary",
			},
			SecurityMitigations: []string{
				"KASLR",
				"SMEP",
				"SMAP",
				"KPTI",
				"CONFIG_STRICT_KERNEL_RWX",
				"CONFIG_DEBUG_INFO_BTF",
			},
			SupportedArtifactClasses: []ArtifactClass{
				ClassKernelModule,
				ClassELFKernelObject,
				ClassKernelDriver,
				ClassKernelExploit,
				ClassUserspaceKernelExploit,
			},
			AllowedModes: []KernelExecutionMode{
				ModeObserveOnly,
				ModeLoadModuleIsolated,
				ModeExecExploitIsolated,
				ModeDriverProbeIsolated,
			},
			MinVCPUs:                 1,
			MaxVCPUs:                 2,
			MinMemoryMB:              512,
			MaxMemoryMB:              1024,
			DiskMB:                   1024,
			DefaultTimeout:           45 * time.Second,
			MaxTimeout:               180 * time.Second,
			NetworkSimulationPolicy:  "inetsim_isolated_mandatory",
			TelemetryPolicy:          "host_authoritative_guest_untrusted",
			CompatibilityConstraints: "Requires x86_64 ELF; kernel modules must match vermagic 6.6.*.",
			KnownLimitations: []string{
				"Kernel-space rootkits with arbitrary write may still unhook eBPF or ftrace callbacks inside the guest.",
			},
		},
	}

	for _, p := range defaults {
		p.ConfigHash = ComputeProfileHash(p)
		r.profiles[p.ProfileID] = p
	}
	return r
}

// ComputeProfileHash computes a deterministic SHA-256 hash over the immutable profile definition.
func ComputeProfileHash(p KernelProfile) string {
	p.ConfigHash = ""
	raw, _ := json.Marshal(p)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// Register adds a new immutable profile to the registry if its ID does not already exist.
func (r *Registry) Register(p KernelProfile) error {
	if hasUnsafeID(p.ProfileID) || strings.TrimSpace(p.KernelVersion) == "" || strings.TrimSpace(p.Architecture) == "" {
		return fmt.Errorf("%w: invalid profile_id, kernel_version, or architecture", ErrInvalidProfile)
	}
	p.ConfigHash = ComputeProfileHash(p)
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.profiles[p.ProfileID]; exists {
		return fmt.Errorf("%w: profile %q already registered and immutable", ErrInvalidProfile, p.ProfileID)
	}
	r.profiles[p.ProfileID] = p
	return nil
}

// ListProfiles returns all registered kernel profiles sorted by ProfileID.
func (r *Registry) ListProfiles() []KernelProfile {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]KernelProfile, 0, len(r.profiles))
	for _, p := range r.profiles {
		out = append(out, cloneProfile(p))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ProfileID < out[j].ProfileID })
	return out
}

// GetProfile returns an immutable copy of a registered KernelProfile.
func (r *Registry) GetProfile(profileID string) (KernelProfile, error) {
	if hasUnsafeID(profileID) {
		return KernelProfile{}, fmt.Errorf("%w: invalid profile_id", ErrInvalidProfile)
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	p, ok := r.profiles[profileID]
	if !ok {
		return KernelProfile{}, fmt.Errorf("%w: profile %q not found", ErrInvalidProfile, profileID)
	}
	return cloneProfile(p), nil
}

func cloneProfile(p KernelProfile) KernelProfile {
	p.AvailableInstrumentation = append([]string(nil), p.AvailableInstrumentation...)
	p.SecurityMitigations = append([]string(nil), p.SecurityMitigations...)
	p.SupportedArtifactClasses = append([]ArtifactClass(nil), p.SupportedArtifactClasses...)
	p.AllowedModes = append([]KernelExecutionMode(nil), p.AllowedModes...)
	p.KnownLimitations = append([]string(nil), p.KnownLimitations...)
	return p
}
