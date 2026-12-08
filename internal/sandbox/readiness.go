package sandbox

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"

	"github.com/GAURAVVV30/Mantis/internal/config"
)

// ReadinessStatus classifies host Firecracker/KVM readiness.
type ReadinessStatus string

const (
	ReadinessReady                ReadinessStatus = "READY"
	ReadinessReadyWithLimitations ReadinessStatus = "READY_WITH_LIMITATIONS"
	ReadinessUnavailable          ReadinessStatus = "UNAVAILABLE"
	ReadinessMisconfigured        ReadinessStatus = "MISCONFIGURED"
)

// HostReadinessReport provides a structured assessment of KVM, Firecracker, Jailer, assets, CPU, RAM, and disk.
type HostReadinessReport struct {
	Status           ReadinessStatus     `json:"status"`
	CPUVirtualized   bool                `json:"cpu_virtualized"`
	KVMPresent       bool                `json:"kvm_present"`
	KVMWritable      bool                `json:"kvm_writable"`
	FreeMemoryMB     uint64              `json:"free_memory_mb"`
	FreeDiskMB       uint64              `json:"free_disk_mb"`
	Checks           []PrerequisiteCheck `json:"checks"`
	Reasons          []string            `json:"reasons,omitempty"`
	PrivilegeNotes   []string            `json:"privilege_notes,omitempty"`
	LiveDetonationOK bool                `json:"live_detonation_ok"`
}

// AssessHostReadiness evaluates whether this host can safely run Firecracker microVMs without
// silently falling back to Docker or weaker isolation.
func AssessHostReadiness(ctx context.Context, cfg config.SandboxConfig, runtimeDir, kvmPath string) HostReadinessReport {
	base := CheckHostPrerequisites(ctx, cfg, runtimeDir, kvmPath)
	rep := HostReadinessReport{
		Checks:         base.Checks,
		CPUVirtualized: hasCPUVirt(),
		FreeMemoryMB:   readFreeMemMB(),
		FreeDiskMB:     readFreeDiskMB(runtimeDir),
		PrivilegeNotes: []string{
			"Access to /dev/kvm requires membership in the 'kvm' group or elevated privileges.",
			"Stage 5 nftables/network-namespace isolation requires CAP_NET_ADMIN.",
		},
	}

	if strings.TrimSpace(kvmPath) == "" {
		kvmPath = defaultKVMDevicePath
	}
	if _, err := os.Stat(kvmPath); err == nil {
		rep.KVMPresent = true
		if f, oErr := os.OpenFile(kvmPath, os.O_RDWR, 0); oErr == nil {
			rep.KVMWritable = true
			_ = f.Close()
		}
	}

	var missingRequired, misconfigured, warnings []string
	for _, c := range base.Checks {
		if c.Status == "fail" {
			if c.Name == "kernel_image" || c.Name == "base_rootfs" || c.Name == "runtime_dir" {
				misconfigured = append(misconfigured, c.Name+": "+c.Detail)
			} else {
				missingRequired = append(missingRequired, c.Name+": "+c.Detail)
			}
		} else if c.Status == "warn" {
			warnings = append(warnings, c.Name+": "+c.Detail)
		}
	}

	switch {
	case !rep.CPUVirtualized || !rep.KVMPresent || len(missingRequired) > 0:
		rep.Status = ReadinessUnavailable
		rep.Reasons = append(rep.Reasons, missingRequired...)
		if !rep.CPUVirtualized {
			rep.Reasons = append(rep.Reasons, "CPU virtualization (vmx/svm) not detected")
		}
		if !rep.KVMPresent {
			rep.Reasons = append(rep.Reasons, "/dev/kvm not present")
		}
	case len(misconfigured) > 0:
		rep.Status = ReadinessMisconfigured
		rep.Reasons = append(rep.Reasons, misconfigured...)
	case !rep.KVMWritable || len(warnings) > 0:
		rep.Status = ReadinessReadyWithLimitations
		if !rep.KVMWritable {
			rep.Reasons = append(rep.Reasons, "/dev/kvm is not read/write accessible to current user")
		}
		rep.Reasons = append(rep.Reasons, warnings...)
	default:
		rep.Status = ReadinessReady
		rep.LiveDetonationOK = true
	}

	return rep
}

func hasCPUVirt() bool {
	b, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return false
	}
	s := string(b)
	return strings.Contains(s, " vmx") || strings.Contains(s, " svm")
}

func readFreeMemMB() uint64 {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "MemAvailable:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				kb, _ := strconv.ParseUint(fields[1], 10, 64)
				return kb / 1024
			}
		}
	}
	return 0
}

func readFreeDiskMB(path string) uint64 {
	if strings.TrimSpace(path) == "" {
		path = "."
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		if err := syscall.Statfs(".", &st); err != nil {
			return 0
		}
	}
	return (st.Bavail * uint64(st.Bsize)) / (1024 * 1024)
}

// FormatReadinessSummary returns a concise human-readable summary.
func (r HostReadinessReport) FormatReadinessSummary() string {
	return fmt.Sprintf("status=%s cpu_virt=%v kvm=%v/%v free_ram=%dMB free_disk=%dMB reasons=%v",
		r.Status, r.CPUVirtualized, r.KVMPresent, r.KVMWritable, r.FreeMemoryMB, r.FreeDiskMB, r.Reasons)
}
