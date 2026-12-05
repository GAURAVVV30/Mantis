package sandbox

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/GAURAVVV30/Mantis/internal/config"
)

const defaultKVMDevicePath = "/dev/kvm"

// CheckHostPrerequisites performs passive verification of KVM, Firecracker, optional Jailer,
// configured VM boot assets, and the runtime workspace directory without starting a VM.
func CheckHostPrerequisites(ctx context.Context, cfg config.SandboxConfig, runtimeDir, kvmPath string) PrerequisiteReport {
	_ = ctx
	if strings.TrimSpace(kvmPath) == "" {
		kvmPath = defaultKVMDevicePath
	}

	checks := make([]PrerequisiteCheck, 0, 6)
	ready := true

	kvmChk := checkKVMDevice(kvmPath)
	if kvmChk.Required && kvmChk.Status == "fail" {
		ready = false
	}
	checks = append(checks, kvmChk)

	fcChk := checkExecutable("firecracker_binary", cfg.FirecrackerBin, true)
	if fcChk.Required && fcChk.Status == "fail" {
		ready = false
	}
	checks = append(checks, fcChk)

	jailerChk := checkExecutable("jailer_binary", cfg.JailerBin, cfg.RequireJailer)
	if jailerChk.Required && jailerChk.Status == "fail" {
		ready = false
	}
	checks = append(checks, jailerChk)

	kernelChk := checkAssetFile("kernel_image", cfg.KernelPath, 0)
	if kernelChk.Status == "fail" {
		ready = false
	}
	checks = append(checks, kernelChk)

	maxDiskBytes := int64(cfg.MaxDiskMB) * 1024 * 1024
	rootfsChk := checkAssetFile("base_rootfs", cfg.RootfsPath, maxDiskBytes)
	if rootfsChk.Status == "fail" {
		ready = false
	}
	checks = append(checks, rootfsChk)

	rtChk := checkRuntimeDir(runtimeDir)
	if rtChk.Status == "fail" {
		ready = false
	}
	checks = append(checks, rtChk)

	return PrerequisiteReport{
		Runtime: cfg.Runtime,
		Ready:   ready,
		Checks:  checks,
	}
}

func checkKVMDevice(kvmPath string) PrerequisiteCheck {
	info, err := os.Stat(kvmPath)
	if err != nil {
		return PrerequisiteCheck{
			Name:     "kvm_device",
			Status:   "fail",
			Required: true,
			Detail:   fmt.Sprintf("%s inaccessible: %v", kvmPath, err),
		}
	}
	if info.Mode()&os.ModeCharDevice == 0 {
		return PrerequisiteCheck{
			Name:     "kvm_device",
			Status:   "fail",
			Required: true,
			Detail:   fmt.Sprintf("%s is not a character device", kvmPath),
		}
	}
	f, err := os.OpenFile(kvmPath, os.O_RDWR, 0)
	if err != nil {
		return PrerequisiteCheck{
			Name:     "kvm_device",
			Status:   "fail",
			Required: true,
			Detail:   fmt.Sprintf("%s read/write access denied: %v", kvmPath, err),
		}
	}
	_ = f.Close()

	return PrerequisiteCheck{
		Name:     "kvm_device",
		Status:   "pass",
		Required: true,
		Detail:   fmt.Sprintf("%s available with read/write access", kvmPath),
	}
}

func checkExecutable(name, bin string, required bool) PrerequisiteCheck {
	trimmed := strings.TrimSpace(bin)
	if trimmed == "" {
		status := "warn"
		if required {
			status = "fail"
		}
		return PrerequisiteCheck{
			Name:     name,
			Status:   status,
			Required: required,
			Detail:   "binary path not configured",
		}
	}

	resolved, err := exec.LookPath(trimmed)
	if err != nil {
		status := "warn"
		if required {
			status = "fail"
		}
		return PrerequisiteCheck{
			Name:     name,
			Status:   status,
			Required: required,
			Detail:   fmt.Sprintf("%q not found or not executable: %v", trimmed, err),
		}
	}

	return PrerequisiteCheck{
		Name:     name,
		Status:   "pass",
		Required: required,
		Detail:   fmt.Sprintf("found at %s", resolved),
	}
}

func checkAssetFile(name, path string, maxBytes int64) PrerequisiteCheck {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return PrerequisiteCheck{
			Name:     name,
			Status:   "fail",
			Required: true,
			Detail:   "asset path not configured",
		}
	}
	if strings.ContainsRune(trimmed, '\x00') || strings.Contains(strings.ReplaceAll(trimmed, "\\", "/"), "..") {
		return PrerequisiteCheck{
			Name:     name,
			Status:   "fail",
			Required: true,
			Detail:   fmt.Sprintf("unsafe asset path %q", trimmed),
		}
	}
	info, err := os.Lstat(trimmed)
	if err != nil {
		return PrerequisiteCheck{
			Name:     name,
			Status:   "fail",
			Required: true,
			Detail:   fmt.Sprintf("stat %q: %v", trimmed, err),
		}
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return PrerequisiteCheck{
			Name:     name,
			Status:   "fail",
			Required: true,
			Detail:   fmt.Sprintf("%q must be a regular non-symlink file", trimmed),
		}
	}
	if info.Size() == 0 {
		return PrerequisiteCheck{
			Name:     name,
			Status:   "fail",
			Required: true,
			Detail:   fmt.Sprintf("%q is empty", trimmed),
		}
	}
	if maxBytes > 0 && info.Size() > maxBytes {
		return PrerequisiteCheck{
			Name:     name,
			Status:   "fail",
			Required: true,
			Detail:   fmt.Sprintf("%q size (%d bytes) exceeds max_disk_mb limit (%d bytes)", trimmed, info.Size(), maxBytes),
		}
	}
	f, err := os.Open(trimmed)
	if err != nil {
		return PrerequisiteCheck{
			Name:     name,
			Status:   "fail",
			Required: true,
			Detail:   fmt.Sprintf("open %q: %v", trimmed, err),
		}
	}
	_ = f.Close()

	return PrerequisiteCheck{
		Name:     name,
		Status:   "pass",
		Required: true,
		Detail:   fmt.Sprintf("valid regular file %q (%d bytes)", trimmed, info.Size()),
	}
}

func checkRuntimeDir(dir string) PrerequisiteCheck {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return PrerequisiteCheck{
			Name:     "runtime_dir",
			Status:   "fail",
			Required: true,
			Detail:   "runtime_dir not configured",
		}
	}
	absDir, err := filepath.Abs(trimmed)
	if err != nil {
		return PrerequisiteCheck{
			Name:     "runtime_dir",
			Status:   "fail",
			Required: true,
			Detail:   err.Error(),
		}
	}
	info, err := os.Lstat(absDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return PrerequisiteCheck{
				Name:     "runtime_dir",
				Status:   "pass",
				Required: true,
				Detail:   fmt.Sprintf("%s will be created on demand", absDir),
			}
		}
		return PrerequisiteCheck{
			Name:     "runtime_dir",
			Status:   "fail",
			Required: true,
			Detail:   err.Error(),
		}
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return PrerequisiteCheck{
			Name:     "runtime_dir",
			Status:   "fail",
			Required: true,
			Detail:   fmt.Sprintf("%s must be a non-symlink directory", absDir),
		}
	}
	return PrerequisiteCheck{
		Name:     "runtime_dir",
		Status:   "pass",
		Required: true,
		Detail:   fmt.Sprintf("%s ready", absDir),
	}
}
