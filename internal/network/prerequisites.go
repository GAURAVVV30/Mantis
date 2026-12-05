package network

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/GAURAVVV30/Mantis/internal/config"
)

// CheckHostPrerequisites passively checks iproute2, nftables, INetSim, CAP_NET_ADMIN,
// and network_dir readiness without modifying host networking or firewall state.
func CheckHostPrerequisites(ctx context.Context, cfg config.NetworkConfig, networkDir string) PrerequisiteReport {
	_ = ctx
	checks := make([]PrerequisiteCheck, 0, 5)
	ready := true

	add := func(c PrerequisiteCheck) {
		if c.Required && c.Status == "fail" {
			ready = false
		}
		checks = append(checks, c)
	}

	add(checkBinary("ip_binary", cfg.IPBinary, true))
	add(checkBinary("nft_binary", cfg.NFTBinary, true))
	add(checkBinary("inetsim_binary", cfg.INetSimBin, true))
	add(checkNetAdminCapability(cfg.IsolationRequired))
	add(checkNetworkDir(networkDir))

	return PrerequisiteReport{
		Backend: cfg.FirewallBackend,
		Ready:   ready,
		Checks:  checks,
	}
}

func checkBinary(name, bin string, required bool) PrerequisiteCheck {
	trimmed := strings.TrimSpace(bin)
	if trimmed == "" {
		return PrerequisiteCheck{
			Name:     name,
			Status:   "fail",
			Required: required,
			Detail:   "binary path not configured",
		}
	}
	resolved, err := exec.LookPath(trimmed)
	if err != nil {
		return PrerequisiteCheck{
			Name:     name,
			Status:   "fail",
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

func checkNetAdminCapability(required bool) PrerequisiteCheck {
	if os.Geteuid() == 0 {
		return PrerequisiteCheck{
			Name:     "net_admin_capability",
			Status:   "pass",
			Required: required,
			Detail:   "running as uid 0 with network namespace and nftables privileges",
		}
	}
	hasCap, err := hasEffectiveCapNetAdmin()
	if err == nil && hasCap {
		return PrerequisiteCheck{
			Name:     "net_admin_capability",
			Status:   "pass",
			Required: required,
			Detail:   "CAP_NET_ADMIN effective capability detected",
		}
	}

	status := "warn"
	if required {
		status = "fail"
	}
	return PrerequisiteCheck{
		Name:     "net_admin_capability",
		Status:   status,
		Required: required,
		Detail:   fmt.Sprintf("uid=%d lacks CAP_NET_ADMIN for ip netns and nftables", os.Geteuid()),
	}
}

// hasEffectiveCapNetAdmin checks bit 12 (CAP_NET_ADMIN) in /proc/self/status CapEff.
func hasEffectiveCapNetAdmin() (bool, error) {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "CapEff:") {
			continue
		}
		hexStr := strings.TrimSpace(strings.TrimPrefix(line, "CapEff:"))
		val, err := strconv.ParseUint(hexStr, 16, 64)
		if err != nil {
			return false, err
		}
		const capNetAdminBit = 12
		return (val & (1 << capNetAdminBit)) != 0, nil
	}
	return false, errors.New("CapEff not found")
}

func checkNetworkDir(dir string) PrerequisiteCheck {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return PrerequisiteCheck{
			Name:     "network_dir",
			Status:   "fail",
			Required: true,
			Detail:   "network_dir not configured",
		}
	}
	absDir, err := filepath.Abs(trimmed)
	if err != nil {
		return PrerequisiteCheck{
			Name:     "network_dir",
			Status:   "fail",
			Required: true,
			Detail:   err.Error(),
		}
	}
	info, err := os.Lstat(absDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return PrerequisiteCheck{
				Name:     "network_dir",
				Status:   "pass",
				Required: true,
				Detail:   fmt.Sprintf("%s will be created on demand", absDir),
			}
		}
		return PrerequisiteCheck{
			Name:     "network_dir",
			Status:   "fail",
			Required: true,
			Detail:   err.Error(),
		}
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return PrerequisiteCheck{
			Name:     "network_dir",
			Status:   "fail",
			Required: true,
			Detail:   fmt.Sprintf("%s must be a non-symlink directory", absDir),
		}
	}
	return PrerequisiteCheck{
		Name:     "network_dir",
		Status:   "pass",
		Required: true,
		Detail:   fmt.Sprintf("%s ready", absDir),
	}
}
