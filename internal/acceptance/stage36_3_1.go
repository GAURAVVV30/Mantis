package acceptance

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/sandbox"
)

// INetSimConfigSummary captures parsed /etc/inetsim/inetsim.conf settings.
type INetSimConfigSummary struct {
	ConfigPath         string   `json:"config_path"`
	Exists             bool     `json:"exists"`
	BindAddress        string   `json:"bind_address"` // default 127.0.0.1 if commented
	DNSDefaultIP       string   `json:"dns_default_ip,omitempty"`
	RunAsUser          string   `json:"run_as_user,omitempty"`
	EnabledServices    []string `json:"enabled_services,omitempty"`
	ExposureAssessment string   `json:"exposure_assessment"` // local_loopback_default, wildcard_exposure, dedicated_analysis_net, ambiguous_or_unknown
	Warnings           []string `json:"warnings,omitempty"`
}

// ParseINetSimConfig safely inspects INetSim configuration content without modifying anything.
func ParseINetSimConfig(configPath string, raw []byte) INetSimConfigSummary {
	sum := INetSimConfigSummary{
		ConfigPath:         configPath,
		Exists:             true,
		BindAddress:        "127.0.0.1 (commented/default)",
		ExposureAssessment: "local_loopback_default",
	}
	explicitBind := ""
	for _, line := range strings.Split(string(raw), "\n") {
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		fields := strings.Fields(trim)
		if len(fields) < 2 {
			continue
		}
		key, val := fields[0], fields[1]
		switch key {
		case "service_bind_address":
			explicitBind = val
			sum.BindAddress = val
		case "dns_default_ip":
			sum.DNSDefaultIP = val
		case "service_run_as_user", "run_as_user":
			sum.RunAsUser = val
		case "start_service":
			sum.EnabledServices = append(sum.EnabledServices, val)
		}
	}
	switch explicitBind {
	case "":
		sum.ExposureAssessment = "local_loopback_default"
		sum.Warnings = append(sum.Warnings, "service_bind_address not explicitly set; INetSim defaults to 127.0.0.1 (not usable by isolated guest without netns veth)")
	case "0.0.0.0", "::":
		sum.ExposureAssessment = "wildcard_exposure"
		sum.Warnings = append(sum.Warnings, "WILDCARD_LISTENER: service_bind_address="+explicitBind+" exposes INetSim to all interfaces")
	case "127.0.0.1", "::1":
		sum.ExposureAssessment = "local_loopback_default"
	default:
		sum.ExposureAssessment = "dedicated_analysis_net"
	}
	return sum
}

// INetSimAuditReport captures Phase A & B read-only INetSim evidence.
type INetSimAuditReport struct {
	BinaryPath         string               `json:"binary_path"`
	BinarySHA256       string               `json:"binary_sha256,omitempty"`
	PackageVersion     string               `json:"package_version,omitempty"`
	INetSimBinary      sandbox.AuditStatus  `json:"inetsim_binary"`
	INetSimVersion     sandbox.AuditStatus  `json:"inetsim_version"`
	INetSimConfig      sandbox.AuditStatus  `json:"inetsim_config"`
	INetSimService     sandbox.AuditStatus  `json:"inetsim_service"`
	INetSimProcess     sandbox.AuditStatus  `json:"inetsim_process"`
	INetSimListeners   sandbox.AuditStatus  `json:"inetsim_listeners"`
	INetSimPermissions sandbox.AuditStatus  `json:"inetsim_permissions"`
	INetSimLogs        sandbox.AuditStatus  `json:"inetsim_logs"`
	ServiceActive      bool                 `json:"service_active"`
	ProcessCount       int                  `json:"process_count"`
	Listeners          []string             `json:"listeners,omitempty"`
	WildcardWarning    bool                 `json:"wildcard_warning"`
	ConfigSummary      INetSimConfigSummary `json:"config_summary"`
}

// HostNetworkInventory captures Phase C read-only host network topology.
type HostNetworkInventory struct {
	Interfaces             []string            `json:"interfaces,omitempty"`
	DefaultRoute           string              `json:"default_route,omitempty"`
	NetworkNamespaces      []string            `json:"network_namespaces"`
	DedicatedAnalysisNet   bool                `json:"dedicated_analysis_net_present"`
	NetworkIsolationStatus sandbox.AuditStatus `json:"network_isolation_status"`
	PublicEgressBlocked    sandbox.AuditStatus `json:"public_egress_blocked"`
}

// Stage36_3_1Report is the Stage 36.3.1 acceptance schema (mantis.stage36_3_1.acceptance/v1).
type Stage36_3_1Report struct {
	SchemaVersion         string               `json:"schema_version"`
	Stage                 string               `json:"stage"`
	ExecutionEnvironment  string               `json:"execution_environment"`
	GeneratedAt           time.Time            `json:"generated_at"`
	INetSim               INetSimAuditReport   `json:"inetsim_audit"`
	HostNetwork           HostNetworkInventory `json:"host_network_inventory"`
	JailerConfigStatus    sandbox.AuditStatus  `json:"jailer_config_status"`
	RuntimeEvidenceStatus sandbox.AuditStatus  `json:"runtime_evidence_status"`
	ApprovalReadiness     Status               `json:"approval_readiness"`
	ArchitectureModel     string               `json:"recommended_architecture"`
	OverallStatus         Status               `json:"overall_status"`
	LiveValidated         bool                 `json:"live_validated"` // Always false
	Blockers              []string             `json:"blockers"`
}

// AuditINetSimReadOnly inspects INetSim installation, config, service, processes, and listeners without mutating state.
func AuditINetSimReadOnly(ctx context.Context, binaryPath, configPath string) INetSimAuditReport {
	if binaryPath == "" {
		binaryPath, _ = exec.LookPath("inetsim")
	}
	if configPath == "" {
		configPath = "/etc/inetsim/inetsim.conf"
	}
	rep := INetSimAuditReport{
		BinaryPath:         binaryPath,
		INetSimBinary:      sandbox.AuditFail,
		INetSimVersion:     sandbox.AuditUnknown,
		INetSimConfig:      sandbox.AuditFail,
		INetSimService:     sandbox.AuditUnknown,
		INetSimProcess:     sandbox.AuditUnknown,
		INetSimListeners:   sandbox.AuditUnknown,
		INetSimPermissions: sandbox.AuditUnknown,
		INetSimLogs:        sandbox.AuditUnknown,
		ConfigSummary:      INetSimConfigSummary{ConfigPath: configPath, ExposureAssessment: "ambiguous_or_unknown"},
	}
	if binaryPath != "" {
		if sum, err := HashFileSHA256(binaryPath); err == nil {
			rep.INetSimBinary = sandbox.AuditPass
			rep.BinarySHA256 = sum
		}
	}
	if out, err := runRO(ctx, "dpkg-query", "-W", "-f=${Version}", "inetsim"); err == nil && strings.TrimSpace(out) != "" {
		rep.PackageVersion = strings.TrimSpace(out)
		rep.INetSimVersion = sandbox.AuditPass
	}
	if rawCfg, err := os.ReadFile(filepath.Clean(configPath)); err == nil {
		rep.INetSimConfig = sandbox.AuditPass
		rep.ConfigSummary = ParseINetSimConfig(configPath, rawCfg)
		if rep.ConfigSummary.ExposureAssessment == "wildcard_exposure" {
			rep.WildcardWarning = true
		}
	}
	if out, err := runRO(ctx, "systemctl", "is-active", "inetsim"); err == nil && strings.TrimSpace(out) == "active" {
		rep.ServiceActive = true
		rep.INetSimService = sandbox.AuditPass
	} else {
		rep.INetSimService = sandbox.AuditUnknown
	}
	if out, err := runRO(ctx, "pgrep", "-fc", "inetsim"); err == nil {
		rep.INetSimProcess = sandbox.AuditPass
		_, _ = fmt.Sscanf(strings.TrimSpace(out), "%d", &rep.ProcessCount)
	}
	if _, err := os.ReadDir("/var/log/inetsim"); err == nil {
		rep.INetSimLogs = sandbox.AuditPass
		rep.INetSimPermissions = sandbox.AuditPass
	} else {
		rep.INetSimLogs = sandbox.AuditNotChecked
		rep.INetSimPermissions = sandbox.AuditUnknown
	}
	if out, err := runRO(ctx, "ss", "-tuln"); err == nil {
		rep.INetSimListeners = sandbox.AuditPass
		for _, ln := range strings.Split(out, "\n") {
			if strings.Contains(ln, "127.0.0.1:") {
				rep.Listeners = append(rep.Listeners, strings.TrimSpace(ln))
			}
		}
	}
	return rep
}

// AuditHostNetworkReadOnly inspects host interfaces, routes, and netns without modifying anything.
func AuditHostNetworkReadOnly(ctx context.Context) HostNetworkInventory {
	inv := HostNetworkInventory{
		NetworkNamespaces:      []string{},
		NetworkIsolationStatus: sandbox.AuditUnknown,
		PublicEgressBlocked:    sandbox.AuditUnknown,
	}
	if out, err := runRO(ctx, "ip", "-brief", "addr"); err == nil {
		for _, ln := range strings.Split(strings.TrimSpace(out), "\n") {
			if strings.TrimSpace(ln) != "" {
				inv.Interfaces = append(inv.Interfaces, strings.TrimSpace(ln))
			}
		}
	}
	if out, err := runRO(ctx, "ip", "route", "show", "default"); err == nil {
		inv.DefaultRoute = strings.TrimSpace(out)
	}
	if out, err := runRO(ctx, "ip", "netns", "list"); err == nil {
		for _, ln := range strings.Split(strings.TrimSpace(out), "\n") {
			if strings.TrimSpace(ln) != "" {
				inv.NetworkNamespaces = append(inv.NetworkNamespaces, strings.TrimSpace(ln))
			}
		}
	}
	inv.DedicatedAnalysisNet = len(inv.NetworkNamespaces) > 0
	return inv
}

func runRO(ctx context.Context, name string, args ...string) (string, error) {
	pCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(pCtx, name, args...).Output()
	return string(out), err
}

// EvaluateStage36_3_1 performs read-only Stage 36.3.1 audit without starting services or launching VMs.
func EvaluateStage36_3_1(ctx context.Context, cfg config.Config, manifestPath, caseID, runID string) Stage36_3_1Report {
	inetsim := AuditINetSimReadOnly(ctx, "", "")
	netInv := AuditHostNetworkReadOnly(ctx)
	plan := BuildStage36_3Plan(ctx, cfg, manifestPath, caseID, runID)

	jailerStatus := sandbox.AuditPass
	if _, err := sandbox.BuildLiveSecurityProfile(cfg.Sandbox, cfg.Network); err != nil {
		jailerStatus = sandbox.AuditFail
	}

	var blockers []string
	if !netInv.DedicatedAnalysisNet {
		blockers = append(blockers, "No dedicated isolated network namespace (ip netns list empty)")
	}
	if inetsim.ConfigSummary.ExposureAssessment == "local_loopback_default" {
		blockers = append(blockers, "Host INetSim binds 127.0.0.1 only; per-instance netns INetSim required for isolated guest")
	}
	if inetsim.WildcardWarning {
		blockers = append(blockers, "Wildcard INetSim listener detected")
	}
	blockers = append(blockers, plan.Blockers...)

	return Stage36_3_1Report{
		SchemaVersion:         "mantis.stage36_3_1.acceptance/v1",
		Stage:                 "36.3.1",
		ExecutionEnvironment:  detectExecutionEnvironment(),
		GeneratedAt:           time.Now().UTC(),
		INetSim:               inetsim,
		HostNetwork:           netInv,
		JailerConfigStatus:    jailerStatus,
		RuntimeEvidenceStatus: sandbox.AuditNotChecked,
		ApprovalReadiness:     StatusApprovalRequired,
		ArchitectureModel:     "Firecracker+Jailer -> isolated per-run netns (veth/TAP + nftables default-drop) -> dedicated in-netns INetSim (no host-network mode, no public egress)",
		OverallStatus:         StatusDegraded,
		LiveValidated:         false,
		Blockers:              blockers,
	}
}

// FormatStage36_3_1Human renders a concise human-readable summary of Stage36_3_1Report.
func FormatStage36_3_1Human(rep Stage36_3_1Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "MANTIS Stage %s Audit (%s)\n", rep.Stage, rep.SchemaVersion)
	fmt.Fprintf(&b, "Env: %s | Status: %s | LiveValidated: %v\n", rep.ExecutionEnvironment, rep.OverallStatus, rep.LiveValidated)
	fmt.Fprintf(&b, "INetSim: bin=%s ver=%s cfg=%s svc=%s proc=%s (%d) bind=%s\n",
		rep.INetSim.INetSimBinary, rep.INetSim.PackageVersion, rep.INetSim.INetSimConfig,
		rep.INetSim.INetSimService, rep.INetSim.INetSimProcess, rep.INetSim.ProcessCount, rep.INetSim.ConfigSummary.BindAddress)
	fmt.Fprintf(&b, "Network: netns=%d dedicated_net=%v isolation=%s egress_blocked=%s\n",
		len(rep.HostNetwork.NetworkNamespaces), rep.HostNetwork.DedicatedAnalysisNet,
		rep.HostNetwork.NetworkIsolationStatus, rep.HostNetwork.PublicEgressBlocked)
	fmt.Fprintf(&b, "JailerConfig: %s | RuntimeEvidence: %s\n", rep.JailerConfigStatus, rep.RuntimeEvidenceStatus)
	if len(rep.Blockers) > 0 {
		fmt.Fprintf(&b, "Blockers: %s\n", strings.Join(rep.Blockers, "; "))
	}
	return b.String()
}
