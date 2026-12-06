package kernelprofile

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"
)

// CapabilityStatus records whether a specific guest instrumentation source is available.
type CapabilityStatus struct {
	Name      string `json:"name"`
	Available bool   `json:"available"`
	Reason    string `json:"reason,omitempty"`
}

// CapabilityReport documents explicit capability detection for the guest kernel.
// Unsupported telemetry is documented rather than silently omitted.
type CapabilityReport struct {
	KernelVersion        string             `json:"kernel_version"`
	BTFAvailable         bool               `json:"btf_available"`
	EBPFAvailable        bool               `json:"ebpf_available"`
	Capabilities         []CapabilityStatus `json:"capabilities"`
	UnsupportedTelemetry []string           `json:"unsupported_telemetry,omitempty"`
}

// EvaluateCapabilities checks required/available instrumentation against profile & guest probe data.
func EvaluateCapabilities(prof KernelProfile, required []string, probe *CapabilityReport) (CapabilityReport, error) {
	availSet := make(map[string]bool, len(prof.AvailableInstrumentation))
	for _, capName := range prof.AvailableInstrumentation {
		availSet[capName] = true
	}

	rep := CapabilityReport{
		KernelVersion: prof.KernelVersion,
		BTFAvailable:  availSet["ebpf_tracepoints"] || availSet["ebpf_lsm"],
		EBPFAvailable: availSet["ebpf_tracepoints"],
	}

	probeAvail := map[string]CapabilityStatus{}
	if probe != nil {
		rep.BTFAvailable = probe.BTFAvailable
		rep.EBPFAvailable = probe.EBPFAvailable
		for _, c := range probe.Capabilities {
			probeAvail[c.Name] = c
		}
	}

	known := []string{
		"ebpf_tracepoints",
		"ebpf_lsm",
		"tracepoints",
		"kprobes",
		"ftrace_syscalls",
		"auditd",
		"module_notifier",
		"proc_connector",
		"inetsim_boundary",
	}

	effectiveAvail := map[string]bool{}
	for _, name := range known {
		if ps, hasProbe := probeAvail[name]; hasProbe {
			rep.Capabilities = append(rep.Capabilities, ps)
			effectiveAvail[name] = ps.Available
			if !ps.Available {
				rep.UnsupportedTelemetry = append(rep.UnsupportedTelemetry, fmt.Sprintf("%s: %s", name, ps.Reason))
			}
			continue
		}
		ok := availSet[name]
		reason := "supported by kernel profile"
		if !ok {
			reason = "not enabled in selected kernel profile"
			rep.UnsupportedTelemetry = append(rep.UnsupportedTelemetry, fmt.Sprintf("%s: %s", name, reason))
		}
		rep.Capabilities = append(rep.Capabilities, CapabilityStatus{
			Name:      name,
			Available: ok,
			Reason:    reason,
		})
		effectiveAvail[name] = ok
	}

	for _, req := range required {
		if !effectiveAvail[req] {
			return rep, fmt.Errorf("%w: required instrumentation %q is unavailable on kernel %s", ErrInstrumentationUnavailable, req, prof.KernelVersion)
		}
	}
	return rep, nil
}

// GuestKernelRequest is a typed, bounded request sent to the guest kernel agent (no arbitrary shell).
type GuestKernelRequest struct {
	JobID          string              `json:"job_id"`
	ProfileID      string              `json:"profile_id"`
	ArtifactID     string              `json:"artifact_id"`
	RelativePath   string              `json:"relative_path"`
	ExpectedSHA256 string              `json:"expected_sha256"`
	Mode           KernelExecutionMode `json:"mode"`
	MaxRuntime     time.Duration       `json:"max_runtime"`
	AuthToken      string              `json:"auth_token"`
}

// RawGuestKernelEvent represents an unnormalized event from the guest kernel agent or INetSim.
type RawGuestKernelEvent struct {
	EventID       string     `json:"event_id"`
	Timestamp     time.Time  `json:"timestamp"`
	Source        string     `json:"source"`
	Category      string     `json:"category"`
	ObjectRef     string     `json:"object_ref,omitempty"`
	Action        string     `json:"action"`
	Outcome       string     `json:"outcome"`
	TrustLevel    TrustLevel `json:"trust_level"`
	SensorVersion string     `json:"sensor_version"`
}

// GuestKernelResult captures bounded kernel execution, capability probe, integrity, and crash signals.
type GuestKernelResult struct {
	Started             bool                         `json:"started"`
	ExitCode            int                          `json:"exit_code"`
	TimedOut            bool                         `json:"timed_out,omitempty"`
	KernelPanic         bool                         `json:"kernel_panic,omitempty"`
	UnexpectedReboot    bool                         `json:"unexpected_reboot,omitempty"`
	AgentDisconnected   bool                         `json:"agent_disconnected,omitempty"`
	DroppedEvents       int64                        `json:"dropped_events,omitempty"`
	TamperingIndicators []string                     `json:"tampering_indicators,omitempty"`
	Probe               *CapabilityReport            `json:"probe,omitempty"`
	KernelBuildReported string                       `json:"kernel_build_reported,omitempty"`
	BaselineModules     []string                     `json:"baseline_modules,omitempty"`
	RuntimeModules      []string                     `json:"runtime_modules,omitempty"`
	IntegrityObs        []KernelIntegrityObservation `json:"integrity_observations,omitempty"`
	Events              []RawGuestKernelEvent        `json:"events,omitempty"`
	Error               string                       `json:"error,omitempty"`
}

// GuestKernelRunner abstracts controlled execution inside a genuine Linux guest microVM.
type GuestKernelRunner interface {
	RunKernelAnalysis(ctx context.Context, req GuestKernelRequest) (GuestKernelResult, error)
}

// UDSGuestKernelRunner communicates with the guest kernel agent over an authenticated non-symlink UDS.
type UDSGuestKernelRunner struct {
	SocketPath string
	AuthToken  string
}

func (r *UDSGuestKernelRunner) RunKernelAnalysis(ctx context.Context, req GuestKernelRequest) (GuestKernelResult, error) {
	if strings.TrimSpace(r.SocketPath) == "" || len(r.SocketPath) > 107 {
		return GuestKernelResult{}, errors.New("invalid guest kernel socket path")
	}
	info, err := os.Lstat(r.SocketPath)
	if err != nil {
		return GuestKernelResult{}, fmt.Errorf("stat guest kernel socket: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || info.Mode()&os.ModeSocket == 0 {
		return GuestKernelResult{}, errors.New("guest kernel endpoint must be a non-symlink unix socket")
	}

	req.AuthToken = r.AuthToken
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", r.SocketPath)
	if err != nil {
		return GuestKernelResult{}, fmt.Errorf("dial guest kernel socket: %w", err)
	}
	defer conn.Close()

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}

	payload, err := json.Marshal(req)
	if err != nil {
		return GuestKernelResult{}, err
	}
	payload = append(payload, '\n')
	if _, err := conn.Write(payload); err != nil {
		return GuestKernelResult{}, fmt.Errorf("write guest kernel request: %w", err)
	}

	br := bufio.NewReader(io.LimitReader(conn, 4<<20))
	line, err := br.ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return GuestKernelResult{}, fmt.Errorf("read guest kernel response: %w", err)
	}
	if len(line) == 0 {
		return GuestKernelResult{}, errors.New("empty response from guest kernel agent")
	}
	var res GuestKernelResult
	if err := json.Unmarshal(line, &res); err != nil {
		return GuestKernelResult{}, fmt.Errorf("decode guest kernel response: %w", err)
	}
	return res, nil
}
