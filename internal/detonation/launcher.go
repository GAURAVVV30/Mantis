package detonation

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

// GuestLaunchRequest is a constrained, typed execution request (no arbitrary shell strings).
type GuestLaunchRequest struct {
	JobID          string        `json:"job_id"`
	ArtifactID     string        `json:"artifact_id"`
	RelativePath   string        `json:"relative_path"`
	ExpectedSHA256 string        `json:"expected_sha256"`
	Mode           ExecutionMode `json:"mode"`
	MaxRuntime     time.Duration `json:"max_runtime"`
	AuthToken      string        `json:"auth_token"`
}

// GuestObservation represents a raw behavioral event reported by the guest or simulated network.
type GuestObservation struct {
	EventID         string     `json:"event_id"`
	Timestamp       time.Time  `json:"timestamp"`
	Source          string     `json:"source"`
	Category        string     `json:"category"`
	ProcessID       int        `json:"process_id,omitempty"`
	ParentProcessID int        `json:"parent_process_id,omitempty"`
	ObjectRef       string     `json:"object_ref,omitempty"`
	Action          string     `json:"action"`
	Outcome         string     `json:"outcome"`
	TrustLevel      TrustLevel `json:"trust_level"`
	SensorVersion   string     `json:"sensor_version"`
}

// GuestLaunchResult captures the bounded outcome of guest execution.
type GuestLaunchResult struct {
	Started             bool               `json:"started"`
	ExitCode            int                `json:"exit_code"`
	TimedOut            bool               `json:"timed_out,omitempty"`
	GuestDisconnected   bool               `json:"guest_disconnected,omitempty"`
	DroppedEvents       int64              `json:"dropped_events,omitempty"`
	TamperingIndicators []string           `json:"tampering_indicators,omitempty"`
	Observations        []GuestObservation `json:"observations,omitempty"`
	Error               string             `json:"error,omitempty"`
}

// GuestLauncher abstracts constrained sample execution inside the disposable Firecracker guest.
type GuestLauncher interface {
	LaunchArtifact(ctx context.Context, req GuestLaunchRequest) (GuestLaunchResult, error)
}

// UDSGuestLauncher invokes the guest execution agent over an authenticated non-symlink Unix socket.
type UDSGuestLauncher struct {
	SocketPath string
	AuthToken  string
}

func (l *UDSGuestLauncher) LaunchArtifact(ctx context.Context, req GuestLaunchRequest) (GuestLaunchResult, error) {
	if strings.TrimSpace(l.SocketPath) == "" || len(l.SocketPath) > 107 {
		return GuestLaunchResult{}, errors.New("invalid guest launcher socket path")
	}
	info, err := os.Lstat(l.SocketPath)
	if err != nil {
		return GuestLaunchResult{}, fmt.Errorf("stat guest launcher socket: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || info.Mode()&os.ModeSocket == 0 {
		return GuestLaunchResult{}, errors.New("guest launcher endpoint must be a non-symlink unix socket")
	}

	req.AuthToken = l.AuthToken
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", l.SocketPath)
	if err != nil {
		return GuestLaunchResult{}, fmt.Errorf("dial guest launcher: %w", err)
	}
	defer conn.Close()

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}

	payload, err := json.Marshal(req)
	if err != nil {
		return GuestLaunchResult{}, err
	}
	payload = append(payload, '\n')
	if _, err := conn.Write(payload); err != nil {
		return GuestLaunchResult{}, fmt.Errorf("send guest launch request: %w", err)
	}

	br := bufio.NewReader(io.LimitReader(conn, 4<<20))
	line, err := br.ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return GuestLaunchResult{GuestDisconnected: true}, fmt.Errorf("read guest launch result: %w", err)
	}
	var res GuestLaunchResult
	if err := json.Unmarshal(line, &res); err != nil {
		return GuestLaunchResult{}, fmt.Errorf("decode guest launch result: %w", err)
	}
	if res.Error != "" {
		return res, errors.New(res.Error)
	}
	return res, nil
}
