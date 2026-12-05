package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"
)

const maxAPIResponseBytes = 1 << 20 // 1 MiB

// APIClient communicates with a Firecracker microVM strictly over a Unix domain socket.
type APIClient struct {
	socketPath string
	httpClient *http.Client
}

// NewAPIClient creates a Unix-socket-only Firecracker API client.
func NewAPIClient(socketPath string, timeout time.Duration) (*APIClient, error) {
	if err := validateSocketPath(socketPath); err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}

	dialer := &net.Dialer{Timeout: timeout}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			if err := verifySocketFile(socketPath); err != nil {
				return nil, err
			}
			return dialer.DialContext(ctx, "unix", socketPath)
		},
		DisableKeepAlives: true,
	}

	return &APIClient{
		socketPath: socketPath,
		httpClient: &http.Client{
			Timeout:   timeout,
			Transport: transport,
		},
	}, nil
}

// GetInfo queries GET / on the Firecracker API socket.
func (c *APIClient) GetInfo(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	if err := c.doJSON(ctx, http.MethodGet, "/", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// PutMachineConfig configures vCPU count, memory, and SMT on the microVM.
func (c *APIClient) PutMachineConfig(ctx context.Context, vcpus, memoryMB int, smt bool) error {
	payload := map[string]any{
		"vcpu_count":   vcpus,
		"mem_size_mib": memoryMB,
		"smt":          smt,
	}
	return c.doJSON(ctx, http.MethodPut, "/machine-config", payload, nil)
}

// PutBootSource configures the guest kernel image and boot arguments.
func (c *APIClient) PutBootSource(ctx context.Context, kernelPath, bootArgs string) error {
	payload := map[string]any{
		"kernel_image_path": kernelPath,
		"boot_args":         bootArgs,
	}
	return c.doJSON(ctx, http.MethodPut, "/boot-source", payload, nil)
}

// PutDrive configures a block drive (e.g., disposable rootfs) for the microVM.
func (c *APIClient) PutDrive(ctx context.Context, driveID, pathOnHost string, isRootDevice, isReadOnly bool) error {
	payload := map[string]any{
		"drive_id":       driveID,
		"path_on_host":   pathOnHost,
		"is_root_device": isRootDevice,
		"is_read_only":   isReadOnly,
	}
	return c.doJSON(ctx, http.MethodPut, "/drives/"+driveID, payload, nil)
}

// SendAction triggers a Firecracker VM action (e.g. InstanceStart or SendCtrlAltDel).
func (c *APIClient) SendAction(ctx context.Context, actionType string) error {
	payload := map[string]any{
		"action_type": actionType,
	}
	return c.doJSON(ctx, http.MethodPut, "/actions", payload, nil)
}

func (c *APIClient) doJSON(ctx context.Context, method, path string, reqBody any, respOut any) error {
	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("marshal firecracker request %s %s: %w", method, path, err)
		}
		bodyReader = bytes.NewReader(raw)
	}

	req, err := http.NewRequestWithContext(ctx, method, "http://localhost"+path, bodyReader)
	if err != nil {
		return fmt.Errorf("build firecracker request: %w", err)
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("firecracker api %s %s: %w", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()

	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, maxAPIResponseBytes+1))
	if err != nil {
		return fmt.Errorf("read firecracker response %s %s: %w", method, path, err)
	}
	if len(rawResp) > maxAPIResponseBytes {
		return fmt.Errorf("firecracker response %s %s exceeded %d bytes", method, path, maxAPIResponseBytes)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var fault struct {
			FaultMessage string `json:"fault_message"`
		}
		if json.Unmarshal(rawResp, &fault) == nil && fault.FaultMessage != "" {
			return fmt.Errorf("firecracker api %s %s failed (status=%d): %s", method, path, resp.StatusCode, fault.FaultMessage)
		}
		return fmt.Errorf("firecracker api %s %s failed (status=%d): %s", method, path, resp.StatusCode, bytes.TrimSpace(rawResp))
	}

	if respOut != nil && len(bytes.TrimSpace(rawResp)) > 0 {
		if err := json.Unmarshal(rawResp, respOut); err != nil {
			return fmt.Errorf("decode firecracker response %s %s: %w", method, path, err)
		}
	}
	return nil
}

func verifySocketFile(socketPath string) error {
	info, err := os.Lstat(socketPath)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: socket %q must not be a symlink", ErrInvalidSocketPath, socketPath)
	}
	if info.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("%w: %q is not a Unix socket", ErrInvalidSocketPath, socketPath)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return errors.New("firecracker socket has overly permissive mode")
	}
	return nil
}
