package sandbox

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/interfaces"
)

const (
	workspaceDirMode  = 0o700
	ownerFileMode     = 0o600
	overlayFileMode   = 0o600
	ownerMarkerFile   = ".mantis-owner.json"
	maxUnixSocketPath = 107
)

type ownershipMarker struct {
	ExecutionID interfaces.ExecutionID `json:"execution_id"`
	Runtime     string                 `json:"runtime"`
	OwnerPID    int                    `json:"owner_pid"`
	CreatedAt   time.Time              `json:"created_at"`
}

// InstanceWorkspace holds isolated per-VM filesystem paths owned by a single ExecutionID.
type InstanceWorkspace struct {
	ExecutionID       interfaces.ExecutionID
	Dir               string
	SocketPath        string
	OverlayRootfsPath string
}

func createInstanceWorkspace(runtimeDir string, id interfaces.ExecutionID) (InstanceWorkspace, error) {
	if err := validateExecutionID(id); err != nil {
		return InstanceWorkspace{}, fmt.Errorf("%w: %v", ErrInvalidExecutionID, err)
	}

	absRuntime, err := filepath.Abs(runtimeDir)
	if err != nil {
		return InstanceWorkspace{}, fmt.Errorf("resolve runtime_dir: %w", err)
	}

	instancesRoot := filepath.Join(absRuntime, "instances")
	for _, d := range []string{absRuntime, instancesRoot} {
		if err := ensureSafeDir(d); err != nil {
			return InstanceWorkspace{}, err
		}
	}

	instDir := filepath.Join(instancesRoot, string(id))
	if _, err := os.Lstat(instDir); err == nil {
		return InstanceWorkspace{}, fmt.Errorf("%w: workspace %q already exists", ErrInstanceExists, instDir)
	} else if !errors.Is(err, os.ErrNotExist) {
		return InstanceWorkspace{}, err
	}

	if err := os.Mkdir(instDir, workspaceDirMode); err != nil {
		return InstanceWorkspace{}, fmt.Errorf("create instance workspace: %w", err)
	}

	socketPath := filepath.Join(instDir, "api.sock")
	if err := validateSocketPath(socketPath); err != nil {
		_ = os.RemoveAll(instDir)
		return InstanceWorkspace{}, err
	}

	marker := ownershipMarker{
		ExecutionID: id,
		Runtime:     "firecracker",
		OwnerPID:    os.Getpid(),
		CreatedAt:   time.Now().UTC(),
	}
	payload, err := json.MarshalIndent(marker, "", "  ")
	if err != nil {
		_ = os.RemoveAll(instDir)
		return InstanceWorkspace{}, err
	}
	payload = append(payload, '\n')

	markerPath := filepath.Join(instDir, ownerMarkerFile)
	if err := os.WriteFile(markerPath, payload, ownerFileMode); err != nil {
		_ = os.RemoveAll(instDir)
		return InstanceWorkspace{}, fmt.Errorf("write ownership marker: %w", err)
	}

	return InstanceWorkspace{
		ExecutionID: id,
		Dir:         instDir,
		SocketPath:  socketPath,
	}, nil
}

// prepareDisposableRootfs copies the read-only base rootfs into the instance workspace
// without opening or modifying the base image in write mode.
func prepareDisposableRootfs(ws *InstanceWorkspace, baseRootfsPath string, maxDiskMB int) (string, error) {
	if ws == nil {
		return "", errors.New("workspace must not be nil")
	}
	if err := verifyWorkspaceOwnership(ws.Dir, ws.ExecutionID); err != nil {
		return "", err
	}

	info, err := os.Lstat(baseRootfsPath)
	if err != nil {
		return "", fmt.Errorf("stat base rootfs %q: %w", baseRootfsPath, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return "", fmt.Errorf("base rootfs %q must be a regular non-symlink file", baseRootfsPath)
	}
	maxBytes := int64(maxDiskMB) * 1024 * 1024
	if info.Size() == 0 || (maxBytes > 0 && info.Size() > maxBytes) {
		return "", fmt.Errorf("base rootfs size (%d bytes) out of bounds (max=%d bytes)", info.Size(), maxBytes)
	}

	src, err := os.OpenFile(baseRootfsPath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return "", fmt.Errorf("open base rootfs read-only: %w", err)
	}
	defer func() { _ = src.Close() }()

	dstPath := filepath.Join(ws.Dir, "rootfs.ext4")
	dst, err := os.OpenFile(dstPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, overlayFileMode)
	if err != nil {
		return "", fmt.Errorf("create disposable rootfs overlay: %w", err)
	}
	ok := false
	defer func() {
		if !ok {
			_ = dst.Close()
			_ = os.Remove(dstPath)
		}
	}()

	n, err := io.Copy(dst, io.LimitReader(src, maxBytes+1))
	if err != nil {
		return "", fmt.Errorf("copy disposable rootfs: %w", err)
	}
	if n > maxBytes {
		return "", fmt.Errorf("disposable rootfs exceeded max_disk_mb (%d MiB)", maxDiskMB)
	}
	if err := dst.Sync(); err != nil {
		return "", fmt.Errorf("sync disposable rootfs: %w", err)
	}
	if err := dst.Close(); err != nil {
		return "", fmt.Errorf("close disposable rootfs: %w", err)
	}
	ok = true
	ws.OverlayRootfsPath = dstPath
	return dstPath, nil
}

// removeStaleSocket removes a socket file only if it resides inside an owned workspace
// and is an actual Unix socket (never a symlink or arbitrary file).
func removeStaleSocket(wsDir string, id interfaces.ExecutionID, socketPath string) error {
	if err := verifyWorkspaceOwnership(wsDir, id); err != nil {
		return err
	}
	cleanSock := filepath.Clean(socketPath)
	cleanDir := filepath.Clean(wsDir)
	rel, err := filepath.Rel(cleanDir, cleanSock)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("%w: socket %q outside owned workspace %q", ErrOwnershipMismatch, socketPath, wsDir)
	}
	info, err := os.Lstat(cleanSock)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || info.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("%w: %q is not a Unix socket", ErrInvalidSocketPath, cleanSock)
	}
	return os.Remove(cleanSock)
}

func cleanupOwnedWorkspace(wsDir string, id interfaces.ExecutionID) error {
	if err := verifyWorkspaceOwnership(wsDir, id); err != nil {
		return err
	}
	return os.RemoveAll(wsDir)
}

func verifyWorkspaceOwnership(wsDir string, expectedID interfaces.ExecutionID) error {
	if err := validateExecutionID(expectedID); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidExecutionID, err)
	}
	info, err := os.Lstat(wsDir)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("%w: workspace %q is not a non-symlink directory", ErrOwnershipMismatch, wsDir)
	}

	markerPath := filepath.Join(wsDir, ownerMarkerFile)
	mInfo, err := os.Lstat(markerPath)
	if err != nil {
		return fmt.Errorf("%w: missing ownership marker in %q: %v", ErrOwnershipMismatch, wsDir, err)
	}
	if mInfo.Mode()&os.ModeSymlink != 0 || !mInfo.Mode().IsRegular() {
		return fmt.Errorf("%w: invalid ownership marker %q", ErrOwnershipMismatch, markerPath)
	}
	data, err := os.ReadFile(markerPath)
	if err != nil {
		return err
	}
	var marker ownershipMarker
	if err := json.Unmarshal(data, &marker); err != nil {
		return fmt.Errorf("%w: corrupt ownership marker: %v", ErrOwnershipMismatch, err)
	}
	if marker.ExecutionID != expectedID {
		return fmt.Errorf("%w: workspace owned by %q, not %q", ErrOwnershipMismatch, marker.ExecutionID, expectedID)
	}
	return nil
}

func validateSocketPath(socketPath string) error {
	if strings.TrimSpace(socketPath) == "" || strings.ContainsRune(socketPath, '\x00') {
		return fmt.Errorf("%w: empty or NUL socket path", ErrInvalidSocketPath)
	}
	if strings.Contains(strings.ReplaceAll(socketPath, "\\", "/"), "..") {
		return fmt.Errorf("%w: traversal segment in %q", ErrInvalidSocketPath, socketPath)
	}
	if len(socketPath) > maxUnixSocketPath {
		return fmt.Errorf("%w: path length %d exceeds Linux sun_path limit (%d)", ErrInvalidSocketPath, len(socketPath), maxUnixSocketPath)
	}
	return nil
}

func ensureSafeDir(dir string) error {
	info, err := os.Lstat(dir)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("path %q must be a non-symlink directory", dir)
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.MkdirAll(dir, workspaceDirMode)
}
