package sandbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"syscall"

	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/interfaces"
)

// ProcessSpec describes a controlled child process invocation without shell interpolation.
type ProcessSpec struct {
	Binary  string
	Args    []string
	WorkDir string
}

// ProcessHandle supervises one running Firecracker or Jailer process.
type ProcessHandle interface {
	PID() int
	Wait() error
	Signal(sig os.Signal) error
	KillGroup() error
}

// ProcessRunner starts supervised runtime processes.
type ProcessRunner interface {
	Start(ctx context.Context, spec ProcessSpec) (ProcessHandle, error)
}

// OSProcessRunner launches processes directly with stripped environment and process-group isolation.
type OSProcessRunner struct{}

// Start spawns spec.Binary with Setpgid: true and minimal PATH-only environment.
func (OSProcessRunner) Start(ctx context.Context, spec ProcessSpec) (ProcessHandle, error) {
	_ = ctx
	if spec.Binary == "" {
		return nil, errors.New("process binary must not be empty")
	}

	cmd := exec.Command(spec.Binary, spec.Args...)
	cmd.Dir = spec.WorkDir
	cmd.Env = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid: true,
	}

	var stderrBuf cappedBuffer
	stderrBuf.limit = 8192
	cmd.Stdout = &stderrBuf
	cmd.Stderr = &stderrBuf

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start %s: %w", spec.Binary, err)
	}

	h := &osProcessHandle{
		cmd:    cmd,
		pid:    cmd.Process.Pid,
		output: &stderrBuf,
		done:   make(chan struct{}),
	}
	go func() {
		h.waitErr = cmd.Wait()
		close(h.done)
	}()

	return h, nil
}

type osProcessHandle struct {
	cmd     *exec.Cmd
	pid     int
	output  *cappedBuffer
	done    chan struct{}
	waitErr error
}

func (h *osProcessHandle) PID() int {
	return h.pid
}

func (h *osProcessHandle) Wait() error {
	<-h.done
	if h.waitErr != nil {
		msg := h.output.String()
		if msg != "" {
			return fmt.Errorf("%w: %s", h.waitErr, msg)
		}
		return h.waitErr
	}
	return nil
}

func (h *osProcessHandle) Signal(sig os.Signal) error {
	if h.cmd.Process == nil {
		return nil
	}
	return h.cmd.Process.Signal(sig)
}

func (h *osProcessHandle) KillGroup() error {
	if h.pid <= 0 {
		return nil
	}
	err := syscall.Kill(-h.pid, syscall.SIGKILL)
	if errors.Is(err, syscall.ESRCH) {
		return nil
	}
	return err
}

type cappedBuffer struct {
	mu    sync.Mutex
	buf   bytes.Buffer
	limit int
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.buf.Len() < b.limit {
		remain := b.limit - b.buf.Len()
		if len(p) > remain {
			_, _ = b.buf.Write(p[:remain])
		} else {
			_, _ = b.buf.Write(p)
		}
	}
	return len(p), nil
}

func (b *cappedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(bytes.TrimSpace(b.buf.Bytes()))
}

// BuildFirecrackerArgs constructs non-networked Firecracker CLI arguments.
func BuildFirecrackerArgs(id interfaces.ExecutionID, socketPath string) []string {
	return []string{
		"--id", string(id),
		"--api-sock", socketPath,
		"--no-seccomp=false",
	}
}

// BuildJailerArgs constructs Firecracker Jailer CLI arguments for chroot/UID/GID/cgroup isolation.
func BuildJailerArgs(cfg config.SandboxConfig, id interfaces.ExecutionID, chrootBaseDir, socketRelPath string) []string {
	args := []string{
		"--id", string(id),
		"--exec-file", cfg.FirecrackerBin,
		"--uid", strconv.Itoa(cfg.JailerUID),
		"--gid", strconv.Itoa(cfg.JailerGID),
		"--chroot-base-dir", chrootBaseDir,
	}
	if cfg.CgroupParent != "" {
		args = append(args, "--parent-cgroup", cfg.CgroupParent)
	}
	args = append(args, "--", "--api-sock", socketRelPath)
	return args
}
