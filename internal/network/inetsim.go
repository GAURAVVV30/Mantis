package network

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ProcessHandle supervises a running INetSim instance.
type ProcessHandle interface {
	PID() int
	Wait() error
	Signal(sig os.Signal) error
	KillGroup() error
}

// ProcessRunner starts INetSim inside the isolated network namespace.
type ProcessRunner interface {
	StartInNetns(ctx context.Context, ipBin, netnsName, inetsimBin, confPath, logDir, dataDir, reportDir, workDir string) (ProcessHandle, error)
}

// OSProcessRunner launches INetSim via `ip netns exec` with stripped environment and Setpgid.
type OSProcessRunner struct{}

// StartInNetns runs INetSim bound inside netnsName.
func (OSProcessRunner) StartInNetns(
	ctx context.Context,
	ipBin, netnsName, inetsimBin, confPath, logDir, dataDir, reportDir, workDir string,
) (ProcessHandle, error) {
	_ = ctx
	args := []string{
		"netns", "exec", netnsName,
		inetsimBin,
		"--config", confPath,
		"--log-dir", logDir,
		"--data-dir", dataDir,
		"--report-dir", reportDir,
	}
	cmd := exec.Command(ipBin, args...)
	cmd.Dir = workDir
	cmd.Env = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid: true,
	}

	var out cappedBuffer
	out.limit = 8192
	cmd.Stdout = &out
	cmd.Stderr = &out

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start inetsim in %s: %w", netnsName, err)
	}

	h := &osProcHandle{
		cmd:  cmd,
		pid:  cmd.Process.Pid,
		out:  &out,
		done: make(chan struct{}),
	}
	go func() {
		h.waitErr = cmd.Wait()
		close(h.done)
	}()
	return h, nil
}

type osProcHandle struct {
	cmd     *exec.Cmd
	pid     int
	out     *cappedBuffer
	done    chan struct{}
	waitErr error
}

func (h *osProcHandle) PID() int { return h.pid }

func (h *osProcHandle) Wait() error {
	<-h.done
	if h.waitErr != nil {
		msg := h.out.String()
		if msg != "" {
			return fmt.Errorf("%w: %s", h.waitErr, msg)
		}
		return h.waitErr
	}
	return nil
}

func (h *osProcHandle) Signal(sig os.Signal) error {
	if h.cmd.Process == nil {
		return nil
	}
	return h.cmd.Process.Signal(sig)
}

func (h *osProcHandle) KillGroup() error {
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

type inetsimDirs struct {
	RootDir    string
	ConfigPath string
	LogDir     string
	DataDir    string
	ReportDir  string
}

func prepareINetSimWorkspace(wsDir string, inst InstanceNetwork) (inetsimDirs, error) {
	root := filepath.Join(wsDir, "inetsim")
	dirs := inetsimDirs{
		RootDir:    root,
		ConfigPath: filepath.Join(root, "inetsim.conf"),
		LogDir:     filepath.Join(root, "log"),
		DataDir:    filepath.Join(root, "data"),
		ReportDir:  filepath.Join(root, "report"),
	}
	for _, d := range []string{dirs.RootDir, dirs.LogDir, dirs.DataDir, dirs.ReportDir} {
		if err := ensureSafeDir(d); err != nil {
			return inetsimDirs{}, err
		}
	}

	conf := RenderINetSimConfig(inst)
	if err := os.WriteFile(dirs.ConfigPath, []byte(conf), ownerFileMode); err != nil {
		return inetsimDirs{}, fmt.Errorf("write inetsim config: %w", err)
	}
	return dirs, nil
}

// RenderINetSimConfig generates a strictly isolated, simulation-only INetSim configuration
// bound exclusively to inst.SimulationIP for explicitly allowlisted services.
func RenderINetSimConfig(inst InstanceNetwork) string {
	var b strings.Builder
	b.WriteString("# MANTIS Stage 5 Isolated INetSim Configuration\n")
	fmt.Fprintf(&b, "service_bind_address %s\n", inst.SimulationIP)
	fmt.Fprintf(&b, "dns_default_ip %s\n", inst.SimulationIP)
	b.WriteString("dns_default_hostname mantis.sim\n")
	b.WriteString("dns_default_domainname local\n")
	b.WriteString("service_max_childs 10\n")
	b.WriteString("service_timeout 60\n\n")

	for _, svc := range inst.AllowedServices {
		norm := strings.ToLower(strings.TrimSpace(svc))
		fmt.Fprintf(&b, "start_service %s\n", norm)
	}
	return b.String()
}

func stopINetSimProcess(proc ProcessHandle, waiter *processWaiter, timeout time.Duration) {
	if proc == nil || waiter == nil {
		return
	}
	_ = proc.Signal(syscall.SIGTERM)
	select {
	case <-waiter.done:
		return
	case <-time.After(timeout):
		_ = proc.KillGroup()
		<-waiter.done
	}
}

type processWaiter struct {
	done chan struct{}
	err  error
}

func newProcessWaiter(proc ProcessHandle) *processWaiter {
	pw := &processWaiter{done: make(chan struct{})}
	go func() {
		pw.err = proc.Wait()
		close(pw.done)
	}()
	return pw
}
