package sandbox

import (
	"errors"
	"fmt"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/interfaces"
)

// State represents the Stage 4 lifecycle state of a sandbox microVM instance.
type State string

const (
	StateCreated    State = "created"
	StateConfigured State = "configured"
	StateStarting   State = "starting"
	StateRunning    State = "running"
	StateStopping   State = "stopping"
	StateStopped    State = "stopped"
	StateFailed     State = "failed"
	StateDestroyed  State = "destroyed"
)

// ValidTransition reports whether transitioning from one State to another is permitted.
func ValidTransition(from, to State) bool {
	if from == to {
		return true
	}
	switch from {
	case StateCreated:
		return to == StateConfigured || to == StateFailed || to == StateDestroyed
	case StateConfigured:
		return to == StateStarting || to == StateFailed || to == StateDestroyed
	case StateStarting:
		return to == StateRunning || to == StateFailed || to == StateStopping || to == StateDestroyed
	case StateRunning:
		return to == StateStopping || to == StateStopped || to == StateFailed
	case StateStopping:
		return to == StateStopped || to == StateFailed
	case StateStopped, StateFailed:
		return to == StateDestroyed
	case StateDestroyed:
		return false
	default:
		return false
	}
}

// ResourceLimits defines CPU, memory, disk, and timeout bounds for a microVM.
type ResourceLimits struct {
	VCPUs      int           `json:"vcpus"`
	MemoryMB   int           `json:"memory_mb"`
	DiskMB     int           `json:"disk_mb"`
	Timeout    time.Duration `json:"timeout"`
	DisableSMT bool          `json:"disable_smt"`
}

// BootAssets defines trusted host-side kernel and read-only base rootfs paths.
type BootAssets struct {
	KernelPath string `json:"kernel_path"`
	RootfsPath string `json:"rootfs_path"`
	KernelArgs string `json:"kernel_args"`
}

// InstanceInfo describes the runtime state and owned resources of one microVM.
type InstanceInfo struct {
	ExecutionID       interfaces.ExecutionID `json:"execution_id"`
	Runtime           string                 `json:"runtime"`
	State             State                  `json:"state"`
	Resources         ResourceLimits         `json:"resources"`
	Assets            BootAssets             `json:"assets"`
	WorkspaceDir      string                 `json:"workspace_dir"`
	SocketPath        string                 `json:"socket_path"`
	OverlayRootfsPath string                 `json:"overlay_rootfs_path,omitempty"`
	PID               int                    `json:"pid,omitempty"`
	CreatedAt         time.Time              `json:"created_at"`
	StartedAt         *time.Time             `json:"started_at,omitempty"`
	StoppedAt         *time.Time             `json:"stopped_at,omitempty"`
	ExitError         string                 `json:"exit_error,omitempty"`
}

// PrerequisiteCheck describes one host prerequisite verification result.
type PrerequisiteCheck struct {
	Name     string `json:"name"`
	Status   string `json:"status"` // pass, warn, fail
	Required bool   `json:"required"`
	Detail   string `json:"detail"`
}

// PrerequisiteReport summarizes host readiness for isolated Firecracker execution.
type PrerequisiteReport struct {
	Runtime string              `json:"runtime"`
	Ready   bool                `json:"ready"`
	Checks  []PrerequisiteCheck `json:"checks"`
}

// RuntimeStatus summarizes active instances and host prerequisite status.
type RuntimeStatus struct {
	Runtime         string             `json:"runtime"`
	Ready           bool               `json:"ready"`
	ActiveInstances int                `json:"active_instances"`
	Instances       []InstanceInfo     `json:"instances"`
	Prerequisites   PrerequisiteReport `json:"prerequisites"`
}

func validateExecutionID(id interfaces.ExecutionID) error {
	s := string(id)
	if s == "" || len(s) > 48 {
		return errors.New("execution_id must be between 1 and 48 characters")
	}
	for _, r := range s {
		ok := (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_'
		if !ok {
			return fmt.Errorf("execution_id %q contains disallowed character %q", s, r)
		}
	}
	return nil
}
