package sandbox

import (
	"context"
	"errors"

	"github.com/GAURAVVV30/Mantis/internal/interfaces"
)

var (
	// ErrPrerequisitesNotMet indicates host KVM, Firecracker, or VM asset prerequisites failed.
	ErrPrerequisitesNotMet = errors.New("sandbox host prerequisites not met")
	// ErrInvalidExecutionID indicates a malformed or unsafe ExecutionID.
	ErrInvalidExecutionID = errors.New("invalid execution id")
	// ErrInstanceExists indicates an instance with the same ExecutionID already exists.
	ErrInstanceExists = errors.New("sandbox instance already exists")
	// ErrInstanceNotFound indicates the requested ExecutionID does not exist.
	ErrInstanceNotFound = errors.New("sandbox instance not found")
	// ErrInvalidTransition indicates an invalid microVM lifecycle state transition.
	ErrInvalidTransition = errors.New("invalid sandbox lifecycle state transition")
	// ErrResourceLimitExceeded indicates requested CPU/memory/disk exceeds configured limits.
	ErrResourceLimitExceeded = errors.New("requested resources exceed configured limits")
	// ErrOwnershipMismatch indicates a workspace or socket is not owned by the expected instance.
	ErrOwnershipMismatch = errors.New("sandbox resource ownership mismatch")
	// ErrInvalidSocketPath indicates an unsafe or overlong Unix socket path.
	ErrInvalidSocketPath = errors.New("invalid firecracker socket path")
)

// Runtime extends interfaces.SandboxRuntime with Stage 4 configuration, inspection,
// forced termination, and host prerequisite diagnostics.
type Runtime interface {
	interfaces.SandboxRuntime
	Configure(ctx context.Context, id interfaces.ExecutionID, assets BootAssets) error
	Inspect(ctx context.Context, id interfaces.ExecutionID) (InstanceInfo, error)
	ForceStop(ctx context.Context, id interfaces.ExecutionID) error
	CheckPrerequisites(ctx context.Context) PrerequisiteReport
	Status(ctx context.Context) RuntimeStatus
}
