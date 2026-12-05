package network

import (
	"context"
	"errors"

	"github.com/GAURAVVV30/Mantis/internal/interfaces"
)

var (
	// ErrPrerequisitesNotMet indicates required host networking tools, INetSim, or CAP_NET_ADMIN are missing.
	ErrPrerequisitesNotMet = errors.New("network isolation prerequisites not met")
	// ErrInvalidExecutionID indicates a malformed or unsafe ExecutionID.
	ErrInvalidExecutionID = errors.New("invalid execution id")
	// ErrNetworkExists indicates an isolated network already exists for ExecutionID.
	ErrNetworkExists = errors.New("isolated network already exists")
	// ErrNetworkNotFound indicates no isolated network is registered for ExecutionID.
	ErrNetworkNotFound = errors.New("isolated network not found")
	// ErrOwnershipMismatch indicates a network workspace/resource is not owned by ExecutionID.
	ErrOwnershipMismatch = errors.New("network resource ownership mismatch")
	// ErrIsolationFailed indicates empirical isolation verification failed.
	ErrIsolationFailed = errors.New("network isolation verification failed")
	// ErrSubnetExhausted indicates no /30 analysis subnet remains available in subnet_cidr.
	ErrSubnetExhausted = errors.New("analysis subnet pool exhausted")
	// ErrINetSimFailed indicates INetSim failed to start, stay healthy, or stop cleanly.
	ErrINetSimFailed = errors.New("inetsim service error")
)

// Controller extends interfaces.NetworkController with Stage 5 inspection and diagnostics.
type Controller interface {
	interfaces.NetworkController
	Inspect(ctx context.Context, id interfaces.ExecutionID) (InstanceNetwork, error)
	VerifyReport(ctx context.Context, id interfaces.ExecutionID) (IsolationReport, error)
	CheckPrerequisites(ctx context.Context) PrerequisiteReport
	Status(ctx context.Context) NetworkStatus
}
