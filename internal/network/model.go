package network

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/interfaces"
)

// State represents the Stage 5 lifecycle state of an isolated analysis network.
type State string

const (
	StateProvisioning State = "provisioning"
	StateActive       State = "active"
	StateVerified     State = "verified"
	StateTearingDown  State = "tearing_down"
	StateTornDown     State = "torn_down"
	StateFailed       State = "failed"
)

// ServiceEndpoint describes one explicitly allowed simulated service port/protocol.
type ServiceEndpoint struct {
	Name  string `json:"name"`
	Proto string `json:"proto"`
	Port  int    `json:"port"`
}

// InstanceNetwork tracks the isolated network resources owned by one ExecutionID.
type InstanceNetwork struct {
	ExecutionID       interfaces.ExecutionID `json:"execution_id"`
	State             State                  `json:"state"`
	NetnsName         string                 `json:"netns_name"`
	TapName           string                 `json:"tap_name"`
	SubnetCIDR        string                 `json:"subnet_cidr"`
	SimulationIP      string                 `json:"simulation_ip"`
	GuestIP           string                 `json:"guest_ip"`
	NFTTableName      string                 `json:"nft_table_name"`
	AllowedServices   []string               `json:"allowed_services"`
	WorkspaceDir      string                 `json:"workspace_dir"`
	INetSimConfigPath string                 `json:"inetsim_config_path"`
	INetSimPID        int                    `json:"inetsim_pid,omitempty"`
	CreatedAt         time.Time              `json:"created_at"`
	VerifiedAt        *time.Time             `json:"verified_at,omitempty"`
	TornDownAt        *time.Time             `json:"torn_down_at,omitempty"`
	LastError         string                 `json:"last_error,omitempty"`
}

// PrerequisiteCheck describes one host networking prerequisite check.
type PrerequisiteCheck struct {
	Name     string `json:"name"`
	Status   string `json:"status"` // pass, warn, fail
	Required bool   `json:"required"`
	Detail   string `json:"detail"`
}

// PrerequisiteReport summarizes host readiness for Stage 5 network isolation.
type PrerequisiteReport struct {
	Backend string              `json:"backend"`
	Ready   bool                `json:"ready"`
	Checks  []PrerequisiteCheck `json:"checks"`
}

// IsolationCheck records the outcome of one empirical isolation verification probe.
type IsolationCheck struct {
	Name   string `json:"name"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail"`
}

// IsolationReport summarizes empirical isolation verification for an instance.
type IsolationReport struct {
	ExecutionID interfaces.ExecutionID `json:"execution_id"`
	Verified    bool                   `json:"verified"`
	Checks      []IsolationCheck       `json:"checks"`
	VerifiedAt  time.Time              `json:"verified_at"`
	Error       string                 `json:"error,omitempty"`
}

// NetworkStatus summarizes configured backend, host readiness, and active networks.
type NetworkStatus struct {
	Backend         string             `json:"backend"`
	Ready           bool               `json:"ready"`
	ActiveInstances int                `json:"active_instances"`
	Instances       []InstanceNetwork  `json:"instances"`
	Prerequisites   PrerequisiteReport `json:"prerequisites"`
}

// ResolveServiceEndpoints maps configured allowlist names to explicit ports/protocols.
func ResolveServiceEndpoints(services []string) ([]ServiceEndpoint, error) {
	if len(services) == 0 {
		return nil, errors.New("allowed_services must not be empty")
	}
	endpoints := make([]ServiceEndpoint, 0, len(services)+1)
	seen := make(map[string]struct{}, len(services))

	for _, raw := range services {
		name := strings.ToLower(strings.TrimSpace(raw))
		if _, dup := seen[name]; dup {
			return nil, fmt.Errorf("duplicate service %q", raw)
		}
		seen[name] = struct{}{}

		switch name {
		case "dns":
			endpoints = append(endpoints,
				ServiceEndpoint{Name: "dns", Proto: "udp", Port: 53},
				ServiceEndpoint{Name: "dns", Proto: "tcp", Port: 53},
			)
		case "http":
			endpoints = append(endpoints, ServiceEndpoint{Name: "http", Proto: "tcp", Port: 80})
		case "https":
			endpoints = append(endpoints, ServiceEndpoint{Name: "https", Proto: "tcp", Port: 443})
		case "smtp":
			endpoints = append(endpoints, ServiceEndpoint{Name: "smtp", Proto: "tcp", Port: 25})
		case "ftp":
			endpoints = append(endpoints, ServiceEndpoint{Name: "ftp", Proto: "tcp", Port: 21})
		default:
			return nil, fmt.Errorf("unsupported simulated service %q", raw)
		}
	}
	return endpoints, nil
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

func shortResourceToken(id interfaces.ExecutionID) string {
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:4]) // 8 hex chars
}
