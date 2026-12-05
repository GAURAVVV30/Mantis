package network

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/interfaces"
)

const (
	networkDirMode  = 0o700
	ownerFileMode   = 0o600
	ownerMarkerName = ".mantis-net-owner.json"
)

// CommandRunner executes host networking commands (ip, nft) without shell interpolation.
type CommandRunner interface {
	Run(ctx context.Context, binary string, stdin string, args ...string) ([]byte, error)
}

// OSCommandRunner executes real system binaries with stripped PATH-only environment.
type OSCommandRunner struct{}

// Run executes binary directly with args and optional stdin.
func (OSCommandRunner) Run(ctx context.Context, binary string, stdin string, args ...string) ([]byte, error) {
	if strings.TrimSpace(binary) == "" {
		return nil, errors.New("command binary must not be empty")
	}
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Env = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf

	if err := cmd.Run(); err != nil {
		errMsg := strings.TrimSpace(errBuf.String())
		if errMsg != "" {
			return outBuf.Bytes(), fmt.Errorf("%s %v: %w: %s", binary, args, err, errMsg)
		}
		return outBuf.Bytes(), fmt.Errorf("%s %v: %w", binary, args, err)
	}
	return outBuf.Bytes(), nil
}

type networkOwnership struct {
	ExecutionID  interfaces.ExecutionID `json:"execution_id"`
	NetnsName    string                 `json:"netns_name"`
	TapName      string                 `json:"tap_name"`
	NFTTableName string                 `json:"nft_table_name"`
	SubnetCIDR   string                 `json:"subnet_cidr"`
	OwnerPID     int                    `json:"owner_pid"`
	CreatedAt    time.Time              `json:"created_at"`
}

func createNetworkWorkspace(
	networkDir string,
	id interfaces.ExecutionID,
	netnsName string,
	tapName string,
	nftTable string,
	subnetCIDR string,
) (string, error) {
	if err := validateExecutionID(id); err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidExecutionID, err)
	}
	absNet, err := filepath.Abs(networkDir)
	if err != nil {
		return "", err
	}
	instancesRoot := filepath.Join(absNet, "instances")
	for _, d := range []string{absNet, instancesRoot} {
		if err := ensureSafeDir(d); err != nil {
			return "", err
		}
	}

	wsDir := filepath.Join(instancesRoot, string(id))
	if _, err := os.Lstat(wsDir); err == nil {
		return "", fmt.Errorf("%w: workspace %q already exists", ErrNetworkExists, wsDir)
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}

	if err := os.Mkdir(wsDir, networkDirMode); err != nil {
		return "", fmt.Errorf("create network workspace: %w", err)
	}

	marker := networkOwnership{
		ExecutionID:  id,
		NetnsName:    netnsName,
		TapName:      tapName,
		NFTTableName: nftTable,
		SubnetCIDR:   subnetCIDR,
		OwnerPID:     os.Getpid(),
		CreatedAt:    time.Now().UTC(),
	}
	payload, err := json.MarshalIndent(marker, "", "  ")
	if err != nil {
		_ = os.RemoveAll(wsDir)
		return "", err
	}
	payload = append(payload, '\n')

	if err := os.WriteFile(filepath.Join(wsDir, ownerMarkerName), payload, ownerFileMode); err != nil {
		_ = os.RemoveAll(wsDir)
		return "", fmt.Errorf("write network ownership marker: %w", err)
	}
	return wsDir, nil
}

func verifyNetworkOwnership(wsDir string, expectedID interfaces.ExecutionID) (networkOwnership, error) {
	if err := validateExecutionID(expectedID); err != nil {
		return networkOwnership{}, fmt.Errorf("%w: %v", ErrInvalidExecutionID, err)
	}
	info, err := os.Lstat(wsDir)
	if err != nil {
		return networkOwnership{}, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return networkOwnership{}, fmt.Errorf("%w: %q is not a non-symlink directory", ErrOwnershipMismatch, wsDir)
	}
	markerPath := filepath.Join(wsDir, ownerMarkerName)
	mInfo, err := os.Lstat(markerPath)
	if err != nil {
		return networkOwnership{}, fmt.Errorf("%w: missing ownership marker: %v", ErrOwnershipMismatch, err)
	}
	if mInfo.Mode()&os.ModeSymlink != 0 || !mInfo.Mode().IsRegular() {
		return networkOwnership{}, fmt.Errorf("%w: invalid ownership marker", ErrOwnershipMismatch)
	}
	data, err := os.ReadFile(markerPath)
	if err != nil {
		return networkOwnership{}, err
	}
	var marker networkOwnership
	if err := json.Unmarshal(data, &marker); err != nil {
		return networkOwnership{}, fmt.Errorf("%w: corrupt ownership marker: %v", ErrOwnershipMismatch, err)
	}
	if marker.ExecutionID != expectedID {
		return networkOwnership{}, fmt.Errorf("%w: workspace owned by %q, not %q", ErrOwnershipMismatch, marker.ExecutionID, expectedID)
	}
	return marker, nil
}

func cleanupNetworkWorkspace(wsDir string, id interfaces.ExecutionID) error {
	if _, err := verifyNetworkOwnership(wsDir, id); err != nil {
		return err
	}
	return os.RemoveAll(wsDir)
}

type allocatedSubnet struct {
	SubnetCIDR   string
	SimulationIP string
	GuestIP      string
}

// allocatePointToPointSubnet carves a non-overlapping /30 subnet inside poolCIDR.
func allocatePointToPointSubnet(poolCIDR string, used map[string]struct{}) (allocatedSubnet, error) {
	_, ipNet, err := net.ParseCIDR(poolCIDR)
	if err != nil {
		return allocatedSubnet{}, err
	}
	baseIP := ipNet.IP.To4()
	if baseIP == nil {
		return allocatedSubnet{}, errors.New("only IPv4 subnets are supported")
	}
	ones, bits := ipNet.Mask.Size()
	if bits != 32 || ones > 30 {
		return allocatedSubnet{}, fmt.Errorf("subnet %q too small for /30 allocation", poolCIDR)
	}

	totalAddrs := uint32(1) << (32 - ones)
	baseUint := binary.BigEndian.Uint32(baseIP)

	for offset := uint32(0); offset+4 <= totalAddrs; offset += 4 {
		netUint := baseUint + offset
		netIP := make(net.IP, 4)
		binary.BigEndian.PutUint32(netIP, netUint)
		cidr := fmt.Sprintf("%s/30", netIP.String())
		if _, taken := used[cidr]; taken {
			continue
		}
		simIP := make(net.IP, 4)
		guestIP := make(net.IP, 4)
		binary.BigEndian.PutUint32(simIP, netUint+1)
		binary.BigEndian.PutUint32(guestIP, netUint+2)

		return allocatedSubnet{
			SubnetCIDR:   cidr,
			SimulationIP: simIP.String(),
			GuestIP:      guestIP.String(),
		}, nil
	}

	return allocatedSubnet{}, fmt.Errorf("%w: no free /30 block in %s", ErrSubnetExhausted, poolCIDR)
}

func setupNamespaceAndTap(
	ctx context.Context,
	runner CommandRunner,
	ipBin string,
	inst InstanceNetwork,
) error {
	if _, err := runner.Run(ctx, ipBin, "", "netns", "add", inst.NetnsName); err != nil {
		return fmt.Errorf("create netns %s: %w", inst.NetnsName, err)
	}
	cleanupNS := true
	defer func() {
		if cleanupNS {
			_, _ = runner.Run(ctx, ipBin, "", "netns", "del", inst.NetnsName)
		}
	}()

	if _, err := runner.Run(ctx, ipBin, "", "-n", inst.NetnsName, "link", "set", "lo", "up"); err != nil {
		return fmt.Errorf("bring up loopback in %s: %w", inst.NetnsName, err)
	}
	if _, err := runner.Run(ctx, ipBin, "", "-n", inst.NetnsName, "tuntap", "add", "dev", inst.TapName, "mode", "tap"); err != nil {
		return fmt.Errorf("create tap %s in %s: %w", inst.TapName, inst.NetnsName, err)
	}
	if _, err := runner.Run(ctx, ipBin, "", "-n", inst.NetnsName, "addr", "add", inst.SimulationIP+"/30", "dev", inst.TapName); err != nil {
		return fmt.Errorf("assign ip %s to %s: %w", inst.SimulationIP, inst.TapName, err)
	}
	if _, err := runner.Run(ctx, ipBin, "", "-n", inst.NetnsName, "link", "set", inst.TapName, "up"); err != nil {
		return fmt.Errorf("bring up tap %s: %w", inst.TapName, err)
	}

	cleanupNS = false
	return nil
}

func teardownNamespace(ctx context.Context, runner CommandRunner, ipBin, netnsName string) error {
	if strings.TrimSpace(netnsName) == "" {
		return nil
	}
	_, err := runner.Run(ctx, ipBin, "", "netns", "del", netnsName)
	return err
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
	return os.MkdirAll(dir, networkDirMode)
}
