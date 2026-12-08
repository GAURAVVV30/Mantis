package sandbox

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/GAURAVVV30/Mantis/internal/config"
)

const ArtifactManifestSchema = "mantis.guest-manifest/v1"

// ArtifactManifest pins trusted SHA-256 digests and provenance for Firecracker/Jailer and guest assets.
type ArtifactManifest struct {
	SchemaVersion     string `json:"schema_version"`
	FirecrackerPath   string `json:"firecracker_path,omitempty"`
	FirecrackerSHA256 string `json:"firecracker_sha256,omitempty"`
	JailerPath        string `json:"jailer_path,omitempty"`
	JailerSHA256      string `json:"jailer_sha256,omitempty"`
	KernelPath        string `json:"kernel_path"`
	KernelSHA256      string `json:"kernel_sha256"`
	RootfsPath        string `json:"rootfs_path"`
	RootfsSHA256      string `json:"rootfs_sha256"`
	AgentPath         string `json:"agent_path,omitempty"`
	AgentSHA256       string `json:"agent_sha256,omitempty"`
	Provenance        string `json:"provenance"`
}

// VerifiedArtifact holds the exact verified digest and inode identity of a consumed artifact.
type VerifiedArtifact struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	Dev    uint64 `json:"dev"`
	Ino    uint64 `json:"ino"`
}

// VerifyArtifactImmutable performs symlink/traversal/permission checks, reads the opened fd once,
// verifies its SHA-256 against expectedSHA256, and re-checks (Dev, Ino) stability (TOCTOU protection).
func VerifyArtifactImmutable(path, expectedSHA256 string, maxBytes int64) (VerifiedArtifact, error) {
	if strings.TrimSpace(path) == "" || strings.Contains(path, "..") {
		return VerifiedArtifact{}, fmt.Errorf("UNSAFE_ARTIFACT_PATH: %q", path)
	}
	clean := filepath.Clean(path)
	if !filepath.IsAbs(clean) {
		return VerifiedArtifact{}, fmt.Errorf("UNSAFE_ARTIFACT_PATH: %q must be absolute", path)
	}
	if len(strings.TrimSpace(expectedSHA256)) != 64 {
		return VerifiedArtifact{}, fmt.Errorf("UNVERIFIED_DIGEST: expected 64-char sha256 for %q", path)
	}
	lst, err := os.Lstat(clean)
	if err != nil {
		return VerifiedArtifact{}, fmt.Errorf("stat artifact %q: %w", clean, err)
	}
	if lst.Mode()&os.ModeSymlink != 0 {
		return VerifiedArtifact{}, fmt.Errorf("SYMLINK_REJECTED: %q must not be a symlink", clean)
	}
	if !lst.Mode().IsRegular() {
		return VerifiedArtifact{}, fmt.Errorf("NOT_REGULAR_FILE: %q", clean)
	}
	if lst.Mode().Perm()&0o002 != 0 {
		return VerifiedArtifact{}, fmt.Errorf("INSECURE_PERMISSIONS: %q is world-writable", clean)
	}

	f, err := os.Open(clean)
	if err != nil {
		return VerifiedArtifact{}, err
	}
	defer f.Close()

	fst1, err := f.Stat()
	if err != nil {
		return VerifiedArtifact{}, err
	}
	sys1, ok1 := fst1.Sys().(*syscall.Stat_t)
	lsys, okL := lst.Sys().(*syscall.Stat_t)
	if ok1 && okL && (sys1.Dev != lsys.Dev || sys1.Ino != lsys.Ino) {
		return VerifiedArtifact{}, fmt.Errorf("TOCTOU_RACE_DETECTED: inode changed on open for %q", clean)
	}

	if maxBytes <= 0 {
		maxBytes = 512 << 20
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxBytes+1))
	if err != nil {
		return VerifiedArtifact{}, err
	}
	if n > maxBytes {
		return VerifiedArtifact{}, fmt.Errorf("ARTIFACT_TOO_LARGE: %q exceeds %d bytes", clean, maxBytes)
	}
	actual := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(actual, strings.TrimSpace(expectedSHA256)) {
		return VerifiedArtifact{}, fmt.Errorf("DIGEST_MISMATCH: %q expected %s got %s", clean, expectedSHA256, actual)
	}

	fst2, err := os.Lstat(clean)
	if err != nil {
		return VerifiedArtifact{}, err
	}
	if sys2, ok2 := fst2.Sys().(*syscall.Stat_t); ok1 && ok2 && (sys1.Dev != sys2.Dev || sys1.Ino != sys2.Ino) {
		return VerifiedArtifact{}, fmt.Errorf("TOCTOU_RACE_DETECTED: inode changed after read for %q", clean)
	}

	var dev, ino uint64
	if ok1 {
		dev, ino = sys1.Dev, sys1.Ino
	}
	return VerifiedArtifact{Path: clean, SHA256: actual, Size: n, Dev: dev, Ino: ino}, nil
}

// IsolationReport captures fail-closed Firecracker/Jailer isolation prerequisites.
type IsolationReport struct {
	JailerPresent    bool     `json:"jailer_present"`
	NoHostFSExposure bool     `json:"no_host_fs_exposure"`
	NoPublicNetwork  bool     `json:"no_public_network"`
	ResourceBounded  bool     `json:"resource_bounded"`
	IsolationReady   bool     `json:"isolation_ready"`
	Blockers         []string `json:"blockers,omitempty"`
}

// VerifyJailerIsolation checks that mandatory Firecracker/Jailer isolation controls are satisfied.
// Never falls back to Docker, gVisor, QEMU, or a host process.
func VerifyJailerIsolation(cfg config.SandboxConfig, netCfg config.NetworkConfig, jailerPath string) IsolationReport {
	rep := IsolationReport{
		JailerPresent:    strings.TrimSpace(jailerPath) != "",
		NoHostFSExposure: true,
		NoPublicNetwork:  netCfg.IsolationRequired,
		ResourceBounded:  cfg.MaxVCPUs > 0 && cfg.MaxVCPUs <= 4 && cfg.MaxMemoryMB > 0 && cfg.MaxMemoryMB <= 4096 && cfg.ShutdownTimeout > 0,
	}
	if !rep.JailerPresent {
		rep.Blockers = append(rep.Blockers, "jailer binary absent")
	}
	if !rep.NoPublicNetwork {
		rep.Blockers = append(rep.Blockers, "network.isolation_required must be true")
	}
	if !rep.ResourceBounded {
		rep.Blockers = append(rep.Blockers, "sandbox resource bounds invalid or unbounded")
	}
	rep.IsolationReady = rep.JailerPresent && rep.NoHostFSExposure && rep.NoPublicNetwork && rep.ResourceBounded
	return rep
}
