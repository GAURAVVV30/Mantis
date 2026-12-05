package execution

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/evidence"
	"github.com/GAURAVVV30/Mantis/internal/interfaces"
)

const (
	stagingDirMode  = 0o700
	stagingFileMode = 0o400
	stageChunkBytes = 32 * 1024
)

var (
	// ErrStagingFailed indicates sample staging or integrity verification failed.
	ErrStagingFailed = errors.New("sample staging failed")
	// ErrStagingTooLarge indicates the source sample exceeded max_staging_bytes.
	ErrStagingTooLarge = errors.New("staged sample exceeds maximum allowed size")
)

// StageSample verifies source evidence integrity, streams immutable bytes into a
// controlled per-execution staging path, verifies the staged SHA-256, and cleans up
// partial files on failure.
func StageSample(
	ctx context.Context,
	evStore evidence.Repository,
	jobDir string,
	execID interfaces.ExecutionID,
	evidenceID interfaces.EvidenceID,
	maxBytes int64,
) (StagedArtifact, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return StagedArtifact{}, err
	}
	if evStore == nil {
		return StagedArtifact{}, fmt.Errorf("%w: evidence store unavailable", ErrStagingFailed)
	}
	if maxBytes <= 0 {
		return StagedArtifact{}, fmt.Errorf("%w: maxBytes must be > 0", ErrStagingFailed)
	}
	if _, err := verifyJobOwnership(jobDir, execID); err != nil {
		return StagedArtifact{}, err
	}

	if err := evStore.Verify(ctx, evidenceID); err != nil {
		return StagedArtifact{}, fmt.Errorf("%w: source evidence verification: %w", ErrStagingFailed, err)
	}

	rc, rec, err := evStore.Retrieve(ctx, evidenceID, "execution-stager")
	if err != nil {
		return StagedArtifact{}, fmt.Errorf("%w: retrieve source evidence: %w", ErrStagingFailed, err)
	}
	defer func() { _ = rc.Close() }()

	if rec.SizeBytes > maxBytes {
		return StagedArtifact{}, fmt.Errorf("%w: size=%d limit=%d", ErrStagingTooLarge, rec.SizeBytes, maxBytes)
	}

	stagingDir := filepath.Join(jobDir, "staging")
	if err := ensureSafeDir(stagingDir); err != nil {
		return StagedArtifact{}, fmt.Errorf("%w: %v", ErrStagingFailed, err)
	}

	tmp, err := os.CreateTemp(stagingDir, "stage-*.tmp")
	if err != nil {
		return StagedArtifact{}, fmt.Errorf("%w: create staging temp: %v", ErrStagingFailed, err)
	}
	tmpPath := tmp.Name()
	committed := false
	defer func() {
		if tmp != nil {
			_ = tmp.Close()
		}
		if !committed {
			_ = os.Remove(tmpPath)
		}
	}()

	hasher := sha256.New()
	buf := make([]byte, stageChunkBytes)
	var total int64

	for {
		if err := ctx.Err(); err != nil {
			return StagedArtifact{}, fmt.Errorf("%w: %v", ErrStagingFailed, err)
		}
		n, readErr := rc.Read(buf)
		if n > 0 {
			total += int64(n)
			if total > maxBytes {
				return StagedArtifact{}, fmt.Errorf("%w: stream exceeded %d bytes", ErrStagingTooLarge, maxBytes)
			}
			chunk := buf[:n]
			if _, err := hasher.Write(chunk); err != nil {
				return StagedArtifact{}, err
			}
			if _, err := tmp.Write(chunk); err != nil {
				return StagedArtifact{}, fmt.Errorf("%w: write staging file: %v", ErrStagingFailed, err)
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return StagedArtifact{}, fmt.Errorf("%w: read source stream: %v", ErrStagingFailed, readErr)
		}
	}

	if err := tmp.Sync(); err != nil {
		return StagedArtifact{}, fmt.Errorf("%w: sync staging file: %v", ErrStagingFailed, err)
	}
	if err := tmp.Close(); err != nil {
		tmp = nil
		return StagedArtifact{}, fmt.Errorf("%w: close staging file: %v", ErrStagingFailed, err)
	}
	tmp = nil

	stagedSHA := hex.EncodeToString(hasher.Sum(nil))
	if !strings.EqualFold(stagedSHA, rec.SHA256) || total != rec.SizeBytes {
		return StagedArtifact{}, fmt.Errorf("%w: staged digest/size mismatch (got sha256=%s size=%d, want sha256=%s size=%d)",
			ErrStagingFailed, stagedSHA, total, rec.SHA256, rec.SizeBytes)
	}

	if err := os.Chmod(tmpPath, stagingFileMode); err != nil {
		return StagedArtifact{}, fmt.Errorf("%w: chmod staged sample: %v", ErrStagingFailed, err)
	}
	targetPath := filepath.Join(stagingDir, "sample.bin")
	if info, err := os.Lstat(targetPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return StagedArtifact{}, fmt.Errorf("%w: staging target must not be a symlink", ErrStagingFailed)
		}
		return StagedArtifact{}, fmt.Errorf("%w: staging target already exists", ErrStagingFailed)
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return StagedArtifact{}, fmt.Errorf("%w: commit staged file: %v", ErrStagingFailed, err)
	}
	committed = true

	return StagedArtifact{
		SourceEvidenceID: evidenceID,
		SourceSHA256:     rec.SHA256,
		StagedPath:       targetPath,
		StagedSHA256:     stagedSHA,
		SizeBytes:        total,
		StagedAt:         time.Now().UTC(),
	}, nil
}

// CleanupStaging removes only the staging directory owned by execID.
func CleanupStaging(jobDir string, execID interfaces.ExecutionID) error {
	if _, err := verifyJobOwnership(jobDir, execID); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	stagingDir := filepath.Join(jobDir, "staging")
	info, err := os.Lstat(stagingDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("%w: staging dir %q is not a regular directory", ErrOwnershipMismatch, stagingDir)
	}
	return os.RemoveAll(stagingDir)
}

func openNoFollowReadOnly(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
}
