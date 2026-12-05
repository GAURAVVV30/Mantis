package sample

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
	"sync"
	"syscall"
)

const (
	headerInspectBytes = 512
	streamChunkBytes   = 32 * 1024
	storedFileMode     = 0o400
	storedDirMode      = 0o700
)

var (
	// ErrEmptySample indicates a zero-byte sample when empty samples are disallowed.
	ErrEmptySample = errors.New("sample is empty")
	// ErrSampleTooLarge indicates a sample exceeded the configured byte limit.
	ErrSampleTooLarge = errors.New("sample exceeds maximum allowed size")
	// ErrInterrupted indicates ingestion was canceled or interrupted before completion.
	ErrInterrupted = errors.New("sample ingestion interrupted")
	// ErrInvalidStorage indicates an unsafe or corrupted sample storage path.
	ErrInvalidStorage = errors.New("invalid sample storage path")
)

// StoredSample describes a sample safely staged and committed to content-addressed storage.
type StoredSample struct {
	SHA256         string         `json:"sha256"`
	SizeBytes      int64          `json:"size_bytes"`
	StoragePath    string         `json:"storage_path"`
	Identification Identification `json:"identification"`
	AlreadyExisted bool           `json:"already_existed"`
}

// Store persists raw sample bytes using content-addressed SHA-256 paths and read-only permissions.
type Store struct {
	samplesDir string
	tempDir    string
	maxBytes   int64
	allowEmpty bool
	mu         sync.Mutex
}

// NewStore initializes a sample Store using samplesDir and tempDir.
func NewStore(samplesDir, tempDir string, maxBytes int64, allowEmpty bool) (*Store, error) {
	if err := validateDirInput(samplesDir); err != nil {
		return nil, fmt.Errorf("samples_dir: %w", err)
	}
	if err := validateDirInput(tempDir); err != nil {
		return nil, fmt.Errorf("temp_dir: %w", err)
	}
	if maxBytes <= 0 {
		return nil, errors.New("maxBytes must be greater than 0")
	}

	absSamples, err := filepath.Abs(samplesDir)
	if err != nil {
		return nil, fmt.Errorf("resolve samples_dir: %w", err)
	}
	absTemp, err := filepath.Abs(tempDir)
	if err != nil {
		return nil, fmt.Errorf("resolve temp_dir: %w", err)
	}
	if absSamples == absTemp {
		return nil, errors.New("samples_dir and temp_dir must be distinct")
	}

	if err := ensureSafeDir(absSamples); err != nil {
		return nil, fmt.Errorf("prepare samples_dir: %w", err)
	}
	if err := ensureSafeDir(absTemp); err != nil {
		return nil, fmt.Errorf("prepare temp_dir: %w", err)
	}

	return &Store{
		samplesDir: absSamples,
		tempDir:    absTemp,
		maxBytes:   maxBytes,
		allowEmpty: allowEmpty,
	}, nil
}

// PutStream streams r to a temporary file, computes SHA-256 and header metadata,
// enforces size limits, and commits the file read-only without overwriting existing hashes.
func (s *Store) PutStream(ctx context.Context, r io.Reader) (StoredSample, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if r == nil {
		return StoredSample{}, errors.New("sample reader must not be nil")
	}
	if err := ctx.Err(); err != nil {
		return StoredSample{}, fmt.Errorf("%w: %v", ErrInterrupted, err)
	}

	tmpFile, err := os.CreateTemp(s.tempDir, "ingest-*.tmp")
	if err != nil {
		return StoredSample{}, fmt.Errorf("create staging file: %w", err)
	}
	tmpPath := tmpFile.Name()
	committed := false
	defer func() {
		if tmpFile != nil {
			_ = tmpFile.Close()
		}
		if !committed {
			_ = os.Remove(tmpPath)
		}
	}()

	hasher := sha256.New()
	header := make([]byte, 0, headerInspectBytes)
	buf := make([]byte, streamChunkBytes)
	var total int64

	for {
		if err := ctx.Err(); err != nil {
			return StoredSample{}, fmt.Errorf("%w: %v", ErrInterrupted, err)
		}

		n, readErr := r.Read(buf)
		if n > 0 {
			total += int64(n)
			if total > s.maxBytes {
				return StoredSample{}, fmt.Errorf("%w (limit=%d bytes)", ErrSampleTooLarge, s.maxBytes)
			}

			chunk := buf[:n]
			if len(header) < headerInspectBytes {
				need := headerInspectBytes - len(header)
				if need > len(chunk) {
					need = len(chunk)
				}
				header = append(header, chunk[:need]...)
			}

			if _, err := hasher.Write(chunk); err != nil {
				return StoredSample{}, fmt.Errorf("hash sample stream: %w", err)
			}
			if _, err := tmpFile.Write(chunk); err != nil {
				return StoredSample{}, fmt.Errorf("write staging file: %w", err)
			}
		}

		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return StoredSample{}, fmt.Errorf("%w: %v", ErrInterrupted, readErr)
		}
	}

	if total == 0 && !s.allowEmpty {
		return StoredSample{}, ErrEmptySample
	}

	if err := tmpFile.Sync(); err != nil {
		return StoredSample{}, fmt.Errorf("sync staging file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		tmpFile = nil
		return StoredSample{}, fmt.Errorf("close staging file: %w", err)
	}
	tmpFile = nil

	sum := hex.EncodeToString(hasher.Sum(nil))
	ident := IdentifyHeader(header)

	s.mu.Lock()
	defer s.mu.Unlock()

	shardDir := filepath.Join(s.samplesDir, sum[:2])
	if err := ensureSafeDir(shardDir); err != nil {
		return StoredSample{}, fmt.Errorf("prepare shard directory: %w", err)
	}

	targetPath := filepath.Join(shardDir, sum)
	info, err := os.Lstat(targetPath)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return StoredSample{}, fmt.Errorf("%w: existing target %q is not a regular file", ErrInvalidStorage, targetPath)
		}
		if err := verifyFileDigest(targetPath, sum, total); err != nil {
			return StoredSample{}, fmt.Errorf("%w: existing sample failed integrity verification: %v", ErrInvalidStorage, err)
		}
		return StoredSample{
			SHA256:         sum,
			SizeBytes:      total,
			StoragePath:    targetPath,
			Identification: ident,
			AlreadyExisted: true,
		}, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return StoredSample{}, fmt.Errorf("stat target path: %w", err)
	}

	if err := os.Chmod(tmpPath, storedFileMode); err != nil {
		return StoredSample{}, fmt.Errorf("restrict staging file mode: %w", err)
	}

	if err := os.Rename(tmpPath, targetPath); err != nil {
		if !isCrossDeviceErr(err) {
			return StoredSample{}, fmt.Errorf("commit sample file: %w", err)
		}
		if copyErr := copyExclusiveReadOnly(tmpPath, targetPath); copyErr != nil {
			return StoredSample{}, fmt.Errorf("commit sample across filesystems: %w", copyErr)
		}
		_ = os.Remove(tmpPath)
	}
	committed = true

	return StoredSample{
		SHA256:         sum,
		SizeBytes:      total,
		StoragePath:    targetPath,
		Identification: ident,
		AlreadyExisted: false,
	}, nil
}

// VerifyFile checks that the stored sample at path matches expectedSHA256.
func VerifyFile(path, expectedSHA256 string) (int64, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return 0, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return 0, fmt.Errorf("%w: %q is not a regular file", ErrInvalidStorage, path)
	}

	f, err := openNoFollow(path)
	if err != nil {
		return 0, err
	}
	defer func() { _ = f.Close() }()

	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return 0, err
	}
	actual := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(actual, expectedSHA256) {
		return n, fmt.Errorf("sha256 mismatch: got %s want %s", actual, expectedSHA256)
	}
	return n, nil
}

func verifyFileDigest(path, expectedSHA256 string, expectedSize int64) error {
	n, err := VerifyFile(path, expectedSHA256)
	if err != nil {
		return err
	}
	if n != expectedSize {
		return fmt.Errorf("size mismatch: got %d want %d", n, expectedSize)
	}
	return nil
}

func copyExclusiveReadOnly(srcPath, dstPath string) error {
	src, err := openNoFollow(srcPath)
	if err != nil {
		return err
	}
	defer func() { _ = src.Close() }()

	dst, err := os.OpenFile(dstPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, storedFileMode)
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		if !ok {
			_ = dst.Close()
			_ = os.Remove(dstPath)
		}
	}()

	if _, err := io.Copy(dst, src); err != nil {
		return err
	}
	if err := dst.Sync(); err != nil {
		return err
	}
	if err := dst.Close(); err != nil {
		return err
	}
	ok = true
	return nil
}

func openNoFollow(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
}

func isCrossDeviceErr(err error) bool {
	var linkErr *os.LinkError
	if errors.As(err, &linkErr) {
		return errors.Is(linkErr.Err, syscall.EXDEV)
	}
	return errors.Is(err, syscall.EXDEV)
}

func validateDirInput(p string) error {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" {
		return errors.New("path must not be empty")
	}
	if strings.ContainsRune(trimmed, '\x00') {
		return errors.New("path contains NUL byte")
	}
	normalized := strings.ReplaceAll(trimmed, "\\", "/")
	for _, seg := range strings.Split(normalized, "/") {
		if seg == ".." {
			return fmt.Errorf("path %q must not contain '..'", p)
		}
	}
	return nil
}

func ensureSafeDir(dir string) error {
	info, err := os.Lstat(dir)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: directory %q must not be a symlink", ErrInvalidStorage, dir)
		}
		if !info.IsDir() {
			return fmt.Errorf("%w: %q exists and is not a directory", ErrInvalidStorage, dir)
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.MkdirAll(dir, storedDirMode)
}
