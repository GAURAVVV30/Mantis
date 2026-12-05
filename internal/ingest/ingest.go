package ingest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/GAURAVVV30/Mantis/internal/cases"
	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/evidence"
	"github.com/GAURAVVV30/Mantis/internal/interfaces"
	"github.com/GAURAVVV30/Mantis/internal/logger"
	"github.com/GAURAVVV30/Mantis/internal/sample"
)

var (
	// ErrInvalidInputPath indicates malformed, empty, or traversal-containing input paths.
	ErrInvalidInputPath = errors.New("invalid sample input path")
	// ErrSymlinkNotAllowed indicates a symlink was encountered in the sample path.
	ErrSymlinkNotAllowed = errors.New("symlinks are not allowed for sample ingestion")
	// ErrNotRegularFile indicates the target is a directory, device, FIFO, or socket.
	ErrNotRegularFile = errors.New("sample path is not a regular file")
	// ErrOutsideAllowedBase indicates the sample path lies outside ingestion.allowed_base_dir.
	ErrOutsideAllowedBase = errors.New("sample path is outside allowed base directory")
	// ErrFileNotFound indicates the target sample file does not exist.
	ErrFileNotFound = errors.New("sample file not found")
	// ErrPermissionDenied indicates insufficient permissions to read the sample file.
	ErrPermissionDenied = errors.New("permission denied reading sample file")
)

// Result summarizes the outcome of a Stage 2 sample ingestion operation.
type Result struct {
	Case            cases.Record          `json:"case"`
	EvidenceID      interfaces.EvidenceID `json:"evidence_id,omitempty"`
	Duplicate       bool                  `json:"duplicate"`
	CanonicalCaseID interfaces.CaseID     `json:"canonical_case_id,omitempty"`
	StorageReused   bool                  `json:"storage_reused"`
}

// Service coordinates safe sample validation, streaming hashing, storage,
// duplicate detection, case registration, evidence provenance, and structured audit logging.
type Service struct {
	store          *sample.Store
	cases          *cases.Manager
	evidence       *evidence.Store
	log            *slog.Logger
	maxBytes       int64
	allowEmpty     bool
	allowedBaseDir string
}

var _ interfaces.SampleIngestor = (*Service)(nil)

// NewService constructs a Stage 2 ingestion Service from validated configuration.
func NewService(cfg config.Config, log *slog.Logger) (*Service, error) {
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid configuration: %w", err)
	}

	store, err := sample.NewStore(
		cfg.Storage.SamplesDir,
		cfg.Storage.TempDir,
		cfg.Ingestion.MaxSampleBytes,
		cfg.Ingestion.AllowEmptySamples,
	)
	if err != nil {
		return nil, fmt.Errorf("init sample store: %w", err)
	}

	caseMgr, err := cases.NewManager(cfg.Storage.CasesDir)
	if err != nil {
		return nil, fmt.Errorf("init case manager: %w", err)
	}

	evStore, err := evidence.NewStore(
		cfg.Storage.EvidenceDir,
		cfg.Storage.TempDir,
		cfg.Evidence.MaxEvidenceBytes,
		cfg.Evidence.RetentionDays,
		caseMgr,
	)
	if err != nil {
		return nil, fmt.Errorf("init evidence store: %w", err)
	}

	var baseDir string
	if strings.TrimSpace(cfg.Ingestion.AllowedBaseDir) != "" {
		absBase, err := filepath.Abs(cfg.Ingestion.AllowedBaseDir)
		if err != nil {
			return nil, fmt.Errorf("resolve allowed_base_dir: %w", err)
		}
		baseDir = filepath.Clean(absBase)
	}

	return &Service{
		store:          store,
		cases:          caseMgr,
		evidence:       evStore,
		log:            logger.WithComponent(log, "ingest"),
		maxBytes:       cfg.Ingestion.MaxSampleBytes,
		allowEmpty:     cfg.Ingestion.AllowEmptySamples,
		allowedBaseDir: baseDir,
	}, nil
}

// Cases returns the underlying Stage 2 case Manager.
func (s *Service) Cases() *cases.Manager {
	return s.cases
}

// Evidence returns the underlying Stage 3 evidence Store.
func (s *Service) Evidence() *evidence.Store {
	return s.evidence
}

// Ingest implements interfaces.SampleIngestor for stream-based sample ingestion.
func (s *Service) Ingest(ctx context.Context, filename string, r io.Reader) (interfaces.SampleMetadata, error) {
	res, err := s.ingestStream(ctx, filename, r, "stream")
	if err != nil {
		return interfaces.SampleMetadata{}, err
	}
	return res.Case.ToSampleMetadata(), nil
}

// IngestFile validates a local file path safely without executing it, streams its
// bytes into content-addressed storage, detects duplicates, and registers a case.
func (s *Service) IngestFile(ctx context.Context, inputPath string) (Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	safeName := sample.SanitizeFilename(inputPath)
	s.log.Info("sample_ingestion_started",
		slog.String("event", "sample_ingestion_started"),
		slog.String("filename", safeName),
	)

	f, err := s.openValidatedSample(inputPath)
	if err != nil {
		s.logRejected(safeName, err)
		return Result{}, err
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		wrapped := classifyOpenErr(err)
		s.logRejected(safeName, wrapped)
		return Result{}, wrapped
	}
	if !info.Mode().IsRegular() {
		s.logRejected(safeName, ErrNotRegularFile)
		return Result{}, ErrNotRegularFile
	}
	if info.Size() == 0 && !s.allowEmpty {
		s.logRejected(safeName, sample.ErrEmptySample)
		return Result{}, sample.ErrEmptySample
	}
	if info.Size() > s.maxBytes {
		err := fmt.Errorf("%w (size=%d limit=%d bytes)", sample.ErrSampleTooLarge, info.Size(), s.maxBytes)
		s.logRejected(safeName, err)
		return Result{}, err
	}

	return s.ingestStream(ctx, safeName, f, "local-cli")
}

func (s *Service) ingestStream(ctx context.Context, filename string, r io.Reader, source string) (Result, error) {
	safeName := sample.SanitizeFilename(filename)

	stored, err := s.store.PutStream(ctx, r)
	if err != nil {
		s.logRejected(safeName, err)
		return Result{}, err
	}

	rec, err := s.cases.RegisterSample(ctx, cases.RegisterRequest{
		OriginalFilename: safeName,
		StoredSample:     stored,
		IngestionSource:  source,
	})
	if err != nil {
		s.logRejected(safeName, err)
		return Result{}, err
	}

	evRes, err := s.registerRawEvidence(ctx, rec, stored.StoragePath, source)
	if err != nil {
		s.logRejected(safeName, err)
		return Result{}, err
	}

	res := Result{
		Case:            rec,
		EvidenceID:      evRes.Record.ID,
		Duplicate:       rec.Duplicate,
		CanonicalCaseID: rec.DuplicateOfCaseID,
		StorageReused:   stored.AlreadyExisted,
	}

	if rec.Duplicate {
		s.log.Info("sample_duplicate_detected",
			slog.String("event", "sample_duplicate_detected"),
			slog.String("case_id", string(rec.ID)),
			slog.String("duplicate_of_case_id", string(rec.DuplicateOfCaseID)),
			slog.String("sha256", rec.SampleSHA256),
			slog.Int64("size_bytes", rec.SizeBytes),
			slog.String("detected_type", rec.DetectedType),
			slog.String("filename", rec.OriginalFilename),
		)
	} else {
		s.log.Info("sample_ingestion_completed",
			slog.String("event", "sample_ingestion_completed"),
			slog.String("case_id", string(rec.ID)),
			slog.String("sha256", rec.SampleSHA256),
			slog.Int64("size_bytes", rec.SizeBytes),
			slog.String("detected_type", rec.DetectedType),
			slog.String("detected_mime", rec.DetectedMIME),
			slog.String("filename", rec.OriginalFilename),
			slog.String("storage_path", rec.StoragePath),
		)
	}

	return res, nil
}

func (s *Service) registerRawEvidence(
	ctx context.Context,
	rec cases.Record,
	storedPath string,
	source string,
) (evidence.AcquireResult, error) {
	f, err := os.OpenFile(storedPath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return evidence.AcquireResult{}, fmt.Errorf("open stored sample for evidence registration: %w", err)
	}
	defer func() { _ = f.Close() }()

	return s.evidence.Acquire(ctx, evidence.AcquireRequest{
		CaseID:           rec.ID,
		Class:            evidence.ClassRaw,
		Type:             "sample",
		OriginalFilename: rec.OriginalFilename,
		ExpectedSHA256:   rec.SampleSHA256,
		AcquiredAt:       rec.CreatedAt,
		Provenance: evidence.Provenance{
			Source:    source,
			Method:    "sample_ingestion",
			Actor:     "ingest-service",
			OriginRef: rec.OriginalFilename,
		},
	}, f)
}

func (s *Service) logRejected(filename string, err error) {
	s.log.Warn("sample_ingestion_rejected",
		slog.String("event", "sample_ingestion_rejected"),
		slog.String("filename", filename),
		slog.String("error", err.Error()),
	)
}

func (s *Service) openValidatedSample(rawPath string) (*os.File, error) {
	if strings.TrimSpace(rawPath) == "" || strings.ContainsRune(rawPath, '\x00') {
		return nil, ErrInvalidInputPath
	}

	normalized := strings.ReplaceAll(rawPath, "\\", "/")
	for _, seg := range strings.Split(normalized, "/") {
		if seg == ".." {
			return nil, fmt.Errorf("%w: path traversal segment '..' rejected", ErrInvalidInputPath)
		}
	}

	absPath, err := filepath.Abs(rawPath)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInputPath, err)
	}
	cleanPath := filepath.Clean(absPath)

	if s.allowedBaseDir != "" {
		rel, err := filepath.Rel(s.allowedBaseDir, cleanPath)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return nil, fmt.Errorf("%w: %s", ErrOutsideAllowedBase, rawPath)
		}
	}

	if err := checkNoSymlinkComponents(cleanPath); err != nil {
		return nil, err
	}

	info, err := os.Lstat(cleanPath)
	if err != nil {
		return nil, classifyOpenErr(err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, ErrSymlinkNotAllowed
	}
	if !info.Mode().IsRegular() {
		return nil, ErrNotRegularFile
	}

	// Open with O_NOFOLLOW to prevent TOCTOU symlink substitution on the target file.
	f, err := os.OpenFile(cleanPath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, classifyOpenErr(err)
	}
	return f, nil
}

// checkNoSymlinkComponents inspects path prefixes down to cleanPath so a symlink
// directory anywhere in the path cannot escape containment.
func checkNoSymlinkComponents(cleanPath string) error {
	sep := string(filepath.Separator)
	vol := filepath.VolumeName(cleanPath)
	rest := strings.TrimPrefix(cleanPath, vol)
	parts := strings.Split(rest, sep)

	cur := vol
	if strings.HasPrefix(rest, sep) {
		cur += sep
	}

	for _, part := range parts {
		if part == "" {
			continue
		}
		if cur == "" || cur == sep {
			cur += part
		} else {
			cur = filepath.Join(cur, part)
		}
		info, err := os.Lstat(cur)
		if err != nil {
			return classifyOpenErr(err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: component %q is a symlink", ErrSymlinkNotAllowed, cur)
		}
	}
	return nil
}

func classifyOpenErr(err error) error {
	switch {
	case errors.Is(err, os.ErrNotExist):
		return fmt.Errorf("%w: %v", ErrFileNotFound, err)
	case errors.Is(err, os.ErrPermission):
		return fmt.Errorf("%w: %v", ErrPermissionDenied, err)
	case errors.Is(err, syscall.ELOOP):
		return fmt.Errorf("%w: %v", ErrSymlinkNotAllowed, err)
	default:
		return err
	}
}
