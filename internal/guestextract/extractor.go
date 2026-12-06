package guestextract

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

type extractionBudget struct {
	policy         ExtractionPolicy
	totalExtracted int64
	totalEntries   int
	nestedCount    int
	seenHashes     map[string]struct{}
	usedPaths      map[string]struct{}
	entries        []ManifestEntry
	limitViolated  string
}

// ExtractArchiveIntoWorkspace safely verifies and extracts a transferred archive inside extractRoot
// under hard streaming resource limits, path-traversal guards, and controlled nested recursion.
// The source archive at archivePath is opened read-only and never modified or executed.
func ExtractArchiveIntoWorkspace(
	ctx context.Context,
	archivePath string,
	extractRoot string,
	caseID string,
	jobID string,
	rootArtifactID string,
	expectedSHA string,
	expectedSize int64,
	policy ExtractionPolicy,
	now func() time.Time,
	emit func(eventType, detail string),
) (*ExtractionManifest, error) {
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	if emit == nil {
		emit = func(string, string) {}
	}

	emit("integrity_verification_started", "artifact="+rootArtifactID)
	actualSHA, actualSize, err := hashRegularFile(archivePath, policy.MaxCompressedBytes)
	if err != nil {
		emit("integrity_verification_failed", err.Error())
		return nil, fmt.Errorf("%w: %v", ErrIntegrityMismatch, err)
	}
	if expectedSize > 0 && actualSize != expectedSize {
		emit("integrity_verification_failed", "byte count mismatch")
		return nil, fmt.Errorf("%w: size mismatch got %d want %d", ErrIntegrityMismatch, actualSize, expectedSize)
	}
	if expectedSHA != "" && !strings.EqualFold(actualSHA, strings.TrimSpace(expectedSHA)) {
		emit("integrity_verification_failed", "sha256 mismatch")
		return nil, fmt.Errorf("%w: sha256 mismatch", ErrIntegrityMismatch)
	}
	emit("integrity_verification_passed", "sha256="+actualSHA)

	if err := os.MkdirAll(extractRoot, 0o750); err != nil {
		return nil, err
	}

	budget := &extractionBudget{
		policy:     policy,
		seenHashes: map[string]struct{}{actualSHA: {}},
		usedPaths:  make(map[string]struct{}),
	}

	manifest := &ExtractionManifest{
		SchemaVersion:  SchemaVersion,
		ManifestID:     "GMNF-" + actualSHA[:12],
		CaseID:         caseID,
		JobID:          jobID,
		RootArtifactID: rootArtifactID,
		RootSHA256:     actualSHA,
		ParserVersion:  ParserVersion,
		PolicyVersion:  PolicyVersion,
		CreatedAt:      now(),
	}

	format, err := detectFileFormat(archivePath)
	if err != nil {
		manifest.State = StateRejected
		return manifest, err
	}
	manifest.RootFormat = format
	emit("archive_format_detected", "format="+format)

	if !formatAllowed(format, policy.AllowedFormats) {
		manifest.State = StateRejected
		return manifest, fmt.Errorf("%w: %s", ErrUnsupportedFormat, format)
	}

	emit("extraction_started", "format="+format)
	procErr := budget.processArchive(ctx, archivePath, extractRoot, rootArtifactID, format, 0, now, emit)

	manifest.Entries = budget.entries
	manifest.TotalEntries = len(budget.entries)
	manifest.TotalExtractedBytes = budget.totalExtracted
	manifest.NestedArchivesFound = budget.nestedCount
	manifest.LimitViolated = budget.limitViolated
	for _, e := range budget.entries {
		switch e.Status {
		case EntryExtracted:
			manifest.ExtractedCount++
		case EntryRejected, EntryUnsupported, EntryFailed, EntryPartial:
			manifest.RejectedCount++
		}
	}

	switch {
	case errors.Is(ctx.Err(), context.Canceled):
		manifest.State = StateCancelled
	case procErr != nil && manifest.ExtractedCount > 0:
		manifest.State = StatePartial
	case procErr != nil:
		manifest.State = StateRejected
	case manifest.RejectedCount > 0 && manifest.ExtractedCount > 0:
		manifest.State = StatePartial
	case manifest.RejectedCount > 0 && manifest.ExtractedCount == 0:
		manifest.State = StateRejected
	default:
		manifest.State = StateComplete
	}

	emit("extraction_completed", "state="+string(manifest.State))
	return manifest, procErr
}

func (b *extractionBudget) processArchive(
	ctx context.Context,
	archivePath string,
	destDir string,
	parentID string,
	format string,
	depth int,
	now func() time.Time,
	emit func(string, string),
) error {
	switch format {
	case "zip":
		return b.extractZIP(ctx, archivePath, destDir, parentID, depth, now, emit)
	case "tar":
		return b.extractTAR(ctx, archivePath, destDir, parentID, depth, now, emit)
	case "gzip":
		return b.extractGZIP(ctx, archivePath, destDir, parentID, depth, now, emit)
	default:
		return fmt.Errorf("%w: %s", ErrUnsupportedFormat, format)
	}
}

func (b *extractionBudget) extractZIP(
	ctx context.Context,
	archivePath string,
	destDir string,
	parentID string,
	depth int,
	now func() time.Time,
	emit func(string, string),
) error {
	f, err := os.OpenFile(archivePath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	zr, err := zip.NewReader(f, info.Size())
	if err != nil {
		return fmt.Errorf("corrupt zip archive: %w", err)
	}

	for _, entry := range zr.File {
		if err := ctx.Err(); err != nil {
			return err
		}
		if b.totalEntries >= b.policy.MaxEntries {
			b.limitViolated = fmt.Sprintf("max_entries (%d) exceeded", b.policy.MaxEntries)
			emit("resource_limit_reached", b.limitViolated)
			return ErrResourceLimit
		}
		b.totalEntries++

		mode := entry.Mode()
		if mode&os.ModeSymlink != 0 {
			b.recordRejected(parentID, entry.Name, "symlink", int64(entry.UncompressedSize64), depth, "symlink entries are forbidden", now, emit)
			continue
		}
		if entry.Flags&0x1 != 0 {
			b.recordRejected(parentID, entry.Name, "encrypted_file", int64(entry.UncompressedSize64), depth, "encrypted entry rejected", now, emit)
			continue
		}
		if entry.FileInfo().IsDir() {
			continue
		}

		rc, err := entry.Open()
		if err != nil {
			b.recordRejected(parentID, entry.Name, "file", int64(entry.UncompressedSize64), depth, "open zip entry failed", now, emit)
			continue
		}
		stopErr := b.extractStreamEntry(ctx, rc, destDir, parentID, entry.Name, int64(entry.UncompressedSize64), depth, now, emit)
		_ = rc.Close()
		if stopErr != nil {
			return stopErr
		}
	}
	return nil
}

func (b *extractionBudget) extractTAR(
	ctx context.Context,
	archivePath string,
	destDir string,
	parentID string,
	depth int,
	now func() time.Time,
	emit func(string, string),
) error {
	f, err := os.OpenFile(archivePath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer f.Close()

	tr := tar.NewReader(f)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("corrupt tar archive: %w", err)
		}
		if b.totalEntries >= b.policy.MaxEntries {
			b.limitViolated = fmt.Sprintf("max_entries (%d) exceeded", b.policy.MaxEntries)
			emit("resource_limit_reached", b.limitViolated)
			return ErrResourceLimit
		}
		b.totalEntries++

		switch hdr.Typeflag {
		case tar.TypeDir:
			continue
		case tar.TypeSymlink:
			b.recordRejected(parentID, hdr.Name, "symlink", hdr.Size, depth, "symlink entries are forbidden", now, emit)
			continue
		case tar.TypeLink:
			b.recordRejected(parentID, hdr.Name, "hardlink", hdr.Size, depth, "hardlink entries are forbidden", now, emit)
			continue
		case tar.TypeChar, tar.TypeBlock, tar.TypeFifo:
			b.recordRejected(parentID, hdr.Name, "special_file", hdr.Size, depth, "device/FIFO special files are forbidden", now, emit)
			continue
		case tar.TypeReg, tar.TypeRegA:
			if stopErr := b.extractStreamEntry(ctx, tr, destDir, parentID, hdr.Name, hdr.Size, depth, now, emit); stopErr != nil {
				return stopErr
			}
		default:
			b.recordRejected(parentID, hdr.Name, "unsupported_type", hdr.Size, depth, "unsupported tar entry type", now, emit)
		}
	}
	return nil
}

func (b *extractionBudget) extractGZIP(
	ctx context.Context,
	archivePath string,
	destDir string,
	parentID string,
	depth int,
	now func() time.Time,
	emit func(string, string),
) error {
	f, err := os.OpenFile(archivePath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer f.Close()

	gr, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("corrupt gzip stream: %w", err)
	}
	defer gr.Close()

	if b.totalEntries >= b.policy.MaxEntries {
		b.limitViolated = fmt.Sprintf("max_entries (%d) exceeded", b.policy.MaxEntries)
		emit("resource_limit_reached", b.limitViolated)
		return ErrResourceLimit
	}
	b.totalEntries++

	name := strings.TrimSpace(gr.Name)
	if name == "" {
		name = "payload.bin"
	}
	return b.extractStreamEntry(ctx, gr, destDir, parentID, name, -1, depth, now, emit)
}

func (b *extractionBudget) extractStreamEntry(
	ctx context.Context,
	src io.Reader,
	destDir string,
	parentID string,
	rawName string,
	declaredSize int64,
	depth int,
	now func() time.Time,
	emit func(string, string),
) error {
	relPath, err := SafeRelPath(rawName, b.policy.MaxDirectoryDepth)
	if err != nil {
		b.recordRejected(parentID, rawName, "file", declaredSize, depth, err.Error(), now, emit)
		return nil
	}

	collisionKey := fmt.Sprintf("d%d:%s", depth, strings.ToLower(relPath))
	if _, dup := b.usedPaths[collisionKey]; dup {
		b.recordRejected(parentID, relPath, "file", declaredSize, depth, "duplicate or normalized path collision", now, emit)
		return nil
	}
	b.usedPaths[collisionKey] = struct{}{}

	targetPath, err := prepareSafeTargetPath(destDir, relPath)
	if err != nil {
		b.recordRejected(parentID, relPath, "file", declaredSize, depth, err.Error(), now, emit)
		return nil
	}

	outFile, err := os.OpenFile(targetPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		b.recordRejected(parentID, relPath, "file", declaredSize, depth, "safe file creation failed", now, emit)
		return nil
	}

	remTotal := b.policy.MaxTotalExtractedBytes - b.totalExtracted
	entryCap := b.policy.MaxEntryBytes
	if remTotal < entryCap {
		entryCap = remTotal
	}
	if entryCap < 0 {
		entryCap = 0
	}

	hasher := sha256.New()
	limited := io.LimitReader(src, entryCap+1)
	buf := make([]byte, 32*1024)
	var written int64
	var limitHit string
	for {
		if ctxErr := ctx.Err(); ctxErr != nil {
			_ = outFile.Close()
			_ = os.Remove(targetPath)
			return ctxErr
		}
		nr, rErr := limited.Read(buf)
		if nr > 0 {
			if written+int64(nr) > entryCap {
				limitHit = fmt.Sprintf("streaming extraction limit exceeded (max_entry_bytes=%d, max_total_extracted_bytes=%d)", b.policy.MaxEntryBytes, b.policy.MaxTotalExtractedBytes)
				break
			}
			if _, wErr := outFile.Write(buf[:nr]); wErr != nil {
				_ = outFile.Close()
				_ = os.Remove(targetPath)
				return wErr
			}
			_, _ = hasher.Write(buf[:nr])
			written += int64(nr)
		}
		if errors.Is(rErr, io.EOF) {
			break
		}
		if rErr != nil {
			_ = outFile.Close()
			_ = os.Remove(targetPath)
			b.recordRejected(parentID, relPath, "file", declaredSize, depth, "decompression read error", now, emit)
			return fmt.Errorf("stream entry %q: %w", SanitizeLogField(relPath), rErr)
		}
	}
	_ = outFile.Close()

	if limitHit != "" {
		_ = os.Remove(targetPath)
		b.limitViolated = limitHit
		emit("resource_limit_reached", limitHit)
		b.entries = append(b.entries, ManifestEntry{
			ParentArtifactID:  parentID,
			DerivedArtifactID: DeterministicDerivedID(parentID, relPath, "limit"),
			GuestRelativePath: relPath,
			EntryType:         "file",
			DeclaredSize:      declaredSize,
			ActualSize:        written,
			Status:            EntryPartial,
			RejectionReason:   limitHit,
			NestedDepth:       depth,
			Timestamp:         now(),
			ParserVersion:     ParserVersion,
			PolicyVersion:     PolicyVersion,
		})
		return ErrResourceLimit
	}

	_ = os.Chmod(targetPath, 0o400) // read-only, never executable
	b.totalExtracted += written
	entrySHA := hex.EncodeToString(hasher.Sum(nil))
	derivedID := DeterministicDerivedID(parentID, relPath, entrySHA)

	nestedFmt, _ := detectFileFormat(targetPath)
	isNested := nestedFmt != ""
	me := ManifestEntry{
		ParentArtifactID:  parentID,
		DerivedArtifactID: derivedID,
		GuestRelativePath: relPath,
		EntryType:         "file",
		DeclaredSize:      declaredSize,
		ActualSize:        written,
		SHA256:            entrySHA,
		Status:            EntryExtracted,
		NestedDepth:       depth,
		IsNestedArchive:   isNested,
		NestedFormat:      nestedFmt,
		Timestamp:         now(),
		ParserVersion:     ParserVersion,
		PolicyVersion:     PolicyVersion,
	}
	b.entries = append(b.entries, me)
	emit("entry_extracted", "derived_id="+derivedID)

	if isNested {
		b.nestedCount++
		emit("nested_archive_discovered", "format="+nestedFmt+" derived_id="+derivedID)
		if !formatAllowed(nestedFmt, b.policy.AllowedFormats) {
			b.recordRejected(derivedID, relPath, "nested_archive", written, depth+1, "unsupported nested format: "+nestedFmt, now, emit)
			return nil
		}
		if _, seen := b.seenHashes[entrySHA]; seen {
			b.entries = append(b.entries, ManifestEntry{
				ParentArtifactID:  derivedID,
				DerivedArtifactID: DeterministicDerivedID(derivedID, relPath, entrySHA),
				GuestRelativePath: relPath,
				EntryType:         "nested_archive",
				ActualSize:        written,
				SHA256:            entrySHA,
				Status:            EntrySkipped,
				RejectionReason:   "duplicate nested archive hash (cycle guard)",
				NestedDepth:       depth + 1,
				IsNestedArchive:   true,
				NestedFormat:      nestedFmt,
				Timestamp:         now(),
				ParserVersion:     ParserVersion,
				PolicyVersion:     PolicyVersion,
			})
			return nil
		}
		if depth+1 > b.policy.MaxNestedDepth || b.nestedCount > b.policy.MaxNestedArchives {
			b.limitViolated = fmt.Sprintf("nested archive limit exceeded (depth=%d/%d count=%d/%d)", depth+1, b.policy.MaxNestedDepth, b.nestedCount, b.policy.MaxNestedArchives)
			emit("resource_limit_reached", b.limitViolated)
			b.recordRejected(derivedID, relPath, "nested_archive", written, depth+1, b.limitViolated, now, emit)
			return ErrResourceLimit
		}
		b.seenHashes[entrySHA] = struct{}{}
		nestedDest := filepath.Join(destDir, "_nested", derivedID)
		if mkErr := os.MkdirAll(nestedDest, 0o750); mkErr != nil {
			return mkErr
		}
		return b.processArchive(ctx, targetPath, nestedDest, derivedID, nestedFmt, depth+1, now, emit)
	}
	return nil
}

func (b *extractionBudget) recordRejected(
	parentID, rawPath, entryType string,
	declared int64,
	depth int,
	reason string,
	now func() time.Time,
	emit func(string, string),
) {
	safeName := SanitizeLogField(rawPath)
	emit("entry_rejected", "reason="+reason)
	b.entries = append(b.entries, ManifestEntry{
		ParentArtifactID:  parentID,
		DerivedArtifactID: DeterministicDerivedID(parentID, safeName, reason),
		GuestRelativePath: safeName,
		EntryType:         entryType,
		DeclaredSize:      declared,
		ActualSize:        0,
		Status:            EntryRejected,
		RejectionReason:   reason,
		NestedDepth:       depth,
		Timestamp:         now(),
		ParserVersion:     ParserVersion,
		PolicyVersion:     PolicyVersion,
	})
}

// SafeRelPath canonicalizes and validates a guest-relative archive entry path.
func SafeRelPath(raw string, maxDepth int) (string, error) {
	if raw == "" || strings.ContainsRune(raw, 0) {
		return "", errors.New("empty or NUL-containing entry path")
	}
	slash := strings.ReplaceAll(raw, "\\", "/")
	if strings.HasPrefix(slash, "/") {
		return "", errors.New("absolute entry path rejected")
	}
	if len(slash) >= 2 && slash[1] == ':' {
		return "", errors.New("drive-prefixed entry path rejected")
	}
	for _, seg := range strings.Split(slash, "/") {
		if seg == ".." {
			return "", errors.New("path traversal ('..') rejected")
		}
	}
	cleaned := path.Clean(slash)
	if cleaned == "." || cleaned == "" || strings.HasPrefix(cleaned, "/") || strings.HasPrefix(cleaned, "..") {
		return "", errors.New("normalized path escapes workspace")
	}
	segs := strings.Split(cleaned, "/")
	if maxDepth > 0 && len(segs) > maxDepth {
		return "", fmt.Errorf("directory depth %d exceeds max_directory_depth %d", len(segs), maxDepth)
	}
	return cleaned, nil
}

func prepareSafeTargetPath(rootDir, relPath string) (string, error) {
	segs := strings.Split(relPath, "/")
	cur := filepath.Clean(rootDir)
	for i := 0; i < len(segs)-1; i++ {
		cur = filepath.Join(cur, segs[i])
		info, err := os.Lstat(cur)
		if err == nil {
			if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
				return "", errors.New("workspace parent component is a symlink or non-directory")
			}
			continue
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		if mkErr := os.Mkdir(cur, 0o750); mkErr != nil {
			return "", mkErr
		}
	}
	target := filepath.Join(cur, segs[len(segs)-1])
	if info, err := os.Lstat(target); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return "", errors.New("target path is an existing symlink")
		}
		return "", errors.New("target path already exists")
	}
	return target, nil
}

func hashRegularFile(p string, maxBytes int64) (string, int64, error) {
	info, err := os.Lstat(p)
	if err != nil {
		return "", 0, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return "", 0, errors.New("artifact must be a regular non-symlink file")
	}
	if maxBytes > 0 && info.Size() > maxBytes {
		return "", 0, fmt.Errorf("compressed archive size %d exceeds max_compressed_bytes %d", info.Size(), maxBytes)
	}
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func detectFileFormat(p string) (string, error) {
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()
	var hdr [512]byte
	n, err := io.ReadFull(f, hdr[:])
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return "", err
	}
	return DetectArchiveMagic(hdr[:n]), nil
}

// DetectArchiveMagic identifies archive format strictly by content signature.
func DetectArchiveMagic(hdr []byte) string {
	switch {
	case len(hdr) >= 4 && (bytes.Equal(hdr[:4], []byte{'P', 'K', 0x03, 0x04}) || bytes.Equal(hdr[:4], []byte{'P', 'K', 0x05, 0x06})):
		return "zip"
	case len(hdr) >= 3 && bytes.Equal(hdr[:3], []byte{0x1f, 0x8b, 0x08}):
		return "gzip"
	case len(hdr) >= 262 && bytes.Equal(hdr[257:262], []byte("ustar")):
		return "tar"
	default:
		return ""
	}
}
