package intake

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/GAURAVVV30/Mantis/internal/config"
)

// ValidateArchiveFile performs bounded, metadata-only inspection of a staged archive file
// WITHOUT extracting, decompressing, or executing any entry payload on the host.
func ValidateArchiveFile(path string, size int64, cfg config.IntakeConfig) (*ArchiveValidationMetadata, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open archive for metadata validation: %w", err)
	}
	defer f.Close()

	var hdr [512]byte
	n, err := io.ReadFull(f, hdr[:])
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return nil, fmt.Errorf("read archive header: %w", err)
	}
	if n == 0 {
		return nil, fmt.Errorf("%w: empty archive", ErrInvalidArchive)
	}

	format := detectArchiveFormat(hdr[:n])
	if format == "" {
		return nil, fmt.Errorf("%w: unrecognized archive magic bytes", ErrUnsupportedArchive)
	}
	if !isFormatAllowed(format, cfg.AllowedFormats) {
		return nil, fmt.Errorf("%w: format %q is not in intake.allowed_formats", ErrUnsupportedArchive, format)
	}

	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}

	var meta *ArchiveValidationMetadata
	switch format {
	case "zip":
		meta, err = validateZIPMetadata(f, size, cfg)
	case "tar":
		meta, err = validateTARMetadata(f, size, cfg)
	case "gzip":
		meta, err = validateGzipMetadata(f, size, cfg)
	default:
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedArchive, format)
	}
	if err != nil {
		return nil, err
	}
	meta.Note = "Metadata-only host validation completed without decompression or extraction; actual decompression limits are enforced inside the guest."
	return meta, nil
}

func detectArchiveFormat(hdr []byte) string {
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

func isFormatAllowed(format string, allowed []string) bool {
	for _, a := range allowed {
		if strings.EqualFold(strings.TrimSpace(a), format) {
			return true
		}
	}
	return false
}

func validateZIPMetadata(f *os.File, size int64, cfg config.IntakeConfig) (*ArchiveValidationMetadata, error) {
	zr, err := zip.NewReader(f, size)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid zip central directory: %v", ErrInvalidArchive, err)
	}
	if len(zr.File) > cfg.MaxArchiveEntries {
		return nil, fmt.Errorf("%w: zip entry count %d exceeds max_archive_entries %d", ErrInvalidArchive, len(zr.File), cfg.MaxArchiveEntries)
	}

	meta := &ArchiveValidationMetadata{
		Format:     "zip",
		Valid:      true,
		EntryCount: len(zr.File),
	}

	var totalUncomp int64
	for _, entry := range zr.File {
		// Bit 0 of general purpose bit flag indicates encryption; never call entry.Open().
		if entry.Flags&0x1 != 0 {
			meta.Encrypted = true
		}
		if entry.UncompressedSize64 > uint64(cfg.MaxDeclaredUncompressedBytes) ||
			totalUncomp+int64(entry.UncompressedSize64) > cfg.MaxDeclaredUncompressedBytes {
			return nil, fmt.Errorf("%w: declared uncompressed size exceeds max_declared_uncompressed_bytes (%d)", ErrInvalidArchive, cfg.MaxDeclaredUncompressedBytes)
		}
		totalUncomp += int64(entry.UncompressedSize64)
		inspectDeclaredEntryName(entry.Name, meta)
	}
	meta.DeclaredUncompressedSize = totalUncomp

	if meta.Encrypted && !cfg.AllowEncrypted {
		return nil, ErrEncryptedArchive
	}
	return meta, nil
}

func validateTARMetadata(f *os.File, size int64, cfg config.IntakeConfig) (*ArchiveValidationMetadata, error) {
	meta := &ArchiveValidationMetadata{
		Format: "tar",
		Valid:  true,
	}

	var blk [512]byte
	var offset int64
	zeroBlocks := 0
	for offset+512 <= size {
		if _, err := io.ReadFull(f, blk[:]); err != nil {
			return nil, fmt.Errorf("%w: truncated tar header: %v", ErrInvalidArchive, err)
		}
		offset += 512

		if isAllZero(blk[:]) {
			zeroBlocks++
			if zeroBlocks >= 2 {
				break
			}
			continue
		}
		zeroBlocks = 0

		if !verifyTARHeaderChecksum(blk[:]) {
			return nil, fmt.Errorf("%w: invalid tar header checksum at offset %d", ErrInvalidArchive, offset-512)
		}

		meta.EntryCount++
		if meta.EntryCount > cfg.MaxArchiveEntries {
			return nil, fmt.Errorf("%w: tar entry count exceeds max_archive_entries %d", ErrInvalidArchive, cfg.MaxArchiveEntries)
		}

		name := strings.TrimRight(string(blk[:100]), "\x00 ")
		inspectDeclaredEntryName(name, meta)

		sizeStr := strings.TrimRight(string(blk[124:136]), "\x00 ")
		entrySize := int64(0)
		if sizeStr != "" {
			parsed, err := strconv.ParseInt(sizeStr, 8, 64)
			if err != nil || parsed < 0 {
				return nil, fmt.Errorf("%w: invalid tar entry size %q", ErrInvalidArchive, sizeStr)
			}
			entrySize = parsed
		}
		if entrySize > cfg.MaxDeclaredUncompressedBytes || meta.DeclaredUncompressedSize+entrySize > cfg.MaxDeclaredUncompressedBytes {
			return nil, fmt.Errorf("%w: tar declared size exceeds max_declared_uncompressed_bytes (%d)", ErrInvalidArchive, cfg.MaxDeclaredUncompressedBytes)
		}
		meta.DeclaredUncompressedSize += entrySize

		padded := (entrySize + 511) &^ 511
		if offset+padded > size {
			return nil, fmt.Errorf("%w: truncated tar entry payload", ErrInvalidArchive)
		}
		if padded > 0 {
			if _, err := f.Seek(padded, io.SeekCurrent); err != nil {
				return nil, err
			}
			offset += padded
		}
	}

	if meta.EntryCount == 0 {
		return nil, fmt.Errorf("%w: tar archive contains zero entries", ErrInvalidArchive)
	}
	return meta, nil
}

func validateGzipMetadata(f *os.File, size int64, cfg config.IntakeConfig) (*ArchiveValidationMetadata, error) {
	if size < 18 {
		return nil, fmt.Errorf("%w: gzip file too small (%d bytes)", ErrInvalidArchive, size)
	}
	var hdr [10]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		return nil, fmt.Errorf("%w: read gzip header: %v", ErrInvalidArchive, err)
	}
	if hdr[0] != 0x1f || hdr[1] != 0x8b || hdr[2] != 0x08 {
		return nil, fmt.Errorf("%w: invalid gzip header", ErrInvalidArchive)
	}

	flags := hdr[3]
	if flags&0x04 != 0 { // FEXTRA
		var xlen [2]byte
		if _, err := io.ReadFull(f, xlen[:]); err != nil {
			return nil, fmt.Errorf("%w: truncated gzip FEXTRA", ErrInvalidArchive)
		}
		n := int64(binary.LittleEndian.Uint16(xlen[:]))
		if _, err := f.Seek(n, io.SeekCurrent); err != nil {
			return nil, fmt.Errorf("%w: invalid gzip FEXTRA", ErrInvalidArchive)
		}
	}
	if flags&0x08 != 0 { // FNAME
		if err := skipNullTerminatedBounded(f, 1024); err != nil {
			return nil, fmt.Errorf("%w: invalid gzip FNAME: %v", ErrInvalidArchive, err)
		}
	}
	if flags&0x10 != 0 { // FCOMMENT
		if err := skipNullTerminatedBounded(f, 4096); err != nil {
			return nil, fmt.Errorf("%w: invalid gzip FCOMMENT: %v", ErrInvalidArchive, err)
		}
	}
	if flags&0x02 != 0 { // FHCRC
		if _, err := f.Seek(2, io.SeekCurrent); err != nil {
			return nil, fmt.Errorf("%w: truncated gzip FHCRC", ErrInvalidArchive)
		}
	}

	var trailer [8]byte
	if _, err := f.Seek(size-8, io.SeekStart); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(f, trailer[:]); err != nil {
		return nil, fmt.Errorf("%w: read gzip trailer: %v", ErrInvalidArchive, err)
	}
	isize := int64(binary.LittleEndian.Uint32(trailer[4:8]))
	if isize > cfg.MaxDeclaredUncompressedBytes {
		return nil, fmt.Errorf("%w: gzip declared ISIZE %d exceeds max_declared_uncompressed_bytes %d", ErrInvalidArchive, isize, cfg.MaxDeclaredUncompressedBytes)
	}

	return &ArchiveValidationMetadata{
		Format:                   "gzip",
		Valid:                    true,
		EntryCount:               1,
		DeclaredUncompressedSize: isize,
		Warnings:                 []string{"gzip ISIZE reflects modulo 2^32 uncompressed size only; full decompression limits are enforced inside guest."},
	}, nil
}

func skipNullTerminatedBounded(r io.Reader, max int) error {
	var b [1]byte
	for i := 0; i < max; i++ {
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return err
		}
		if b[0] == 0 {
			return nil
		}
	}
	return fmt.Errorf("header string exceeds %d bytes", max)
}

func verifyTARHeaderChecksum(blk []byte) bool {
	chkStr := strings.TrimRight(string(blk[148:156]), "\x00 ")
	want, err := strconv.ParseInt(chkStr, 8, 64)
	if err != nil {
		return false
	}
	var sum int64
	for i := 0; i < 512; i++ {
		if i >= 148 && i < 156 {
			sum += ' '
		} else {
			sum += int64(blk[i])
		}
	}
	return sum == want
}

func isAllZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

func inspectDeclaredEntryName(name string, meta *ArchiveValidationMetadata) {
	slash := filepath.ToSlash(name)
	if strings.HasPrefix(slash, "/") || strings.Contains(slash, "..") {
		if len(meta.TraversalIndicators) < 16 {
			meta.TraversalIndicators = append(meta.TraversalIndicators, name)
		}
	}
	lower := strings.ToLower(name)
	for _, ext := range []string{".zip", ".tar", ".gz", ".tgz", ".7z", ".rar"} {
		if strings.HasSuffix(lower, ext) {
			if len(meta.NestedArchiveIndicators) < 16 {
				meta.NestedArchiveIndicators = append(meta.NestedArchiveIndicators, name)
			}
			break
		}
	}
}
