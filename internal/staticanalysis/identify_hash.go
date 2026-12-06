package staticanalysis

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf8"
)

// IdentifyAndHash streams a read-only artifact once to compute SHA-256 (canonical),
// SHA-1/MD5 (compatibility only), and content-based format identification.
func IdentifyAndHash(ctx context.Context, path string, expectedSHA256 string, maxBytes int64) (HashSet, FileIdentity, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return HashSet{}, FileIdentity{}, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return HashSet{}, FileIdentity{}, errors.New("artifact must be a regular non-symlink file")
	}
	if maxBytes > 0 && info.Size() > maxBytes {
		return HashSet{}, FileIdentity{}, fmt.Errorf("artifact size %d exceeds max_artifact_bytes %d", info.Size(), maxBytes)
	}

	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return HashSet{}, FileIdentity{}, err
	}
	defer f.Close()

	h256 := sha256.New()
	h1 := sha1.New()
	hmd5 := md5.New()
	mw := io.MultiWriter(h256, h1, hmd5)

	var header [512]byte
	var hdrLen int
	buf := make([]byte, 32*1024)
	var total int64

	for {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return HashSet{}, FileIdentity{}, ctxErr
		}
		n, rErr := f.Read(buf)
		if n > 0 {
			if hdrLen < len(header) {
				cp := copy(header[hdrLen:], buf[:n])
				hdrLen += cp
			}
			total += int64(n)
			if maxBytes > 0 && total > maxBytes {
				return HashSet{}, FileIdentity{}, fmt.Errorf("artifact exceeds max_artifact_bytes %d", maxBytes)
			}
			_, _ = mw.Write(buf[:n])
		}
		if errors.Is(rErr, io.EOF) {
			break
		}
		if rErr != nil {
			return HashSet{}, FileIdentity{}, rErr
		}
	}

	sha256Hex := hex.EncodeToString(h256.Sum(nil))
	hashes := HashSet{
		SHA256:         sha256Hex,
		SHA1:           hex.EncodeToString(h1.Sum(nil)),
		MD5:            hex.EncodeToString(hmd5.Sum(nil)),
		ExpectedSHA256: strings.ToLower(strings.TrimSpace(expectedSHA256)),
	}
	if hashes.ExpectedSHA256 != "" && hashes.ExpectedSHA256 != sha256Hex {
		hashes.InconsistentWithExpect = true
	}

	ext := strings.ToLower(filepath.Ext(path))
	id := detectContentIdentity(header[:hdrLen], ext, total)
	return hashes, id, nil
}

func detectContentIdentity(hdr []byte, ext string, size int64) FileIdentity {
	id := FileIdentity{
		Extension:       ext,
		SizeBytes:       size,
		AnalyzerVersion: AnalyzerVersion,
		DetectionMethod: "magic_bytes_512",
	}

	switch {
	case len(hdr) >= 4 && bytes.Equal(hdr[:4], []byte{0x7f, 'E', 'L', 'F'}):
		id.DetectedFormat = "elf"
		id.MIMEType = "application/x-elf"
		id.Confidence = ConfidenceHigh
	case len(hdr) >= 2 && hdr[0] == 'M' && hdr[1] == 'Z':
		id.DetectedFormat = "pe"
		id.MIMEType = "application/vnd.microsoft.portable-executable"
		id.Confidence = ConfidenceHigh
	case len(hdr) >= 4 && (bytes.Equal(hdr[:4], []byte{'P', 'K', 0x03, 0x04}) || bytes.Equal(hdr[:4], []byte{'P', 'K', 0x05, 0x06})):
		id.DetectedFormat = "zip"
		id.MIMEType = "application/zip"
		id.Confidence = ConfidenceHigh
	case len(hdr) >= 3 && bytes.Equal(hdr[:3], []byte{0x1f, 0x8b, 0x08}):
		id.DetectedFormat = "gzip"
		id.MIMEType = "application/gzip"
		id.Confidence = ConfidenceHigh
	case len(hdr) >= 262 && bytes.Equal(hdr[257:262], []byte("ustar")):
		id.DetectedFormat = "tar"
		id.MIMEType = "application/x-tar"
		id.Confidence = ConfidenceHigh
	case len(hdr) >= 5 && bytes.Equal(hdr[:5], []byte("%PDF-")):
		id.DetectedFormat = "pdf"
		id.MIMEType = "application/pdf"
		id.Confidence = ConfidenceHigh
	case len(hdr) >= 2 && bytes.Equal(hdr[:2], []byte("#!")):
		id.DetectedFormat = "script"
		id.MIMEType = "text/x-script"
		id.Confidence = ConfidenceMedium
	case len(hdr) > 0 && utf8.Valid(hdr) && !bytes.ContainsRune(hdr, 0):
		id.DetectedFormat = "text"
		id.MIMEType = "text/plain"
		id.Confidence = ConfidenceLow
	default:
		id.DetectedFormat = "unknown_binary"
		id.MIMEType = "application/octet-stream"
		id.Confidence = ConfidenceLow
	}

	if ext != "" && hasExtensionConflict(id.DetectedFormat, ext) {
		id.ExtensionConflict = true
	}
	return id
}

func hasExtensionConflict(detected, ext string) bool {
	switch ext {
	case ".exe", ".dll", ".sys":
		return detected != "pe"
	case ".elf", ".so":
		return detected != "elf"
	case ".zip":
		return detected != "zip"
	case ".gz":
		return detected != "gzip"
	case ".tar":
		return detected != "tar"
	case ".pdf":
		return detected != "pdf"
	case ".txt", ".json", ".xml":
		return detected == "pe" || detected == "elf"
	default:
		return false
	}
}
