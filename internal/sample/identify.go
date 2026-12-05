package sample

import (
	"bytes"
	"encoding/hex"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Identification summarizes safe magic-byte file identification results.
// It never relies on file extensions or untrusted MIME claims.
type Identification struct {
	DetectedType       string `json:"detected_type"`
	DetectedMIME       string `json:"detected_mime"`
	HeaderHex          string `json:"header_hex,omitempty"`
	IsExecutableFormat bool   `json:"is_executable_format"`
}

// IdentifyHeader inspects up to the first 512 bytes of a sample to determine
// its probable format without executing or interpreting it.
func IdentifyHeader(header []byte) Identification {
	if len(header) == 0 {
		return Identification{
			DetectedType: "empty",
			DetectedMIME: "inode/x-empty",
		}
	}

	prefixLen := len(header)
	if prefixLen > 16 {
		prefixLen = 16
	}
	headerHex := hex.EncodeToString(header[:prefixLen])

	switch {
	case len(header) >= 4 && bytes.Equal(header[:4], []byte{0x7f, 'E', 'L', 'F'}):
		return Identification{
			DetectedType:       "elf",
			DetectedMIME:       "application/x-executable",
			HeaderHex:          headerHex,
			IsExecutableFormat: true,
		}
	case len(header) >= 2 && header[0] == 'M' && header[1] == 'Z':
		return Identification{
			DetectedType:       "pe",
			DetectedMIME:       "application/vnd.microsoft.portable-executable",
			HeaderHex:          headerHex,
			IsExecutableFormat: true,
		}
	case isMachOMagic(header):
		return Identification{
			DetectedType:       "macho",
			DetectedMIME:       "application/x-mach-binary",
			HeaderHex:          headerHex,
			IsExecutableFormat: true,
		}
	case len(header) >= 5 && bytes.Equal(header[:5], []byte("%PDF-")):
		return Identification{
			DetectedType: "pdf",
			DetectedMIME: "application/pdf",
			HeaderHex:    headerHex,
		}
	case len(header) >= 4 && (bytes.Equal(header[:4], []byte{'P', 'K', 0x03, 0x04}) || bytes.Equal(header[:4], []byte{'P', 'K', 0x05, 0x06})):
		return Identification{
			DetectedType: "zip",
			DetectedMIME: "application/zip",
			HeaderHex:    headerHex,
		}
	case len(header) >= 3 && bytes.Equal(header[:3], []byte{0x1f, 0x8b, 0x08}):
		return Identification{
			DetectedType: "gzip",
			DetectedMIME: "application/gzip",
			HeaderHex:    headerHex,
		}
	case len(header) >= 262 && bytes.Equal(header[257:262], []byte("ustar")):
		return Identification{
			DetectedType: "tar",
			DetectedMIME: "application/x-tar",
			HeaderHex:    headerHex,
		}
	case len(header) >= 2 && bytes.Equal(header[:2], []byte("#!")):
		return Identification{
			DetectedType:       "script",
			DetectedMIME:       "text/x-shellscript",
			HeaderHex:          headerHex,
			IsExecutableFormat: true,
		}
	case isPrintableUTF8(header):
		return Identification{
			DetectedType: "text",
			DetectedMIME: "text/plain",
			HeaderHex:    headerHex,
		}
	default:
		return Identification{
			DetectedType: "unknown",
			DetectedMIME: "application/octet-stream",
			HeaderHex:    headerHex,
		}
	}
}

func isMachOMagic(h []byte) bool {
	if len(h) < 4 {
		return false
	}
	magics := [][]byte{
		{0xfe, 0xed, 0xfa, 0xce},
		{0xfe, 0xed, 0xfa, 0xcf},
		{0xce, 0xfa, 0xed, 0xfe},
		{0xcf, 0xfa, 0xed, 0xfe},
	}
	for _, m := range magics {
		if bytes.Equal(h[:4], m) {
			return true
		}
	}
	return false
}

func isPrintableUTF8(b []byte) bool {
	if bytes.IndexByte(b, 0) >= 0 || !utf8.Valid(b) {
		return false
	}
	for _, r := range string(b) {
		if r == '\n' || r == '\r' || r == '\t' {
			continue
		}
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// SanitizeFilename produces a safe, display-only basename with path separators,
// traversal sequences, and control characters stripped.
func SanitizeFilename(raw string) string {
	normalized := strings.ReplaceAll(raw, "\\", "/")
	base := filepath.Base(normalized)
	if base == "." || base == ".." || base == "/" || base == "" {
		return "unnamed_sample"
	}

	var b strings.Builder
	b.Grow(len(base))
	for _, r := range base {
		if r < 0x20 || r == 0x7f {
			continue
		}
		switch r {
		case '/', '\\', ':':
			b.WriteByte('_')
		default:
			b.WriteRune(r)
		}
	}

	cleaned := strings.TrimSpace(b.String())
	if cleaned == "" || cleaned == "." || cleaned == ".." {
		return "unnamed_sample"
	}
	if len(cleaned) > 255 {
		cleaned = cleaned[:255]
	}
	return cleaned
}
