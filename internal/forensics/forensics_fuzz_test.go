package forensics

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func FuzzInspectPCAP(f *testing.F) {
	f.Add([]byte{0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0})
	f.Add([]byte{0x0a, 0x0d, 0x0d, 0x0a, 28, 0, 0, 0, 0x4d, 0x3c, 0x2b, 0x1a})
	f.Fuzz(func(t *testing.T, data []byte) {
		p := filepath.Join(t.TempDir(), "fuzz.pcap")
		if err := os.WriteFile(p, data, 0o640); err != nil {
			return
		}
		_, _ = InspectPCAP(context.Background(), p)
	})
}

func FuzzParseBinaryEVTX(f *testing.F) {
	f.Add([]byte("ElfFile\x00"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_ = parseBinaryEVTX(data)
	})
}
