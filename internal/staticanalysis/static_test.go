package staticanalysis

import (
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/config"
)

// buildSyntheticPE64 constructs a minimal valid PE32+ binary with one W+X section and an appended overlay.
func buildSyntheticPE64(withOverlay bool) []byte {
	buf := make([]byte, 1024)
	// DOS Header
	buf[0] = 'M'
	buf[1] = 'Z'
	binary.LittleEndian.PutUint32(buf[0x3c:0x40], 0x80) // e_lfanew

	// PE Signature
	copy(buf[0x80:0x84], []byte{'P', 'E', 0, 0})
	// COFF FileHeader (20 bytes at 0x84)
	binary.LittleEndian.PutUint16(buf[0x84:0x86], 0x8664) // AMD64
	binary.LittleEndian.PutUint16(buf[0x86:0x88], 1)      // NumberOfSections = 1
	binary.LittleEndian.PutUint32(buf[0x88:0x8c], 0x65000000)
	binary.LittleEndian.PutUint16(buf[0x94:0x96], 0xf0)   // SizeOfOptionalHeader = 240
	binary.LittleEndian.PutUint16(buf[0x96:0x98], 0x0022) // Characteristics

	// OptionalHeader64 (at 0x98)
	binary.LittleEndian.PutUint16(buf[0x98:0x9a], 0x20b)  // PE32+
	binary.LittleEndian.PutUint32(buf[0xa8:0xac], 0x1000) // AddressOfEntryPoint
	binary.LittleEndian.PutUint64(buf[0xb0:0xb8], 0x140000000)
	binary.LittleEndian.PutUint32(buf[0xd0:0xd4], 0x2000) // SizeOfImage
	binary.LittleEndian.PutUint32(buf[0xd4:0xd8], 0x200)  // SizeOfHeaders
	binary.LittleEndian.PutUint16(buf[0xdc:0xde], 3)      // Subsystem CUI
	binary.LittleEndian.PutUint32(buf[0x104:0x108], 16)   // NumberOfRvaAndSizes

	// SectionHeader ".text" (40 bytes at 0x188)
	copy(buf[0x188:0x190], ".text\x00\x00\x00")
	binary.LittleEndian.PutUint32(buf[0x190:0x194], 0x200)      // VirtualSize
	binary.LittleEndian.PutUint32(buf[0x194:0x198], 0x1000)     // VirtualAddress
	binary.LittleEndian.PutUint32(buf[0x198:0x19c], 0x200)      // SizeOfRawData
	binary.LittleEndian.PutUint32(buf[0x19c:0x1a0], 0x200)      // PointerToRawData
	binary.LittleEndian.PutUint32(buf[0x1ac:0x1b0], 0xe0000020) // WRITE | EXEC | CODE

	// Section payload at 0x200..0x400 with pseudo-random bytes for high entropy
	for i := 0; i < 0x200; i++ {
		buf[0x200+i] = byte((i*73 + 19) & 0xff)
	}
	if withOverlay {
		buf = append(buf, []byte("OVERLAY_PAYLOAD_PK\x03\x04")...)
	}
	return buf
}

// buildSyntheticELF64 constructs a minimal valid ELF64 binary with one W+X PT_LOAD segment.
func buildSyntheticELF64() []byte {
	buf := make([]byte, 256)
	copy(buf[0:4], []byte{0x7f, 'E', 'L', 'F'})
	buf[4] = 2                                    // ELFCLASS64
	buf[5] = 1                                    // ELFDATA2LSB
	buf[6] = 1                                    // EV_CURRENT
	binary.LittleEndian.PutUint16(buf[16:18], 2)  // ET_EXEC
	binary.LittleEndian.PutUint16(buf[18:20], 62) // EM_X86_64
	binary.LittleEndian.PutUint32(buf[20:24], 1)  // EV_CURRENT
	binary.LittleEndian.PutUint64(buf[24:32], 0x401000)
	binary.LittleEndian.PutUint64(buf[32:40], 64) // e_phoff
	binary.LittleEndian.PutUint16(buf[52:54], 64) // e_ehsize
	binary.LittleEndian.PutUint16(buf[54:56], 56) // e_phentsize
	binary.LittleEndian.PutUint16(buf[56:58], 1)  // e_phnum

	// Program header at offset 64: PT_LOAD with PF_R|PF_W|PF_X (7)
	binary.LittleEndian.PutUint32(buf[64:68], 1) // PT_LOAD
	binary.LittleEndian.PutUint32(buf[68:72], 7) // PF_R|PF_W|PF_X
	binary.LittleEndian.PutUint64(buf[72:80], 0)
	binary.LittleEndian.PutUint64(buf[80:88], 0x400000)
	binary.LittleEndian.PutUint64(buf[88:96], 0x400000)
	binary.LittleEndian.PutUint64(buf[96:104], 256)
	binary.LittleEndian.PutUint64(buf[104:112], 256)
	binary.LittleEndian.PutUint64(buf[112:120], 0x1000)
	return buf
}

func TestPEELFStringsEmbeddedAndSignatures(t *testing.T) {
	ctx := context.Background()
	cfg := config.Default().StaticAnalysis
	cfg.MaxStrings = 20
	pipe := NewPipeline(cfg)

	// 1. Valid synthetic PE32+ with W+X section, high entropy, and overlay
	pePath := filepath.Join(t.TempDir(), "sample.exe")
	_ = os.WriteFile(pePath, buildSyntheticPE64(true), 0o400)
	repPE, err := pipe.AnalyzeFile(ctx, AnalyzeRequest{
		CaseID: "CASE-1", JobID: "JOB-1", ArtifactID: "ART-PE", Path: pePath,
	})
	if err != nil {
		t.Fatalf("AnalyzeFile PE: %v", err)
	}
	if repPE.Status != "completed" || repPE.PE == nil || repPE.PE.Format != "PE32+" || repPE.PE.OverlaySize <= 0 {
		t.Fatalf("unexpected PE report: %+v", repPE)
	}
	if len(repPE.SignatureMatches) == 0 || len(repPE.Findings) < 2 {
		t.Fatalf("expected structural findings and signature match on PE, got findings=%d sigs=%d", len(repPE.Findings), len(repPE.SignatureMatches))
	}

	// 2. Valid synthetic ELF64 with W+X segment
	elfPath := filepath.Join(t.TempDir(), "evil.txt") // intentional extension conflict
	elfData := append(buildSyntheticELF64(), []byte("https://c2.stage19.test/gate\x00HKLM\\Software\\Run\x00")...)
	_ = os.WriteFile(elfPath, elfData, 0o400)
	repELF, err := pipe.AnalyzeFile(ctx, AnalyzeRequest{
		CaseID: "CASE-1", JobID: "JOB-1", ArtifactID: "ART-ELF", Path: elfPath, ExpectedSHA256: strings.Repeat("0", 64),
	})
	if err != nil {
		t.Fatalf("AnalyzeFile ELF: %v", err)
	}
	if !repELF.Identity.ExtensionConflict || !repELF.Hashes.InconsistentWithExpect {
		t.Fatalf("expected extension conflict and hash mismatch flags: id=%+v hashes=%+v", repELF.Identity, repELF.Hashes)
	}
	if repELF.ELF == nil || !repELF.ELF.HasWXSegment {
		t.Fatalf("expected ELF W+X segment detection, got %+v", repELF.ELF)
	}
	if repELF.Strings == nil || len(repELF.Strings.Indicators["urls"]) == 0 {
		t.Fatalf("expected URL extraction in strings: %+v", repELF.Strings)
	}

	// 3. Truncated PE does not panic or crash pipeline; returns partial status
	truncPath := filepath.Join(t.TempDir(), "trunc.exe")
	_ = os.WriteFile(truncPath, []byte{'M', 'Z', 0x90, 0x00, 0x03, 0x00}, 0o400)
	repTrunc, err := pipe.AnalyzeFile(ctx, AnalyzeRequest{
		CaseID: "CASE-1", JobID: "JOB-1", ArtifactID: "ART-TRUNC", Path: truncPath,
	})
	if err != nil || repTrunc.Status != "partial" {
		t.Fatalf("expected partial status on truncated PE, got status=%s err=%v", repTrunc.Status, err)
	}

	// 4. UTF-16LE string extraction & embedded signature detection
	var utf16Payload bytes.Buffer
	for _, r := range "http://utf16.example.test/bin" {
		utf16Payload.WriteByte(byte(r))
		utf16Payload.WriteByte(0)
	}
	utf16Payload.Write([]byte{0x00, 0x00, '%', 'P', 'D', 'F', '-', '1', '.', '7'})
	binPath := filepath.Join(t.TempDir(), "blob.bin")
	_ = os.WriteFile(binPath, utf16Payload.Bytes(), 0o400)
	repBin, err := pipe.AnalyzeFile(ctx, AnalyzeRequest{
		CaseID: "CASE-1", JobID: "JOB-1", ArtifactID: "ART-BIN", Path: binPath,
	})
	if err != nil || len(repBin.EmbeddedCandidates) == 0 || repBin.Strings == nil || len(repBin.Strings.Indicators["urls"]) == 0 {
		t.Fatalf("expected embedded PDF and UTF-16LE URL, got emb=%+v str=%+v err=%v", repBin.EmbeddedCandidates, repBin.Strings, err)
	}
}

func FuzzAnalyzePEAndELF(f *testing.F) {
	f.Add(buildSyntheticPE64(false))
	f.Add(buildSyntheticELF64())
	f.Add([]byte("MZ\x00\x00"))
	f.Add([]byte("\x7fELF"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) == 0 || len(data) > 65536 {
			return
		}
		p := filepath.Join(t.TempDir(), "fuzz.bin")
		if err := os.WriteFile(p, data, 0o400); err != nil {
			return
		}
		_, _, _ = AnalyzePE(context.Background(), p, int64(len(data)), "C", "J", "A", strings.Repeat("a", 64), time.Now().UTC())
		_, _, _ = AnalyzeELF(context.Background(), p, int64(len(data)), "C", "J", "A", strings.Repeat("a", 64), time.Now().UTC())
	})
}
