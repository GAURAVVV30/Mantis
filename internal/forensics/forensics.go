package forensics

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"debug/pe"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const maxForensicReadBytes = 64 << 20

// ArchiveMetadata summarizes ZIP/TAR/GZIP contents safely without extracting to disk.
type ArchiveMetadata struct {
	Format     string   `json:"format"`
	EntryCount int      `json:"entry_count"`
	Entries    []string `json:"entries"`
	TotalBytes int64    `json:"total_uncompressed_bytes"`
}

// InspectArchiveMetadata inspects ZIP or TAR/GZIP archive headers safely without host extraction.
func InspectArchiveMetadata(ctx context.Context, path string) (*ArchiveMetadata, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > maxForensicReadBytes {
		return nil, errors.New("invalid or oversized archive")
	}

	var magic [4]byte
	_, _ = f.ReadAt(magic[:], 0)
	if magic[0] == 'P' && magic[1] == 'K' {
		zr, err := zip.NewReader(f, st.Size())
		if err != nil {
			return nil, err
		}
		meta := &ArchiveMetadata{Format: "zip", EntryCount: len(zr.File)}
		for i, zf := range zr.File {
			if i >= 256 {
				break
			}
			meta.Entries = append(meta.Entries, zf.Name)
			meta.TotalBytes += int64(zf.UncompressedSize64)
		}
		return meta, nil
	}
	if magic[0] == 0x1f && magic[1] == 0x8b {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return nil, err
		}
		gz, err := gzip.NewReader(io.LimitReader(f, maxForensicReadBytes))
		if err != nil {
			return nil, err
		}
		defer gz.Close()
		tr := tar.NewReader(io.LimitReader(gz, maxForensicReadBytes))
		meta := &ArchiveMetadata{Format: "tar.gz"}
		for meta.EntryCount < 256 {
			hdr, err := tr.Next()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				break
			}
			meta.EntryCount++
			meta.Entries = append(meta.Entries, hdr.Name)
			meta.TotalBytes += hdr.Size
		}
		return meta, nil
	}
	return nil, errors.New("unsupported archive format for metadata inspection")
}

// PECertificateInfo describes PE Authenticode security directory presence.
type PECertificateInfo struct {
	HasCertificateTable bool   `json:"has_certificate_table"`
	SecurityDirRVA      uint32 `json:"security_dir_rva,omitempty"`
	SecurityDirSize     uint32 `json:"security_dir_size,omitempty"`
	Note                string `json:"note"`
}

// InspectPECertificate checks the PE Security DataDirectory without trusting or verifying root CAs.
func InspectPECertificate(ctx context.Context, path string) (*PECertificateInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	pf, err := pe.NewFile(f)
	if err != nil {
		return nil, err
	}
	defer pf.Close()

	info := &PECertificateInfo{Note: "Presence of Authenticode table does not prove cryptographic trust."}
	switch oh := pf.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		if len(oh.DataDirectory) > 4 && oh.DataDirectory[4].Size > 0 {
			info.HasCertificateTable = true
			info.SecurityDirRVA = oh.DataDirectory[4].VirtualAddress
			info.SecurityDirSize = oh.DataDirectory[4].Size
		}
	case *pe.OptionalHeader64:
		if len(oh.DataDirectory) > 4 && oh.DataDirectory[4].Size > 0 {
			info.HasCertificateTable = true
			info.SecurityDirRVA = oh.DataDirectory[4].VirtualAddress
			info.SecurityDirSize = oh.DataDirectory[4].Size
		}
	}
	return info, nil
}

// PCAPSummary summarizes classic PCAP packet headers and observed IPv4 endpoints safely in pure Go.
type PCAPSummary struct {
	Format      string   `json:"format"`
	PacketCount int      `json:"packet_count"`
	Endpoints   []string `json:"endpoints,omitempty"`
	TotalBytes  int64    `json:"total_captured_bytes"`
}

// InspectPCAP parses classic libpcap (0xa1b2c3d4/0xd4c3b2a1) AND PCAP-NG (0x0a0d0d0a) safely in pure Go.
func InspectPCAP(ctx context.Context, path string) (*PCAPSummary, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var magicBuf [4]byte
	if _, err := io.ReadFull(f, magicBuf[:]); err != nil {
		return nil, err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	if binary.LittleEndian.Uint32(magicBuf[:]) == 0x0a0d0d0a {
		return inspectPCAPNG(ctx, f)
	}

	var gh [24]byte
	if _, err := io.ReadFull(f, gh[:]); err != nil {
		return nil, err
	}
	var order binary.ByteOrder
	magic := binary.LittleEndian.Uint32(gh[0:4])
	switch magic {
	case 0xa1b2c3d4:
		order = binary.LittleEndian
	case 0xd4c3b2a1:
		order = binary.BigEndian
	default:
		return nil, fmt.Errorf("unsupported capture magic 0x%x", magic)
	}
	sum := &PCAPSummary{Format: "pcap"}
	epSet := map[string]bool{}
	var ph [16]byte
	for sum.PacketCount < 10000 {
		if ctx.Err() != nil {
			return sum, ctx.Err()
		}
		if _, err := io.ReadFull(f, ph[:]); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				break
			}
			return sum, err
		}
		inclLen := order.Uint32(ph[8:12])
		if inclLen > 65535 {
			return sum, errors.New("corrupt pcap packet length > 65535")
		}
		pkt := make([]byte, inclLen)
		if _, err := io.ReadFull(f, pkt); err != nil {
			break
		}
		sum.PacketCount++
		sum.TotalBytes += int64(inclLen)
		extractIPv4Endpoints(pkt, epSet, sum)
	}
	return sum, nil
}

func inspectPCAPNG(ctx context.Context, f *os.File) (*PCAPSummary, error) {
	sum := &PCAPSummary{Format: "pcapng"}
	epSet := map[string]bool{}
	var order binary.ByteOrder = binary.LittleEndian
	blocks := 0
	for blocks < 10000 {
		if ctx.Err() != nil {
			return sum, ctx.Err()
		}
		var hdr [8]byte
		if _, err := io.ReadFull(f, hdr[:]); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				break
			}
			return sum, err
		}
		// Peek SHB BOM on first block to set byte order
		blockType := binary.LittleEndian.Uint32(hdr[0:4])
		if blockType == 0x0a0d0d0a {
			var shbBody [20]byte
			if _, err := io.ReadFull(f, shbBody[:4]); err != nil {
				return sum, errors.New("truncated pcapng SHB")
			}
			// Wait: in SHB, bytes 4..7 are total_len, bytes 8..11 are BOM
			// Re-read BOM at bytes 8..11 by reading remaining block
			bom := binary.LittleEndian.Uint32(shbBody[:4])
			if bom == 0x4d3c2b1a {
				order = binary.BigEndian
			} else if bom != 0x1a2b3c4d {
				return sum, errors.New("invalid pcapng SHB byte-order magic")
			}
			bLen := order.Uint32(hdr[4:8])
			if bLen < 28 || bLen > 1<<20 || bLen%4 != 0 {
				return sum, errors.New("invalid pcapng SHB length")
			}
			rem := make([]byte, bLen-12)
			if _, err := io.ReadFull(f, rem); err != nil {
				return sum, errors.New("truncated pcapng SHB")
			}
			trail := order.Uint32(rem[len(rem)-4:])
			if trail != bLen {
				return sum, errors.New("pcapng SHB trailing length mismatch")
			}
			blocks++
			continue
		}

		blockType = order.Uint32(hdr[0:4])
		bLen := order.Uint32(hdr[4:8])
		if bLen < 12 || bLen > 1<<20 || bLen%4 != 0 {
			return sum, fmt.Errorf("invalid pcapng block length %d", bLen)
		}
		body := make([]byte, bLen-8)
		if _, err := io.ReadFull(f, body); err != nil {
			return sum, errors.New("truncated pcapng block")
		}
		trail := order.Uint32(body[len(body)-4:])
		if trail != bLen {
			return sum, errors.New("pcapng trailing block length mismatch")
		}
		blocks++

		switch blockType {
		case 0x00000006: // Enhanced Packet Block (EPB): iface(4)+tsH(4)+tsL(4)+capLen(4)+origLen(4)+pkt...
			if len(body) >= 24 {
				capLen := order.Uint32(body[12:16])
				if int(capLen) <= len(body)-24 {
					pkt := body[20 : 20+capLen]
					sum.PacketCount++
					sum.TotalBytes += int64(capLen)
					extractIPv4Endpoints(pkt, epSet, sum)
				}
			}
		case 0x00000003: // Simple Packet Block (SPB): origLen(4)+pkt...
			if len(body) >= 8 {
				pkt := body[4 : len(body)-4]
				sum.PacketCount++
				sum.TotalBytes += int64(len(pkt))
				extractIPv4Endpoints(pkt, epSet, sum)
			}
		}
	}
	return sum, nil
}

func extractIPv4Endpoints(pkt []byte, epSet map[string]bool, sum *PCAPSummary) {
	if len(pkt) >= 34 && pkt[12] == 0x08 && pkt[13] == 0x00 {
		src := fmt.Sprintf("%d.%d.%d.%d", pkt[26], pkt[27], pkt[28], pkt[29])
		dst := fmt.Sprintf("%d.%d.%d.%d", pkt[30], pkt[31], pkt[32], pkt[33])
		if !epSet[src] && len(epSet) < 128 {
			epSet[src] = true
			sum.Endpoints = append(sum.Endpoints, src)
		}
		if !epSet[dst] && len(epSet) < 128 {
			epSet[dst] = true
			sum.Endpoints = append(sum.Endpoints, dst)
		}
	}
}

// EventLogSummary summarizes exported JSON/JSONL event logs or identifies binary EVTX headers.
type EventLogSummary struct {
	Format     string   `json:"format"`
	EventCount int      `json:"event_count"`
	EventIDs   []string `json:"event_ids,omitempty"`
	Limitation string   `json:"limitation,omitempty"`
}

// InspectEventLogs inspects exported JSON/JSONL event logs or binary EVTX headers.
func InspectEventLogs(ctx context.Context, path string) (*EventLogSummary, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 8<<20))
	if err != nil {
		return nil, err
	}
	if len(data) >= 8 && string(data[:8]) == "ElfFile\x00" {
		return parseBinaryEVTX(data), nil
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	sum := &EventLogSummary{Format: "jsonl"}
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		var m map[string]any
		if json.Unmarshal([]byte(l), &m) == nil {
			sum.EventCount++
			if id, ok := m["event_id"]; ok && len(sum.EventIDs) < 64 {
				sum.EventIDs = append(sum.EventIDs, fmt.Sprintf("%v", id))
			}
		}
	}
	if sum.EventCount == 0 {
		return nil, errors.New("no valid JSONL event records found")
	}
	return sum, nil
}

// PersistenceFinding summarizes persistence indicators inside exported config/autorun artifacts.
type PersistenceSummary struct {
	Artifact   string   `json:"artifact"`
	Indicators []string `json:"indicators,omitempty"`
}

// InspectPersistence scans exported text/systemd/cron/registry-export artifacts for persistence keys.
func InspectPersistence(ctx context.Context, path string) (*PersistenceSummary, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 4<<20))
	if err != nil {
		return nil, err
	}
	low := strings.ToLower(string(data))
	keys := []string{"currentversion\\run", "execstart=", "ld_preload", "@reboot", "schtasks", "systemctl enable"}
	sum := &PersistenceSummary{Artifact: filepath.Base(path)}
	for _, k := range keys {
		if strings.Contains(low, k) {
			sum.Indicators = append(sum.Indicators, k)
		}
	}
	return sum, nil
}

// MemoryDumpSummary summarizes memory image headers safely without executing Volatility.
type MemoryDumpSummary struct {
	Format     string `json:"format"`
	SizeBytes  int64  `json:"size_bytes"`
	Limitation string `json:"limitation"`
}

// InspectMemoryDump inspects memory dump headers (ELF core / LiME) with explicit Volatility3 note.
func InspectMemoryDump(ctx context.Context, path string) (*MemoryDumpSummary, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	var hdr [4]byte
	_, _ = f.ReadAt(hdr[:], 0)
	format := "raw_memory_dump"
	if hdr[0] == 0x7f && hdr[1] == 'E' && hdr[2] == 'L' && hdr[3] == 'F' {
		format = "elf_core_dump"
	} else if binary.LittleEndian.Uint32(hdr[:]) == 0x4c694d45 { // EMiL
		format = "lime_memory_dump"
	}
	volFound := false
	if _, vErr := exec.LookPath("vol"); vErr == nil {
		volFound = true
	} else if _, vErr := exec.LookPath("vol3"); vErr == nil {
		volFound = true
	}
	lim := "Full process/VAD/kernel-pool reconstruction requires Volatility 3 (not installed on host)."
	if volFound {
		lim = "Volatility 3 binary detected on host; header inspection complete."
	}
	return &MemoryDumpSummary{
		Format:     format,
		SizeBytes:  st.Size(),
		Limitation: lim,
	}, nil
}

func parseBinaryEVTX(data []byte) *EventLogSummary {
	sum := &EventLogSummary{
		Format:     "evtx",
		Limitation: "Bounded binary EVTX chunk/record header extraction; full BinXML template rendering requires libevtx.",
	}
	const chunkSize = 65536
	const fileHeaderSize = 4096
	for off := fileHeaderSize; off+512 <= len(data); off += chunkSize {
		chunk := data[off:]
		if len(chunk) > chunkSize {
			chunk = chunk[:chunkSize]
		}
		if string(chunk[:8]) != "ElfChnk\x00" {
			continue
		}
		pos := 512
		for pos+24 < len(chunk) {
			sig := binary.LittleEndian.Uint32(chunk[pos : pos+4])
			if sig != 0x00002a2a {
				break
			}
			recSize := int(binary.LittleEndian.Uint32(chunk[pos+4 : pos+8]))
			if recSize < 28 || pos+recSize > len(chunk) {
				break
			}
			recID := binary.LittleEndian.Uint64(chunk[pos+8 : pos+16])
			ft := binary.LittleEndian.Uint64(chunk[pos+16 : pos+24])
			_ = windowsFileTime(ft)
			sum.EventCount++
			if len(sum.EventIDs) < 64 {
				sum.EventIDs = append(sum.EventIDs, fmt.Sprintf("rec-%d@0x%x", recID, off+pos))
			}
			pos += recSize
		}
	}
	return sum
}

func windowsFileTime(ft uint64) time.Time {
	const epochDiff = 116444736000000000
	if ft < epochDiff {
		return time.Time{}
	}
	return time.Unix(0, int64(ft-epochDiff)*100).UTC()
}
