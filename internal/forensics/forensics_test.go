package forensics

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func TestForensicParsers(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	// 1. Archive metadata
	var zbuf bytes.Buffer
	zw := zip.NewWriter(&zbuf)
	w, _ := zw.Create("readme.txt")
	_, _ = w.Write([]byte("hello"))
	_ = zw.Close()
	zpath := filepath.Join(dir, "sample.zip")
	_ = os.WriteFile(zpath, zbuf.Bytes(), 0o640)
	am, err := InspectArchiveMetadata(ctx, zpath)
	if err != nil || am.Format != "zip" || am.EntryCount != 1 {
		t.Fatalf("InspectArchiveMetadata: %+v err=%v", am, err)
	}

	// 2. Classic PCAP with 1 Ethernet+IPv4 packet
	var pbuf bytes.Buffer
	_ = binary.Write(&pbuf, binary.LittleEndian, uint32(0xa1b2c3d4))
	pbuf.Write(make([]byte, 20)) // rest of global header
	pkt := make([]byte, 34)
	pkt[12], pkt[13] = 0x08, 0x00
	pkt[26], pkt[27], pkt[28], pkt[29] = 10, 0, 0, 2
	pkt[30], pkt[31], pkt[32], pkt[33] = 192, 0, 2, 10
	_ = binary.Write(&pbuf, binary.LittleEndian, uint32(1700000000))
	_ = binary.Write(&pbuf, binary.LittleEndian, uint32(0))
	_ = binary.Write(&pbuf, binary.LittleEndian, uint32(len(pkt)))
	_ = binary.Write(&pbuf, binary.LittleEndian, uint32(len(pkt)))
	pbuf.Write(pkt)
	ppath := filepath.Join(dir, "cap.pcap")
	_ = os.WriteFile(ppath, pbuf.Bytes(), 0o640)
	ps, err := InspectPCAP(ctx, ppath)
	if err != nil || ps.PacketCount != 1 || len(ps.Endpoints) != 2 {
		t.Fatalf("InspectPCAP: %+v err=%v", ps, err)
	}

	// 3. JSONL event log & persistence & ELF memory header
	epath := filepath.Join(dir, "events.jsonl")
	_ = os.WriteFile(epath, []byte(`{"event_id":"4688","msg":"proc_create"}`+"\n"), 0o640)
	es, err := InspectEventLogs(ctx, epath)
	if err != nil || es.EventCount != 1 {
		t.Fatalf("InspectEventLogs: %+v err=%v", es, err)
	}

	persPath := filepath.Join(dir, "unit.service")
	_ = os.WriteFile(persPath, []byte("[Service]\nExecStart=/tmp/evil\n"), 0o640)
	pers, err := InspectPersistence(ctx, persPath)
	if err != nil || len(pers.Indicators) == 0 {
		t.Fatalf("InspectPersistence: %+v err=%v", pers, err)
	}

	memPath := filepath.Join(dir, "core.dmp")
	_ = os.WriteFile(memPath, []byte{0x7f, 'E', 'L', 'F', 0, 0, 0, 0}, 0o640)
	ms, err := InspectMemoryDump(ctx, memPath)
	if err != nil || ms.Format != "elf_core_dump" {
		t.Fatalf("InspectMemoryDump: %+v err=%v", ms, err)
	}

	// 4. PCAP-NG (SHB + EPB)
	var ng bytes.Buffer
	// SHB (28 bytes): type(4)+len(4)+bom(4)+maj(2)+min(2)+secLen(8)+trailLen(4)
	_ = binary.Write(&ng, binary.LittleEndian, uint32(0x0a0d0d0a))
	_ = binary.Write(&ng, binary.LittleEndian, uint32(28))
	_ = binary.Write(&ng, binary.LittleEndian, uint32(0x1a2b3c4d))
	ng.Write(make([]byte, 12))
	_ = binary.Write(&ng, binary.LittleEndian, uint32(28))
	// EPB (32 + 36 padded pkt = 68 bytes): hdr(8)+iface(4)+tsH(4)+tsL(4)+capLen(4)+origLen(4)+pkt(36)+trail(4)
	pkt36 := make([]byte, 36)
	pkt36[12], pkt36[13] = 0x08, 0x00
	pkt36[26], pkt36[27], pkt36[28], pkt36[29] = 10, 1, 2, 3
	pkt36[30], pkt36[31], pkt36[32], pkt36[33] = 198, 51, 100, 1
	_ = binary.Write(&ng, binary.LittleEndian, uint32(0x00000006))
	_ = binary.Write(&ng, binary.LittleEndian, uint32(68))
	_ = binary.Write(&ng, binary.LittleEndian, uint32(0))
	_ = binary.Write(&ng, binary.LittleEndian, uint32(0))
	_ = binary.Write(&ng, binary.LittleEndian, uint32(0))
	_ = binary.Write(&ng, binary.LittleEndian, uint32(len(pkt)))
	_ = binary.Write(&ng, binary.LittleEndian, uint32(len(pkt)))
	ng.Write(pkt36)
	_ = binary.Write(&ng, binary.LittleEndian, uint32(68))
	ngPath := filepath.Join(dir, "cap.pcapng")
	_ = os.WriteFile(ngPath, ng.Bytes(), 0o640)
	ngs, err := InspectPCAP(ctx, ngPath)
	if err != nil || ngs.Format != "pcapng" || ngs.PacketCount != 1 || len(ngs.Endpoints) != 2 {
		t.Fatalf("InspectPCAP pcapng: %+v err=%v", ngs, err)
	}

	// 5. Binary EVTX (4096 header + 65536 chunk with 1 record)
	evtx := make([]byte, 4096+65536)
	copy(evtx[:8], "ElfFile\x00")
	copy(evtx[4096:4096+8], "ElfChnk\x00")
	recOff := 4096 + 512
	binary.LittleEndian.PutUint32(evtx[recOff:recOff+4], 0x00002a2a)
	binary.LittleEndian.PutUint32(evtx[recOff+4:recOff+8], 32)
	binary.LittleEndian.PutUint64(evtx[recOff+8:recOff+16], 42)
	binary.LittleEndian.PutUint64(evtx[recOff+16:recOff+24], 133000000000000000)
	evtxPath := filepath.Join(dir, "sys.evtx")
	_ = os.WriteFile(evtxPath, evtx, 0o640)
	evtxSum, err := InspectEventLogs(ctx, evtxPath)
	if err != nil || evtxSum.Format != "evtx" || evtxSum.EventCount != 1 {
		t.Fatalf("InspectEventLogs binary evtx: %+v err=%v", evtxSum, err)
	}
}
