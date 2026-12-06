package datalake

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

var parquetMagic = []byte{'P', 'A', 'R', '1'}

const (
	parquetTypeInt64     int32 = 2
	parquetTypeByteArray int32 = 6

	parquetRepRequired int32 = 0
	parquetRepOptional int32 = 1

	parquetConvUTF8            int32 = 0
	parquetConvTimestampMicros int32 = 10

	parquetEncodingPLAIN int32 = 0
	parquetEncodingRLE   int32 = 3

	parquetCodecUncompressed int32 = 0
	parquetCodecGzip         int32 = 2

	parquetPageData int32 = 0
)

// ParquetWriteResult summarizes a published Parquet file.
type ParquetWriteResult struct {
	Path              string
	SHA256            string
	SizeBytes         int64
	RowCount          int64
	RowGroupCount     int
	SchemaVersion     string
	SchemaFingerprint string
	Compression       string
}

// WriteParquetFile atomically writes CanonicalEvents into a spec-compliant Apache Parquet file.
func WriteParquetFile(
	path string,
	events []CanonicalEvent,
	spec SchemaSpec,
	compression string,
	maxRowsPerGroup int,
) (ParquetWriteResult, error) {
	if maxRowsPerGroup <= 0 {
		maxRowsPerGroup = 1024
	}
	codec := parquetCodecGzip
	compName := strings.ToLower(strings.TrimSpace(compression))
	if compName == "uncompressed" {
		codec = parquetCodecUncompressed
	} else {
		compName = "gzip"
	}

	var out bytes.Buffer
	out.Write(parquetMagic)

	var rowGroups []parquetRowGroup
	for start := 0; start < len(events); start += maxRowsPerGroup {
		end := start + maxRowsPerGroup
		if end > len(events) {
			end = len(events)
		}
		batch := events[start:end]
		rg := parquetRowGroup{
			NumRows: int64(len(batch)),
		}
		var rgBytes int64
		for _, field := range spec.Fields {
			pageOffset := int64(out.Len())
			rawPayload := encodeColumnPayload(batch, field)
			compressedPayload, err := compressPayload(rawPayload, codec)
			if err != nil {
				return ParquetWriteResult{}, err
			}
			phBytes := encodeDataPageHeader(int32(len(rawPayload)), int32(len(compressedPayload)), int32(len(batch)))
			out.Write(phBytes)
			out.Write(compressedPayload)

			totalUncomp := int64(len(phBytes) + len(rawPayload))
			totalComp := int64(len(phBytes) + len(compressedPayload))
			rgBytes += totalUncomp

			pqType := parquetTypeByteArray
			if field.ParquetType == "INT64" {
				pqType = parquetTypeInt64
			}
			rg.Columns = append(rg.Columns, parquetColumnChunk{
				FileOffset: pageOffset,
				MetaData: parquetColumnMetaData{
					Type:                  pqType,
					Encodings:             []int32{parquetEncodingPLAIN, parquetEncodingRLE},
					PathInSchema:          []string{field.Name},
					Codec:                 codec,
					NumValues:             int64(len(batch)),
					TotalUncompressedSize: totalUncomp,
					TotalCompressedSize:   totalComp,
					DataPageOffset:        pageOffset,
				},
			})
		}
		rg.TotalByteSize = rgBytes
		rowGroups = append(rowGroups, rg)
	}

	meta := parquetFileMetaData{
		Version:   1,
		Schema:    buildParquetSchemaElements(spec),
		NumRows:   int64(len(events)),
		RowGroups: rowGroups,
		KeyValueMetadata: []parquetKeyValue{
			{Key: "mantis.schema_version", Value: spec.Version},
			{Key: "mantis.schema_fingerprint", Value: spec.Fingerprint},
			{Key: "mantis.normalization_version", Value: NormalizationVersion},
		},
		CreatedBy: "mantis-datalake-stage22",
	}
	metaBytes := encodeFileMetaData(meta)
	out.Write(metaBytes)

	var lenBuf [4]byte
	binary.LittleEndian.PutUint32(lenBuf[:], uint32(len(metaBytes)))
	out.Write(lenBuf[:])
	out.Write(parquetMagic)

	finalBytes := out.Bytes()
	if err := writeFileAtomic(path, finalBytes, 0o440); err != nil {
		return ParquetWriteResult{}, err
	}
	sum := sha256.Sum256(finalBytes)
	return ParquetWriteResult{
		Path:              path,
		SHA256:            hex.EncodeToString(sum[:]),
		SizeBytes:         int64(len(finalBytes)),
		RowCount:          int64(len(events)),
		RowGroupCount:     len(rowGroups),
		SchemaVersion:     spec.Version,
		SchemaFingerprint: spec.Fingerprint,
		Compression:       compName,
	}, nil
}

// ValidateParquetFile verifies PAR1 header/trailer magic, decodes FileMetaData, and checks row/column consistency.
func ValidateParquetFile(data []byte) (parquetFileMetaData, error) {
	if len(data) < 12 {
		return parquetFileMetaData{}, errors.New("parquet file too small")
	}
	if !bytes.Equal(data[:4], parquetMagic) || !bytes.Equal(data[len(data)-4:], parquetMagic) {
		return parquetFileMetaData{}, errors.New("invalid PAR1 header/trailer magic")
	}
	metaLen := binary.LittleEndian.Uint32(data[len(data)-8 : len(data)-4])
	if int(metaLen) == 0 || 8+int(metaLen)+4 > len(data) {
		return parquetFileMetaData{}, errors.New("invalid parquet metadata length")
	}
	metaStart := len(data) - 8 - int(metaLen)
	meta, err := decodeFileMetaData(data[metaStart : len(data)-8])
	if err != nil {
		return parquetFileMetaData{}, fmt.Errorf("decode parquet FileMetaData: %w", err)
	}
	var sumRows int64
	for _, rg := range meta.RowGroups {
		sumRows += rg.NumRows
	}
	if sumRows != meta.NumRows {
		return parquetFileMetaData{}, fmt.Errorf("row group sum %d != metadata num_rows %d", sumRows, meta.NumRows)
	}
	return meta, nil
}

// ReadParquetBytes reads and validates a Stage 22 Parquet file back into CanonicalEvents.
func ReadParquetBytes(data []byte) ([]CanonicalEvent, parquetFileMetaData, error) {
	meta, err := ValidateParquetFile(data)
	if err != nil {
		return nil, parquetFileMetaData{}, err
	}
	if meta.NumRows == 0 {
		return nil, meta, nil
	}

	schemaByName := make(map[string]parquetSchemaElement, len(meta.Schema))
	for _, se := range meta.Schema {
		schemaByName[se.Name] = se
	}

	var allEvents []CanonicalEvent
	for _, rg := range meta.RowGroups {
		n := int(rg.NumRows)
		rows := make([]CanonicalEvent, n)
		for _, col := range rg.Columns {
			if len(col.MetaData.PathInSchema) == 0 {
				continue
			}
			colName := col.MetaData.PathInSchema[0]
			se := schemaByName[colName]
			nullable := se.RepetitionType == parquetRepOptional

			off := int(col.MetaData.DataPageOffset)
			if off < 4 || off >= len(data)-8 {
				return nil, meta, fmt.Errorf("invalid data_page_offset %d for column %s", off, colName)
			}
			ph, phLen, err := decodeDataPageHeader(data[off:])
			if err != nil {
				return nil, meta, fmt.Errorf("decode page header for %s: %w", colName, err)
			}
			compStart := off + phLen
			compEnd := compStart + int(ph.CompressedPageSize)
			if compEnd > len(data)-8 {
				return nil, meta, fmt.Errorf("truncated page payload for %s", colName)
			}
			payload, err := decompressPayload(data[compStart:compEnd], col.MetaData.Codec, int(ph.UncompressedPageSize))
			if err != nil {
				return nil, meta, fmt.Errorf("decompress page for %s: %w", colName, err)
			}
			if err := decodeColumnIntoRows(rows, colName, col.MetaData.Type, nullable, payload); err != nil {
				return nil, meta, fmt.Errorf("decode column %s: %w", colName, err)
			}
		}
		allEvents = append(allEvents, rows...)
	}
	return allEvents, meta, nil
}

func encodeColumnPayload(events []CanonicalEvent, field SchemaField) []byte {
	var defLevels []uint8
	var valBuf bytes.Buffer
	for _, ev := range events {
		present, val := extractColumnValue(ev, field.Name)
		if field.Nullable {
			if present {
				defLevels = append(defLevels, 1)
			} else {
				defLevels = append(defLevels, 0)
				continue
			}
		}
		if field.ParquetType == "INT64" {
			var b [8]byte
			binary.LittleEndian.PutUint64(b[:], uint64(val.(int64)))
			valBuf.Write(b[:])
		} else {
			s := val.(string)
			var lb [4]byte
			binary.LittleEndian.PutUint32(lb[:], uint32(len(s)))
			valBuf.Write(lb[:])
			valBuf.WriteString(s)
		}
	}

	var out bytes.Buffer
	if field.Nullable {
		rle := encodeRLELevels(defLevels)
		var lb [4]byte
		binary.LittleEndian.PutUint32(lb[:], uint32(len(rle)))
		out.Write(lb[:])
		out.Write(rle)
	}
	out.Write(valBuf.Bytes())
	return out.Bytes()
}

func decodeColumnIntoRows(rows []CanonicalEvent, name string, pqType int32, nullable bool, payload []byte) error {
	n := len(rows)
	r := bytes.NewReader(payload)
	present := make([]bool, n)
	if nullable {
		var rleLen uint32
		if err := binary.Read(r, binary.LittleEndian, &rleLen); err != nil {
			return err
		}
		rleBytes := make([]byte, rleLen)
		if _, err := io.ReadFull(r, rleBytes); err != nil {
			return err
		}
		levels, err := decodeRLELevels(rleBytes, n)
		if err != nil {
			return err
		}
		for i, lv := range levels {
			present[i] = lv == 1
		}
	} else {
		for i := range present {
			present[i] = true
		}
	}

	for i := 0; i < n; i++ {
		if !present[i] {
			continue
		}
		if pqType == parquetTypeInt64 {
			var v int64
			if err := binary.Read(r, binary.LittleEndian, &v); err != nil {
				return err
			}
			assignInt64Field(&rows[i], name, v)
		} else {
			var l uint32
			if err := binary.Read(r, binary.LittleEndian, &l); err != nil {
				return err
			}
			if l > 16<<20 {
				return fmt.Errorf("string column %s length %d exceeds bound", name, l)
			}
			b := make([]byte, l)
			if _, err := io.ReadFull(r, b); err != nil {
				return err
			}
			assignStringField(&rows[i], name, string(b))
		}
	}
	return nil
}

func extractColumnValue(ev CanonicalEvent, name string) (bool, any) {
	switch name {
	case "event_id":
		return true, ev.EventID
	case "case_id":
		return true, ev.CaseID
	case "analysis_job_id":
		return true, ev.AnalysisJobID
	case "artifact_id":
		return ev.ArtifactID != "", ev.ArtifactID
	case "vm_id":
		return ev.VMID != "", ev.VMID
	case "kernel_profile_id":
		return ev.KernelProfileID != "", ev.KernelProfileID
	case "event_type":
		return true, ev.EventType
	case "event_category":
		return true, ev.EventCategory
	case "event_timestamp_us":
		if ev.EventTimestamp == nil {
			return false, int64(0)
		}
		return true, ev.EventTimestamp.UTC().UnixMicro()
	case "collection_timestamp_us":
		if ev.CollectionTimestamp == nil {
			return false, int64(0)
		}
		return true, ev.CollectionTimestamp.UTC().UnixMicro()
	case "ingestion_timestamp_us":
		return true, ev.IngestionTimestamp.UTC().UnixMicro()
	case "source":
		return true, ev.Source
	case "source_event_id":
		return ev.SourceEventID != "", ev.SourceEventID
	case "sensor_id":
		return ev.SensorID != "", ev.SensorID
	case "sensor_version":
		return ev.SensorVersion != "", ev.SensorVersion
	case "trust_level":
		return true, string(ev.TrustLevel)
	case "schema_version":
		return true, ev.SchemaVersion
	case "normalization_version":
		return true, ev.NormalizationVersion
	case "correlation_id":
		return ev.CorrelationID != "", ev.CorrelationID
	case "evidence_reference":
		return ev.EvidenceReference != "", ev.EvidenceReference
	case "raw_record_id":
		return ev.RawRecordID != "", ev.RawRecordID
	case "attributes_json":
		return len(ev.Attributes) > 0, encodeAttributesJSON(ev.Attributes)
	case "processing_status":
		return true, string(ev.ProcessingStatus)
	case "deduplication_decision":
		return ev.DeduplicationDecision != "", ev.DeduplicationDecision
	case "lineage_tag":
		return false, ""
	default:
		return false, ""
	}
}

func assignInt64Field(ev *CanonicalEvent, name string, v int64) {
	t := time.UnixMicro(v).UTC()
	switch name {
	case "event_timestamp_us":
		ev.EventTimestamp = &t
	case "collection_timestamp_us":
		ev.CollectionTimestamp = &t
	case "ingestion_timestamp_us":
		ev.IngestionTimestamp = t
	}
}

func assignStringField(ev *CanonicalEvent, name string, s string) {
	switch name {
	case "event_id":
		ev.EventID = s
	case "case_id":
		ev.CaseID = s
	case "analysis_job_id":
		ev.AnalysisJobID = s
	case "artifact_id":
		ev.ArtifactID = s
	case "vm_id":
		ev.VMID = s
	case "kernel_profile_id":
		ev.KernelProfileID = s
	case "event_type":
		ev.EventType = s
	case "event_category":
		ev.EventCategory = s
	case "source":
		ev.Source = s
	case "source_event_id":
		ev.SourceEventID = s
	case "sensor_id":
		ev.SensorID = s
	case "sensor_version":
		ev.SensorVersion = s
	case "trust_level":
		ev.TrustLevel = TrustLevel(s)
	case "schema_version":
		ev.SchemaVersion = s
	case "normalization_version":
		ev.NormalizationVersion = s
	case "correlation_id":
		ev.CorrelationID = s
	case "evidence_reference":
		ev.EvidenceReference = s
	case "raw_record_id":
		ev.RawRecordID = s
	case "attributes_json":
		var attrs map[string]string
		if json.Unmarshal([]byte(s), &attrs) == nil {
			ev.Attributes = attrs
		}
	case "processing_status":
		ev.ProcessingStatus = ProcessingStatus(s)
	case "deduplication_decision":
		ev.DeduplicationDecision = s
	}
}

func encodeRLELevels(levels []uint8) []byte {
	var out bytes.Buffer
	i := 0
	for i < len(levels) {
		val := levels[i]
		run := 1
		for i+run < len(levels) && levels[i+run] == val {
			run++
		}
		var tmp [binary.MaxVarintLen64]byte
		n := binary.PutUvarint(tmp[:], uint64(run<<1)) // bit 0 = 0 => RLE run
		out.Write(tmp[:n])
		out.WriteByte(val)
		i += run
	}
	return out.Bytes()
}

func decodeRLELevels(data []byte, expected int) ([]uint8, error) {
	out := make([]uint8, 0, expected)
	r := bytes.NewReader(data)
	for len(out) < expected {
		hdr, err := binary.ReadUvarint(r)
		if err != nil {
			return nil, err
		}
		if hdr&1 == 0 {
			count := int(hdr >> 1)
			val, err := r.ReadByte()
			if err != nil {
				return nil, err
			}
			for j := 0; j < count && len(out) < expected; j++ {
				out = append(out, val)
			}
		} else {
			groups := int(hdr >> 1)
			for g := 0; g < groups; g++ {
				b, err := r.ReadByte()
				if err != nil {
					return nil, err
				}
				for bit := 0; bit < 8 && len(out) < expected; bit++ {
					out = append(out, (b>>bit)&1)
				}
			}
		}
	}
	return out, nil
}

func compressPayload(raw []byte, codec int32) ([]byte, error) {
	if codec == parquetCodecUncompressed {
		return raw, nil
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(raw); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func decompressPayload(comp []byte, codec int32, expectedSize int) ([]byte, error) {
	if codec == parquetCodecUncompressed {
		return comp, nil
	}
	if codec != parquetCodecGzip {
		return nil, fmt.Errorf("unsupported compression codec %d", codec)
	}
	zr, err := gzip.NewReader(bytes.NewReader(comp))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	out := make([]byte, 0, expectedSize)
	buf := bytes.NewBuffer(out)
	if _, err := io.CopyN(buf, zr, int64(expectedSize)+1024); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return buf.Bytes(), nil
}

// --- Minimal Thrift Compact Protocol encoder/decoder for Parquet PageHeader & FileMetaData ---

type parquetSchemaElement struct {
	Type           int32
	HasType        bool
	RepetitionType int32
	HasRep         bool
	Name           string
	NumChildren    int32
	HasNumChildren bool
	ConvertedType  int32
	HasConv        bool
}

type parquetColumnMetaData struct {
	Type                  int32
	Encodings             []int32
	PathInSchema          []string
	Codec                 int32
	NumValues             int64
	TotalUncompressedSize int64
	TotalCompressedSize   int64
	DataPageOffset        int64
}

type parquetColumnChunk struct {
	FileOffset int64
	MetaData   parquetColumnMetaData
}

type parquetRowGroup struct {
	Columns       []parquetColumnChunk
	TotalByteSize int64
	NumRows       int64
}

type parquetKeyValue struct {
	Key   string
	Value string
}

type parquetFileMetaData struct {
	Version          int32
	Schema           []parquetSchemaElement
	NumRows          int64
	RowGroups        []parquetRowGroup
	KeyValueMetadata []parquetKeyValue
	CreatedBy        string
}

type parquetPageHeader struct {
	Type                 int32
	UncompressedPageSize int32
	CompressedPageSize   int32
	NumValues            int32
}

func buildParquetSchemaElements(spec SchemaSpec) []parquetSchemaElement {
	els := []parquetSchemaElement{
		{
			Name:           "mantis_telemetry",
			NumChildren:    int32(len(spec.Fields)),
			HasNumChildren: true,
		},
	}
	for _, f := range spec.Fields {
		pqType := parquetTypeByteArray
		conv := parquetConvUTF8
		if f.ParquetType == "INT64" {
			pqType = parquetTypeInt64
			conv = parquetConvTimestampMicros
		}
		rep := parquetRepRequired
		if f.Nullable {
			rep = parquetRepOptional
		}
		els = append(els, parquetSchemaElement{
			Type:           pqType,
			HasType:        true,
			RepetitionType: rep,
			HasRep:         true,
			Name:           f.Name,
			ConvertedType:  conv,
			HasConv:        true,
		})
	}
	return els
}

// Compact protocol type tags
const (
	ctStop   = 0x00
	ctI32    = 0x05
	ctI64    = 0x06
	ctBinary = 0x08
	ctList   = 0x09
	ctStruct = 0x0C
)

type tcWriter struct {
	buf bytes.Buffer
}

func (w *tcWriter) writeFieldHeader(lastID *int16, id int16, ctype byte) {
	delta := id - *lastID
	if delta > 0 && delta <= 15 {
		w.buf.WriteByte(byte(delta<<4) | ctype)
	} else {
		w.buf.WriteByte(ctype)
		w.writeZigZag32(int32(id))
	}
	*lastID = id
}

func (w *tcWriter) writeStop() { w.buf.WriteByte(ctStop) }

func (w *tcWriter) writeUvarint(v uint64) {
	var tmp [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(tmp[:], v)
	w.buf.Write(tmp[:n])
}

func (w *tcWriter) writeZigZag32(v int32) {
	w.writeUvarint(uint64(uint32((v << 1) ^ (v >> 31))))
}

func (w *tcWriter) writeZigZag64(v int64) {
	w.writeUvarint(uint64((v << 1) ^ (v >> 63)))
}

func (w *tcWriter) writeString(s string) {
	w.writeUvarint(uint64(len(s)))
	w.buf.WriteString(s)
}

func (w *tcWriter) writeListHeader(count int, elemType byte) {
	if count < 15 {
		w.buf.WriteByte(byte(count<<4) | elemType)
	} else {
		w.buf.WriteByte(0xF0 | elemType)
		w.writeUvarint(uint64(count))
	}
}

func encodeDataPageHeader(uncompSize, compSize, numValues int32) []byte {
	var w tcWriter
	var last int16
	w.writeFieldHeader(&last, 1, ctI32)
	w.writeZigZag32(parquetPageData)
	w.writeFieldHeader(&last, 2, ctI32)
	w.writeZigZag32(uncompSize)
	w.writeFieldHeader(&last, 3, ctI32)
	w.writeZigZag32(compSize)
	w.writeFieldHeader(&last, 5, ctStruct)
	var dLast int16
	w.writeFieldHeader(&dLast, 1, ctI32)
	w.writeZigZag32(numValues)
	w.writeFieldHeader(&dLast, 2, ctI32)
	w.writeZigZag32(parquetEncodingPLAIN)
	w.writeFieldHeader(&dLast, 3, ctI32)
	w.writeZigZag32(parquetEncodingRLE)
	w.writeFieldHeader(&dLast, 4, ctI32)
	w.writeZigZag32(parquetEncodingRLE)
	w.writeStop()
	w.writeStop()
	return w.buf.Bytes()
}

func encodeFileMetaData(m parquetFileMetaData) []byte {
	var w tcWriter
	var last int16
	w.writeFieldHeader(&last, 1, ctI32)
	w.writeZigZag32(m.Version)

	w.writeFieldHeader(&last, 2, ctList)
	w.writeListHeader(len(m.Schema), ctStruct)
	for _, se := range m.Schema {
		var sLast int16
		if se.HasType {
			w.writeFieldHeader(&sLast, 1, ctI32)
			w.writeZigZag32(se.Type)
		}
		if se.HasRep {
			w.writeFieldHeader(&sLast, 3, ctI32)
			w.writeZigZag32(se.RepetitionType)
		}
		w.writeFieldHeader(&sLast, 4, ctBinary)
		w.writeString(se.Name)
		if se.HasNumChildren {
			w.writeFieldHeader(&sLast, 5, ctI32)
			w.writeZigZag32(se.NumChildren)
		}
		if se.HasConv {
			w.writeFieldHeader(&sLast, 6, ctI32)
			w.writeZigZag32(se.ConvertedType)
		}
		w.writeStop()
	}

	w.writeFieldHeader(&last, 3, ctI64)
	w.writeZigZag64(m.NumRows)

	w.writeFieldHeader(&last, 4, ctList)
	w.writeListHeader(len(m.RowGroups), ctStruct)
	for _, rg := range m.RowGroups {
		var rLast int16
		w.writeFieldHeader(&rLast, 1, ctList)
		w.writeListHeader(len(rg.Columns), ctStruct)
		for _, col := range rg.Columns {
			var cLast int16
			w.writeFieldHeader(&cLast, 2, ctI64)
			w.writeZigZag64(col.FileOffset)
			w.writeFieldHeader(&cLast, 3, ctStruct)
			var mLast int16
			w.writeFieldHeader(&mLast, 1, ctI32)
			w.writeZigZag32(col.MetaData.Type)
			w.writeFieldHeader(&mLast, 2, ctList)
			w.writeListHeader(len(col.MetaData.Encodings), ctI32)
			for _, enc := range col.MetaData.Encodings {
				w.writeZigZag32(enc)
			}
			w.writeFieldHeader(&mLast, 3, ctList)
			w.writeListHeader(len(col.MetaData.PathInSchema), ctBinary)
			for _, p := range col.MetaData.PathInSchema {
				w.writeString(p)
			}
			w.writeFieldHeader(&mLast, 4, ctI32)
			w.writeZigZag32(col.MetaData.Codec)
			w.writeFieldHeader(&mLast, 5, ctI64)
			w.writeZigZag64(col.MetaData.NumValues)
			w.writeFieldHeader(&mLast, 6, ctI64)
			w.writeZigZag64(col.MetaData.TotalUncompressedSize)
			w.writeFieldHeader(&mLast, 7, ctI64)
			w.writeZigZag64(col.MetaData.TotalCompressedSize)
			w.writeFieldHeader(&mLast, 9, ctI64)
			w.writeZigZag64(col.MetaData.DataPageOffset)
			w.writeStop()
			w.writeStop()
		}
		w.writeFieldHeader(&rLast, 2, ctI64)
		w.writeZigZag64(rg.TotalByteSize)
		w.writeFieldHeader(&rLast, 3, ctI64)
		w.writeZigZag64(rg.NumRows)
		w.writeStop()
	}

	if len(m.KeyValueMetadata) > 0 {
		w.writeFieldHeader(&last, 5, ctList)
		w.writeListHeader(len(m.KeyValueMetadata), ctStruct)
		for _, kv := range m.KeyValueMetadata {
			var kLast int16
			w.writeFieldHeader(&kLast, 1, ctBinary)
			w.writeString(kv.Key)
			w.writeFieldHeader(&kLast, 2, ctBinary)
			w.writeString(kv.Value)
			w.writeStop()
		}
	}

	if m.CreatedBy != "" {
		w.writeFieldHeader(&last, 6, ctBinary)
		w.writeString(m.CreatedBy)
	}
	w.writeStop()
	return w.buf.Bytes()
}

type tcReader struct {
	data []byte
	pos  int
}

func (r *tcReader) readByte() (byte, error) {
	if r.pos >= len(r.data) {
		return 0, io.EOF
	}
	b := r.data[r.pos]
	r.pos++
	return b, nil
}

func (r *tcReader) readUvarint() (uint64, error) {
	v, n := binary.Uvarint(r.data[r.pos:])
	if n <= 0 {
		return 0, io.ErrUnexpectedEOF
	}
	r.pos += n
	return v, nil
}

func (r *tcReader) readZigZag32() (int32, error) {
	u, err := r.readUvarint()
	if err != nil {
		return 0, err
	}
	return int32((u >> 1) ^ -(u & 1)), nil
}

func (r *tcReader) readZigZag64() (int64, error) {
	u, err := r.readUvarint()
	if err != nil {
		return 0, err
	}
	return int64((u >> 1) ^ -(u & 1)), nil
}

func (r *tcReader) readString() (string, error) {
	u, err := r.readUvarint()
	if err != nil {
		return "", err
	}
	if int(u) > len(r.data)-r.pos {
		return "", io.ErrUnexpectedEOF
	}
	s := string(r.data[r.pos : r.pos+int(u)])
	r.pos += int(u)
	return s, nil
}

func (r *tcReader) readFieldHeader(lastID *int16) (int16, byte, bool, error) {
	b, err := r.readByte()
	if err != nil {
		return 0, 0, false, err
	}
	if b == ctStop {
		return 0, 0, true, nil
	}
	delta := int16((b >> 4) & 0x0F)
	ctype := b & 0x0F
	var id int16
	if delta == 0 {
		z, err := r.readZigZag32()
		if err != nil {
			return 0, 0, false, err
		}
		id = int16(z)
	} else {
		id = *lastID + delta
	}
	*lastID = id
	return id, ctype, false, nil
}

func (r *tcReader) readListHeader() (int, byte, error) {
	b, err := r.readByte()
	if err != nil {
		return 0, 0, err
	}
	sz := int((b >> 4) & 0x0F)
	etype := b & 0x0F
	if sz == 15 {
		u, err := r.readUvarint()
		if err != nil {
			return 0, 0, err
		}
		sz = int(u)
	}
	return sz, etype, nil
}

func (r *tcReader) skipValue(ctype byte) error {
	switch ctype {
	case 1, 2: // bool true/false in field header (no payload)
		return nil
	case 3: // byte
		_, err := r.readByte()
		return err
	case 4, 5, 6: // i16/i32/i64 varint
		_, err := r.readUvarint()
		return err
	case 7: // double
		r.pos += 8
		return nil
	case ctBinary:
		_, err := r.readString()
		return err
	case ctList, 0x0A:
		n, et, err := r.readListHeader()
		if err != nil {
			return err
		}
		for i := 0; i < n; i++ {
			if err := r.skipValue(et); err != nil {
				return err
			}
		}
		return nil
	case ctStruct:
		var last int16
		for {
			_, ft, stop, err := r.readFieldHeader(&last)
			if err != nil || stop {
				return err
			}
			if err := r.skipValue(ft); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("unsupported compact type %d", ctype)
	}
}

func decodeDataPageHeader(data []byte) (parquetPageHeader, int, error) {
	r := &tcReader{data: data}
	var ph parquetPageHeader
	var last int16
	for {
		id, ctype, stop, err := r.readFieldHeader(&last)
		if err != nil {
			return ph, 0, err
		}
		if stop {
			break
		}
		switch id {
		case 1:
			ph.Type, err = r.readZigZag32()
		case 2:
			ph.UncompressedPageSize, err = r.readZigZag32()
		case 3:
			ph.CompressedPageSize, err = r.readZigZag32()
		case 5:
			var dLast int16
			for {
				did, dt, dstop, derr := r.readFieldHeader(&dLast)
				if derr != nil || dstop {
					err = derr
					break
				}
				if did == 1 {
					ph.NumValues, err = r.readZigZag32()
				} else {
					err = r.skipValue(dt)
				}
				if err != nil {
					break
				}
			}
		default:
			err = r.skipValue(ctype)
		}
		if err != nil {
			return ph, 0, err
		}
	}
	return ph, r.pos, nil
}

func decodeFileMetaData(data []byte) (parquetFileMetaData, error) {
	r := &tcReader{data: data}
	var m parquetFileMetaData
	var last int16
	for {
		id, ctype, stop, err := r.readFieldHeader(&last)
		if err != nil || stop {
			return m, err
		}
		switch id {
		case 1:
			m.Version, err = r.readZigZag32()
		case 2:
			n, _, lerr := r.readListHeader()
			if lerr != nil {
				return m, lerr
			}
			for i := 0; i < n; i++ {
				se, serr := decodeSchemaElement(r)
				if serr != nil {
					return m, serr
				}
				m.Schema = append(m.Schema, se)
			}
		case 3:
			m.NumRows, err = r.readZigZag64()
		case 4:
			n, _, lerr := r.readListHeader()
			if lerr != nil {
				return m, lerr
			}
			for i := 0; i < n; i++ {
				rg, rerr := decodeRowGroup(r)
				if rerr != nil {
					return m, rerr
				}
				m.RowGroups = append(m.RowGroups, rg)
			}
		case 5:
			n, _, lerr := r.readListHeader()
			if lerr != nil {
				return m, lerr
			}
			for i := 0; i < n; i++ {
				kv, kerr := decodeKeyValue(r)
				if kerr != nil {
					return m, kerr
				}
				m.KeyValueMetadata = append(m.KeyValueMetadata, kv)
			}
		case 6:
			m.CreatedBy, err = r.readString()
		default:
			err = r.skipValue(ctype)
		}
		if err != nil {
			return m, err
		}
	}
}

func decodeSchemaElement(r *tcReader) (parquetSchemaElement, error) {
	var se parquetSchemaElement
	var last int16
	for {
		id, ctype, stop, err := r.readFieldHeader(&last)
		if err != nil || stop {
			return se, err
		}
		switch id {
		case 1:
			se.Type, err = r.readZigZag32()
			se.HasType = true
		case 3:
			se.RepetitionType, err = r.readZigZag32()
			se.HasRep = true
		case 4:
			se.Name, err = r.readString()
		case 5:
			se.NumChildren, err = r.readZigZag32()
			se.HasNumChildren = true
		case 6:
			se.ConvertedType, err = r.readZigZag32()
			se.HasConv = true
		default:
			err = r.skipValue(ctype)
		}
		if err != nil {
			return se, err
		}
	}
}

func decodeRowGroup(r *tcReader) (parquetRowGroup, error) {
	var rg parquetRowGroup
	var last int16
	for {
		id, ctype, stop, err := r.readFieldHeader(&last)
		if err != nil || stop {
			return rg, err
		}
		switch id {
		case 1:
			n, _, lerr := r.readListHeader()
			if lerr != nil {
				return rg, lerr
			}
			for i := 0; i < n; i++ {
				col, cerr := decodeColumnChunk(r)
				if cerr != nil {
					return rg, cerr
				}
				rg.Columns = append(rg.Columns, col)
			}
		case 2:
			rg.TotalByteSize, err = r.readZigZag64()
		case 3:
			rg.NumRows, err = r.readZigZag64()
		default:
			err = r.skipValue(ctype)
		}
		if err != nil {
			return rg, err
		}
	}
}

func decodeColumnChunk(r *tcReader) (parquetColumnChunk, error) {
	var cc parquetColumnChunk
	var last int16
	for {
		id, ctype, stop, err := r.readFieldHeader(&last)
		if err != nil || stop {
			return cc, err
		}
		switch id {
		case 2:
			cc.FileOffset, err = r.readZigZag64()
		case 3:
			cc.MetaData, err = decodeColumnMetaData(r)
		default:
			err = r.skipValue(ctype)
		}
		if err != nil {
			return cc, err
		}
	}
}

func decodeColumnMetaData(r *tcReader) (parquetColumnMetaData, error) {
	var cm parquetColumnMetaData
	var last int16
	for {
		id, ctype, stop, err := r.readFieldHeader(&last)
		if err != nil || stop {
			return cm, err
		}
		switch id {
		case 1:
			cm.Type, err = r.readZigZag32()
		case 2:
			n, _, lerr := r.readListHeader()
			if lerr != nil {
				return cm, lerr
			}
			for i := 0; i < n; i++ {
				v, verr := r.readZigZag32()
				if verr != nil {
					return cm, verr
				}
				cm.Encodings = append(cm.Encodings, v)
			}
		case 3:
			n, _, lerr := r.readListHeader()
			if lerr != nil {
				return cm, lerr
			}
			for i := 0; i < n; i++ {
				s, serr := r.readString()
				if serr != nil {
					return cm, serr
				}
				cm.PathInSchema = append(cm.PathInSchema, s)
			}
		case 4:
			cm.Codec, err = r.readZigZag32()
		case 5:
			cm.NumValues, err = r.readZigZag64()
		case 6:
			cm.TotalUncompressedSize, err = r.readZigZag64()
		case 7:
			cm.TotalCompressedSize, err = r.readZigZag64()
		case 9:
			cm.DataPageOffset, err = r.readZigZag64()
		default:
			err = r.skipValue(ctype)
		}
		if err != nil {
			return cm, err
		}
	}
}

func decodeKeyValue(r *tcReader) (parquetKeyValue, error) {
	var kv parquetKeyValue
	var last int16
	for {
		id, ctype, stop, err := r.readFieldHeader(&last)
		if err != nil || stop {
			return kv, err
		}
		switch id {
		case 1:
			kv.Key, err = r.readString()
		case 2:
			kv.Value, err = r.readString()
		default:
			err = r.skipValue(ctype)
		}
		if err != nil {
			return kv, err
		}
	}
}
