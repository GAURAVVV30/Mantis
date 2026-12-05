package correlation

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/interfaces"
	"github.com/GAURAVVV30/Mantis/internal/telemetry"
)

// NormalizeOutput holds normalized events and accounting metadata from streaming ingestion.
type NormalizeOutput struct {
	Events                 []NormalizedEvent
	InputBytes             int64
	TotalLinesRead         int
	DuplicateCount         int
	MalformedCount         int
	UnsupportedSchemaCount int
	SequenceGaps           int
	ClockSkewCount         int
	OrderingUncertain      bool
	Truncated              bool
	Errors                 []ProcessingError
}

// NormalizeStream reads raw Stage 7 telemetry JSONL deterministically within bounded limits.
func NormalizeStream(
	ctx context.Context,
	r io.Reader,
	sourceEvID interfaces.EvidenceID,
	sourceSHA256 string,
	caseID interfaces.CaseID,
	execID interfaces.ExecutionID,
	cfg config.ProcessingConfig,
) (NormalizeOutput, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if r == nil {
		return NormalizeOutput{}, errors.New("telemetry reader must not be nil")
	}

	var out NormalizeOutput
	byFingerprint := make(map[string]int)

	reader := bufio.NewReaderSize(r, cfg.MaxLineBytes+64)
	lineNum := 0

	for {
		if err := ctx.Err(); err != nil {
			return out, err
		}

		line, isPrefix, err := reader.ReadLine()
		if err != nil && !errors.Is(err, io.EOF) {
			return out, fmt.Errorf("read telemetry stream: %w", err)
		}

		if len(line) > 0 || isPrefix {
			lineNum++
			out.TotalLinesRead++
			out.InputBytes += int64(len(line)) + 1

			if out.InputBytes > cfg.MaxInputBytes || out.TotalLinesRead > cfg.MaxEvents {
				out.Truncated = true
				out.Errors = append(out.Errors, ProcessingError{
					LineNumber: lineNum,
					Reason:     "resource_limit_exceeded",
					Detail:     "processing stopped at configured max_input_bytes or max_events limit",
				})
				break
			}

			if isPrefix || len(line) > cfg.MaxLineBytes {
				out.MalformedCount++
				out.Errors = append(out.Errors, ProcessingError{
					LineNumber: lineNum,
					Reason:     "line_too_large",
					Detail:     fmt.Sprintf("line exceeded max_line_bytes (%d)", cfg.MaxLineBytes),
				})
				if isPrefix {
					// Drain remainder of overlong line safely.
					for isPrefix {
						_, isPrefix, err = reader.ReadLine()
						if err != nil {
							break
						}
					}
				}
			} else {
				trimmed := bytes.TrimSpace(line)
				if len(trimmed) > 0 {
					processLine(&out, byFingerprint, trimmed, lineNum, sourceEvID, sourceSHA256, caseID, execID, cfg)
				}
			}
		}

		if errors.Is(err, io.EOF) {
			break
		}
	}

	// Deterministic ordering: HostSequence primary, then HostReceiptTimestamp, then NormalizedID.
	sort.Slice(out.Events, func(i, j int) bool {
		if out.Events[i].HostSequence != out.Events[j].HostSequence {
			return out.Events[i].HostSequence < out.Events[j].HostSequence
		}
		if !out.Events[i].HostReceiptTimestamp.Equal(out.Events[j].HostReceiptTimestamp) {
			return out.Events[i].HostReceiptTimestamp.Before(out.Events[j].HostReceiptTimestamp)
		}
		return out.Events[i].NormalizedID < out.Events[j].NormalizedID
	})

	// Detect sequence gaps and mark ordering uncertainty explicitly.
	var prevHostSeq uint64
	var prevGuestSeq uint64
	for i := range out.Events {
		ev := &out.Events[i]
		if ev.HostSequence > 0 {
			if prevHostSeq > 0 && ev.HostSequence > prevHostSeq+1 {
				out.SequenceGaps++
				out.OrderingUncertain = true
				ev.OrderingUncertain = true
			}
			prevHostSeq = ev.HostSequence
		} else {
			out.OrderingUncertain = true
			ev.OrderingUncertain = true
		}
		if ev.TrustLevel == telemetry.TrustGuestUntrusted {
			if ev.GuestSequence > 0 {
				if prevGuestSeq > 0 && ev.GuestSequence > prevGuestSeq+1 {
					out.SequenceGaps++
					out.OrderingUncertain = true
					ev.OrderingUncertain = true
				}
				prevGuestSeq = ev.GuestSequence
			}
			if ev.ClockSkewDetected || ev.SourceTimestamp == nil {
				out.OrderingUncertain = true
				ev.OrderingUncertain = true
			}
		}
	}

	return out, nil
}

func processLine(
	out *NormalizeOutput,
	byFingerprint map[string]int,
	rawLine []byte,
	lineNum int,
	sourceEvID interfaces.EvidenceID,
	sourceSHA256 string,
	expectedCaseID interfaces.CaseID,
	expectedExecID interfaces.ExecutionID,
	cfg config.ProcessingConfig,
) {
	var evt telemetry.Event
	if err := json.Unmarshal(rawLine, &evt); err != nil {
		out.MalformedCount++
		out.Errors = append(out.Errors, ProcessingError{
			LineNumber: lineNum,
			Reason:     "malformed_json",
			Detail:     err.Error(),
		})
		return
	}

	if evt.SchemaVersion != telemetry.SchemaVersion {
		out.UnsupportedSchemaCount++
		out.Errors = append(out.Errors, ProcessingError{
			LineNumber: lineNum,
			EventID:    evt.EventID,
			Reason:     "unsupported_schema_version",
			Detail:     fmt.Sprintf("schema_version %q != %q", evt.SchemaVersion, telemetry.SchemaVersion),
		})
		return
	}

	if evt.ExecutionID != expectedExecID || evt.CaseID != expectedCaseID {
		out.MalformedCount++
		out.Errors = append(out.Errors, ProcessingError{
			LineNumber: lineNum,
			EventID:    evt.EventID,
			Reason:     "scope_mismatch",
			Detail:     fmt.Sprintf("event belongs to case=%s exec=%s, expected case=%s exec=%s", evt.CaseID, evt.ExecutionID, expectedCaseID, expectedExecID),
		})
		return
	}

	cat, err := telemetry.ParseCategory(string(evt.Category))
	if err != nil || strings.TrimSpace(evt.EventType) == "" || evt.HostReceiptTimestamp.IsZero() {
		out.MalformedCount++
		out.Errors = append(out.Errors, ProcessingError{
			LineNumber: lineNum,
			EventID:    evt.EventID,
			Reason:     "invalid_required_fields",
			Detail:     "missing or invalid category, event_type, or host_receipt_timestamp",
		})
		return
	}

	hostTS := evt.HostReceiptTimestamp.UTC()
	var srcTS *time.Time
	if evt.SourceTimestamp != nil && !evt.SourceTimestamp.IsZero() {
		u := evt.SourceTimestamp.UTC()
		srcTS = &u
	}

	tsConf := TimestampConfidenceHigh
	skewDetected := false
	var skewSec float64
	if evt.TrustLevel == telemetry.TrustGuestUntrusted {
		if srcTS == nil {
			tsConf = TimestampConfidenceLow
		} else {
			diff := hostTS.Sub(*srcTS)
			absDiff := diff
			if absDiff < 0 {
				absDiff = -absDiff
			}
			skewSec = math.Round(diff.Seconds()*1000) / 1000
			if absDiff > cfg.MaxClockSkew {
				skewDetected = true
				tsConf = TimestampConfidenceLow
			} else {
				tsConf = TimestampConfidenceMedium
			}
		}
	}

	fp := eventFingerprint(evt)
	if idx, exists := byFingerprint[fp]; exists {
		out.DuplicateCount++
		out.Events[idx].DuplicateCount++
		if evt.EventID != "" {
			out.Events[idx].DuplicateEventIDs = append(out.Events[idx].DuplicateEventIDs, evt.EventID)
		}
		return
	}

	normID := deterministicID("NRM", string(expectedExecID), string(sourceEvID), evt.EventID, fmt.Sprintf("%d", evt.HostSequence), fp)
	attrs := make(map[string]string, len(evt.Metadata))
	for k, v := range evt.Metadata {
		attrs[k] = v
	}

	n := NormalizedEvent{
		NormalizedID:         normID,
		OriginalEventID:      evt.EventID,
		CaseID:               evt.CaseID,
		ExecutionID:          evt.ExecutionID,
		SourceEvidenceID:     sourceEvID,
		Source:               evt.Source,
		TrustLevel:           evt.TrustLevel,
		Category:             cat,
		Subtype:              strings.TrimSpace(evt.EventType),
		HostReceiptTimestamp: hostTS,
		SourceTimestamp:      srcTS,
		NormalizedTimestamp:  hostTS,
		TimestampConfidence:  tsConf,
		ClockSkewDetected:    skewDetected,
		ClockSkewSeconds:     skewSec,
		HostSequence:         evt.HostSequence,
		GuestSequence:        evt.GuestSequence,
		PID:                  evt.PID,
		PPID:                 evt.PPID,
		FileRef:              extractFirstAttr(attrs, "path", "file", "file_path"),
		NetworkEndpoint:      extractFirstAttr(attrs, "dst", "remote_addr", "endpoint", "ip"),
		DNSQuery:             extractFirstAttr(attrs, "query", "domain", "qname"),
		Attributes:           attrs,
		DuplicateCount:       0,
		NormalizationVersion: NormalizationVersion,
		ProvenanceRef:        fmt.Sprintf("%s:%s", sourceEvID, sourceSHA256),
	}

	if skewDetected {
		out.ClockSkewCount++
	}
	byFingerprint[fp] = len(out.Events)
	out.Events = append(out.Events, n)
}

func eventFingerprint(evt telemetry.Event) string {
	keys := make([]string, 0, len(evt.Metadata))
	for k := range evt.Metadata {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var metaParts []string
	for _, k := range keys {
		metaParts = append(metaParts, k+"="+evt.Metadata[k])
	}

	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%s|%s|%s|%d|%d|%d|%s",
		evt.Source, evt.Category, evt.EventType, evt.GuestSequence, evt.PID, evt.PPID, strings.Join(metaParts, "&"))
	return hex.EncodeToString(h.Sum(nil))
}

func extractFirstAttr(attrs map[string]string, keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(attrs[k]); v != "" {
			return v
		}
	}
	return ""
}
