package evidence

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/interfaces"
)

const custodyFileMode = 0o600

// ErrCustodyTampered indicates a broken hash chain or corrupted custody record.
var ErrCustodyTampered = errors.New("chain of custody integrity verification failed")

func (s *Store) appendCustodyEventLocked(
	evID interfaces.EvidenceID,
	caseID interfaces.CaseID,
	eventType CustodyEventType,
	actor string,
	operation string,
	result string,
	metadata map[string]string,
) (CustodyEvent, error) {
	if err := validateIdentifier(string(evID)); err != nil {
		return CustodyEvent{}, fmt.Errorf("%w: %v", ErrInvalidEvidenceID, err)
	}
	if strings.TrimSpace(actor) == "" {
		actor = "mantis-evidence-store"
	}

	existing, err := s.readCustodyLocked(evID)
	if err != nil {
		return CustodyEvent{}, err
	}

	var seq uint64 = 1
	prevRef := GenesisIntegrityRef
	if len(existing) > 0 {
		last := existing[len(existing)-1]
		seq = last.Sequence + 1
		prevRef = last.EventHash
	}

	now := time.Now().UTC()
	eventID, err := NewCustodyEventID(now)
	if err != nil {
		return CustodyEvent{}, err
	}

	var metaCopy map[string]string
	if len(metadata) > 0 {
		metaCopy = make(map[string]string, len(metadata))
		for k, v := range metadata {
			metaCopy[k] = v
		}
	}

	evt := CustodyEvent{
		EventID:          eventID,
		Sequence:         seq,
		EvidenceID:       evID,
		CaseID:           caseID,
		EventType:        eventType,
		Timestamp:        now,
		Actor:            actor,
		Operation:        operation,
		PrevIntegrityRef: prevRef,
		Result:           result,
		Metadata:         metaCopy,
	}
	evt.EventHash = computeCustodyEventHash(evt)

	line, err := json.Marshal(evt)
	if err != nil {
		return CustodyEvent{}, fmt.Errorf("marshal custody event: %w", err)
	}
	line = append(line, '\n')

	custPath := s.custodyFilePath(evID)
	if info, statErr := os.Lstat(custPath); statErr == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return CustodyEvent{}, fmt.Errorf("%w: custody log %q is not a regular file", ErrInvalidStorage, custPath)
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return CustodyEvent{}, statErr
	}

	f, err := os.OpenFile(custPath, os.O_WRONLY|os.O_CREATE|os.O_APPEND|syscall.O_NOFOLLOW, custodyFileMode)
	if err != nil {
		return CustodyEvent{}, fmt.Errorf("open custody log: %w", err)
	}
	defer func() { _ = f.Close() }()

	if _, err := f.Write(line); err != nil {
		return CustodyEvent{}, fmt.Errorf("append custody event: %w", err)
	}
	if err := f.Sync(); err != nil {
		return CustodyEvent{}, fmt.Errorf("sync custody log: %w", err)
	}

	return evt, nil
}

// ListCustody returns the ordered custody events for id.
func (s *Store) ListCustody(ctx context.Context, id interfaces.EvidenceID) ([]CustodyEvent, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err := validateIdentifier(string(id)); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidEvidenceID, err)
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	return s.readCustodyLocked(id)
}

// VerifyCustodyChain validates monotonic sequencing and hash-chain integrity for id.
func (s *Store) VerifyCustodyChain(ctx context.Context, id interfaces.EvidenceID) (int, error) {
	if ctx != nil && ctx.Err() != nil {
		return 0, ctx.Err()
	}
	if err := validateIdentifier(string(id)); err != nil {
		return 0, fmt.Errorf("%w: %v", ErrInvalidEvidenceID, err)
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	events, err := s.readCustodyLocked(id)
	if err != nil {
		return 0, err
	}
	return len(events), verifyCustodyEvents(id, events)
}

func (s *Store) readCustodyLocked(evID interfaces.EvidenceID) ([]CustodyEvent, error) {
	custPath := s.custodyFilePath(evID)
	info, err := os.Lstat(custPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: custody log %q is not a regular file", ErrInvalidStorage, custPath)
	}

	f, err := openNoFollow(custPath)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	var events []CustodyEvent
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 16*1024), 1024*1024)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var evt CustodyEvent
		if err := json.Unmarshal(line, &evt); err != nil {
			return nil, fmt.Errorf("%w: decode custody event: %v", ErrCustodyTampered, err)
		}
		events = append(events, evt)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan custody log: %w", err)
	}
	return events, nil
}

func (s *Store) custodyFilePath(evID interfaces.EvidenceID) string {
	return filepath.Join(s.custodyDir, string(evID)+".jsonl")
}

func verifyCustodyEvents(expectedID interfaces.EvidenceID, events []CustodyEvent) error {
	if len(events) == 0 {
		return fmt.Errorf("%w: custody log is empty", ErrCustodyTampered)
	}
	expectedPrev := GenesisIntegrityRef
	for idx, evt := range events {
		expectedSeq := uint64(idx + 1)
		if evt.Sequence != expectedSeq {
			return fmt.Errorf("%w: sequence mismatch at index %d (got %d, want %d)", ErrCustodyTampered, idx, evt.Sequence, expectedSeq)
		}
		if evt.EvidenceID != expectedID {
			return fmt.Errorf("%w: event %s belongs to %s, want %s", ErrCustodyTampered, evt.EventID, evt.EvidenceID, expectedID)
		}
		if evt.PrevIntegrityRef != expectedPrev {
			return fmt.Errorf("%w: prev_integrity_ref mismatch at seq %d", ErrCustodyTampered, evt.Sequence)
		}
		wantHash := computeCustodyEventHash(evt)
		if evt.EventHash != wantHash {
			return fmt.Errorf("%w: event_hash mismatch at seq %d", ErrCustodyTampered, evt.Sequence)
		}
		expectedPrev = evt.EventHash
	}
	return nil
}

func computeCustodyEventHash(evt CustodyEvent) string {
	keys := make([]string, 0, len(evt.Metadata))
	for k := range evt.Metadata {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var metaParts []string
	for _, k := range keys {
		metaParts = append(metaParts, k+"="+evt.Metadata[k])
	}

	canonical := strings.Join([]string{
		evt.EventID,
		fmt.Sprintf("%d", evt.Sequence),
		string(evt.EvidenceID),
		string(evt.CaseID),
		string(evt.EventType),
		evt.Timestamp.UTC().Format(time.RFC3339Nano),
		evt.Actor,
		evt.Operation,
		evt.PrevIntegrityRef,
		evt.Result,
		strings.Join(metaParts, "&"),
	}, "|")

	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}
