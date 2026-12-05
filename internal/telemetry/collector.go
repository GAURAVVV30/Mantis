package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/evidence"
	"github.com/GAURAVVV30/Mantis/internal/interfaces"
	"github.com/GAURAVVV30/Mantis/internal/logger"
)

const (
	telDirMode  = 0o700
	telFileMode = 0o600
)

var (
	// ErrSessionExists indicates a telemetry session is already active for ExecutionID.
	ErrSessionExists = errors.New("telemetry session already exists")
	// ErrSessionNotFound indicates no telemetry session exists for ExecutionID.
	ErrSessionNotFound = errors.New("telemetry session not found")
	// ErrTooManySessions indicates max_concurrent_sessions has been reached.
	ErrTooManySessions = errors.New("maximum concurrent telemetry sessions reached")
)

type sessionRuntime struct {
	mu          sync.Mutex
	status      SessionStatus
	sessionDir  string
	authToken   string
	bufCh       chan Event
	streamCh    chan interfaces.TelemetryEvent
	rawFile     *os.File
	rawPath     string
	guestSrv    *guestServer
	hostSeq     uint64
	rateWindow  time.Time
	rateCount   int
	flushDone   chan struct{}
	stopOnce    sync.Once
	caseID      interfaces.CaseID
	executionID interfaces.ExecutionID
}

// Manager implements Stage 7 bounded telemetry collection and evidence registration.
type Manager struct {
	cfg          config.TelemetryConfig
	telemetryDir string
	evidence     evidence.Repository
	log          *slog.Logger

	mu       sync.RWMutex
	sessions map[interfaces.ExecutionID]*sessionRuntime
}

var _ interfaces.TelemetryCollector = (*Manager)(nil)

// NewManager constructs a Stage 7 telemetry Manager.
func NewManager(cfg config.Config, log *slog.Logger, evStore evidence.Repository) (*Manager, error) {
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid configuration: %w", err)
	}
	absDir, err := filepath.Abs(cfg.Storage.TelemetryDir)
	if err != nil {
		return nil, fmt.Errorf("resolve telemetry_dir: %w", err)
	}
	sessionsRoot := filepath.Join(absDir, "sessions")
	for _, d := range []string{absDir, sessionsRoot} {
		if err := ensureSafeDir(d); err != nil {
			return nil, err
		}
	}

	return &Manager{
		cfg:          cfg.Telemetry,
		telemetryDir: absDir,
		evidence:     evStore,
		log:          logger.WithComponent(log, "telemetry"),
		sessions:     make(map[interfaces.ExecutionID]*sessionRuntime),
	}, nil
}

// Sources returns descriptors for all Stage 7 telemetry sources.
func (m *Manager) Sources() []SourceDescriptor {
	return SourceCatalog(m.cfg.EnabledSources)
}

// Status returns overall telemetry readiness and session summaries without starting collectors.
func (m *Manager) Status(ctx context.Context) TelemetryStatus {
	_ = ctx
	m.mu.RLock()
	active := 0
	list := make([]SessionStatus, 0, len(m.sessions))
	for _, sr := range m.sessions {
		sr.mu.Lock()
		st := sr.status
		sr.mu.Unlock()
		if st.State == "active" {
			active++
		}
		list = append(list, st)
	}
	m.mu.RUnlock()

	persisted, _ := m.loadPersistedSessions()
	seen := make(map[interfaces.ExecutionID]struct{}, len(list))
	for _, s := range list {
		seen[s.ExecutionID] = struct{}{}
	}
	for _, p := range persisted {
		if _, ok := seen[p.ExecutionID]; !ok {
			list = append(list, p)
		}
	}

	sort.Slice(list, func(i, j int) bool {
		return list[i].StartedAt.After(list[j].StartedAt)
	})

	return TelemetryStatus{
		Enabled:        m.cfg.Enabled,
		ActiveSessions: active,
		Sources:        m.Sources(),
		Sessions:       list,
	}
}

// InspectSession returns the SessionStatus for id (from active memory or persisted disk).
func (m *Manager) InspectSession(ctx context.Context, id interfaces.ExecutionID) (SessionStatus, error) {
	if ctx != nil && ctx.Err() != nil {
		return SessionStatus{}, ctx.Err()
	}
	m.mu.RLock()
	sr, ok := m.sessions[id]
	m.mu.RUnlock()
	if ok {
		sr.mu.Lock()
		st := sr.status
		sr.mu.Unlock()
		return st, nil
	}

	statusPath := filepath.Join(m.sessionDir(id), "session.json")
	data, err := os.ReadFile(statusPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return SessionStatus{}, fmt.Errorf("%w: %s", ErrSessionNotFound, id)
		}
		return SessionStatus{}, err
	}
	var st SessionStatus
	if err := json.Unmarshal(data, &st); err != nil {
		return SessionStatus{}, err
	}
	return st, nil
}

// Collect implements interfaces.TelemetryCollector and returns a bounded read-only stream
// of accepted TelemetryEvents for an active session.
func (m *Manager) Collect(ctx context.Context, id interfaces.ExecutionID) (<-chan interfaces.TelemetryEvent, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	m.mu.RLock()
	sr, ok := m.sessions[id]
	m.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrSessionNotFound, id)
	}
	return sr.streamCh, nil
}

// StartSession initializes bounded telemetry collection and guest UDS transport for an execution.
// Returns the per-session guest auth token (never logged) and SessionStatus.
func (m *Manager) StartSession(ctx context.Context, caseID interfaces.CaseID, execID interfaces.ExecutionID) (SessionStatus, string, error) {
	if ctx != nil && ctx.Err() != nil {
		return SessionStatus{}, "", ctx.Err()
	}
	if !isSafeToken(string(execID)) || execID == "" || len(execID) > 48 {
		return SessionStatus{}, "", fmt.Errorf("invalid execution_id %q", execID)
	}

	m.mu.Lock()
	if _, exists := m.sessions[execID]; exists {
		m.mu.Unlock()
		return SessionStatus{}, "", fmt.Errorf("%w: %s", ErrSessionExists, execID)
	}
	activeCount := 0
	for _, s := range m.sessions {
		s.mu.Lock()
		if s.status.State == "active" {
			activeCount++
		}
		s.mu.Unlock()
	}
	if activeCount >= m.cfg.MaxConcurrentSessions {
		m.mu.Unlock()
		return SessionStatus{}, "", fmt.Errorf("%w (limit=%d)", ErrTooManySessions, m.cfg.MaxConcurrentSessions)
	}

	sessDir := m.sessionDir(execID)
	if err := ensureSafeDir(sessDir); err != nil {
		m.mu.Unlock()
		return SessionStatus{}, "", err
	}

	rawPath := filepath.Join(sessDir, "raw-events.jsonl")
	rawFile, err := os.OpenFile(rawPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, telFileMode)
	if err != nil {
		m.mu.Unlock()
		return SessionStatus{}, "", fmt.Errorf("create raw telemetry file: %w", err)
	}

	token, err := newAuthToken()
	if err != nil {
		_ = rawFile.Close()
		m.mu.Unlock()
		return SessionStatus{}, "", err
	}

	now := time.Now().UTC()
	sr := &sessionRuntime{
		caseID:      caseID,
		executionID: execID,
		sessionDir:  sessDir,
		authToken:   token,
		bufCh:       make(chan Event, m.cfg.BufferCapacity),
		streamCh:    make(chan interfaces.TelemetryEvent, m.cfg.BufferCapacity),
		rawFile:     rawFile,
		rawPath:     rawPath,
		flushDone:   make(chan struct{}),
		rateWindow:  now,
		status: SessionStatus{
			ExecutionID: execID,
			CaseID:      caseID,
			State:       "active",
			StartedAt:   now,
			Loss:        LossSummary{Complete: true},
		},
	}

	if m.isSourceEnabled("guest_vsock") {
		gs, err := startGuestServer(
			sessDir,
			token,
			m.cfg.RequireGuestAuth,
			m.cfg.MaxEventBytes,
			func(frame GuestFrame) {
				m.handleGuestFrame(sr, frame)
			},
			func(kind string) {
				m.recordRejection(sr, kind)
			},
		)
		if err != nil {
			_ = rawFile.Close()
			m.mu.Unlock()
			return SessionStatus{}, "", err
		}
		sr.guestSrv = gs
		sr.status.SocketPath = gs.socketPath
	}

	m.sessions[execID] = sr
	m.mu.Unlock()

	go m.writerLoop(sr)

	m.log.Info("telemetry_session_started",
		slog.String("execution_id", string(execID)),
		slog.String("case_id", string(caseID)),
	)
	return sr.status, token, nil
}

// IngestHostEvent records a host-observed telemetry event into the bounded session buffer.
func (m *Manager) IngestHostEvent(
	execID interfaces.ExecutionID,
	source string,
	category Category,
	eventType string,
	metadata map[string]string,
) {
	m.mu.RLock()
	sr, ok := m.sessions[execID]
	m.mu.RUnlock()
	if !ok {
		return
	}
	if !m.isSourceEnabled(source) {
		return
	}

	now := time.Now().UTC()
	evID, _ := newTelemetryEventID(now)
	evt := Event{
		EventID:              evID,
		SchemaVersion:        SchemaVersion,
		CaseID:               sr.caseID,
		ExecutionID:          execID,
		RuntimeID:            string(execID),
		Source:               source,
		Category:             category,
		EventType:            eventType,
		HostReceiptTimestamp: now,
		TrustLevel:           TrustHostObserved,
		Metadata:             metadata,
		CollectionStatus:     "accepted",
	}
	m.enqueueEvent(sr, evt)
}

// StopSession stops the guest listener, flushes buffered events, registers raw & summary
// evidence in Stage 3 evidence storage, and persists session status.
func (m *Manager) StopSession(ctx context.Context, execID interfaces.ExecutionID) (SessionStatus, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	m.mu.RLock()
	sr, ok := m.sessions[execID]
	m.mu.RUnlock()
	if !ok {
		return m.InspectSession(ctx, execID)
	}

	sr.stopOnce.Do(func() {
		if sr.guestSrv != nil {
			sr.guestSrv.Stop(m.cfg.ShutdownTimeout)
		}

		sr.mu.Lock()
		sr.status.State = "stopping"
		sr.mu.Unlock()

		close(sr.bufCh)

		select {
		case <-sr.flushDone:
		case <-time.After(m.cfg.ShutdownTimeout):
			sr.mu.Lock()
			sr.status.Loss.SourceErrors++
			sr.status.Loss.Complete = false
			sr.status.Error = "telemetry flush timed out"
			sr.mu.Unlock()
		}

		close(sr.streamCh)
		if sr.rawFile != nil {
			_ = sr.rawFile.Sync()
			_ = sr.rawFile.Close()
		}

		now := time.Now().UTC()
		sr.mu.Lock()
		sr.status.StoppedAt = &now
		sr.status.Loss.Complete = sr.status.Loss.TotalDroppedOrRejected() == 0
		if sr.status.Error == "" {
			sr.status.State = "stopped"
		} else {
			sr.status.State = "failed"
		}
		stCopy := sr.status
		sr.mu.Unlock()

		// Register raw telemetry JSONL + derived collection summary as Stage 3 evidence.
		if m.evidence != nil {
			rawID, sumID, evErr := m.registerTelemetryEvidence(ctx, stCopy, sr.rawPath)
			sr.mu.Lock()
			if evErr != nil {
				sr.status.Loss.SourceErrors++
				sr.status.Loss.Complete = false
				sr.status.Error = evErr.Error()
			} else {
				sr.status.RawEvidenceID = rawID
				sr.status.SummaryEvidenceID = sumID
			}
			stCopy = sr.status
			sr.mu.Unlock()
		}

		_ = writeJSONAtomic(sr.sessionDir, filepath.Join(sr.sessionDir, "session.json"), stCopy)
		m.log.Info("telemetry_session_stopped",
			slog.String("execution_id", string(execID)),
			slog.Uint64("accepted_events", stCopy.AcceptedEvents),
			slog.Bool("complete", stCopy.Loss.Complete),
		)
	})

	sr.mu.Lock()
	out := sr.status
	sr.mu.Unlock()
	return out, nil
}

// CleanupSession removes the temporary session directory for execID after evidence registration.
func (m *Manager) CleanupSession(execID interfaces.ExecutionID) error {
	m.mu.Lock()
	delete(m.sessions, execID)
	m.mu.Unlock()
	return nil
}

func (m *Manager) handleGuestFrame(sr *sessionRuntime, frame GuestFrame) {
	cat, cleanMeta, err := ValidateGuestFrame(frame)
	if err != nil {
		m.recordRejection(sr, "malformed")
		return
	}

	now := time.Now().UTC()
	evID, _ := newTelemetryEventID(now)
	evt := Event{
		EventID:              evID,
		SchemaVersion:        SchemaVersion,
		CaseID:               sr.caseID,
		ExecutionID:          sr.executionID,
		RuntimeID:            string(sr.executionID),
		Source:               "guest_vsock",
		Category:             cat,
		EventType:            strings.TrimSpace(frame.EventType),
		SourceTimestamp:      frame.Timestamp,
		HostReceiptTimestamp: now,
		GuestSequence:        frame.Sequence,
		PID:                  frame.PID,
		PPID:                 frame.PPID,
		TrustLevel:           TrustGuestUntrusted,
		Metadata:             cleanMeta,
		CollectionStatus:     "accepted",
	}
	m.enqueueEvent(sr, evt)
}

func (m *Manager) enqueueEvent(sr *sessionRuntime, evt Event) {
	sr.mu.Lock()
	if sr.status.State != "active" {
		sr.mu.Unlock()
		return
	}

	now := time.Now().UTC()
	if now.Sub(sr.rateWindow) >= time.Second {
		sr.rateWindow = now
		sr.rateCount = 0
	}
	if sr.rateCount >= m.cfg.MaxEventsPerSec {
		sr.status.Loss.DroppedRateLimit++
		sr.status.Loss.Complete = false
		sr.mu.Unlock()
		return
	}
	sr.rateCount++

	sr.hostSeq++
	evt.HostSequence = sr.hostSeq
	sr.mu.Unlock()

	select {
	case sr.bufCh <- evt:
	default:
		sr.mu.Lock()
		sr.status.Loss.DroppedBufferFull++
		sr.status.Loss.Complete = false
		sr.mu.Unlock()
	}
}

func (m *Manager) recordRejection(sr *sessionRuntime, kind string) {
	sr.mu.Lock()
	defer sr.mu.Unlock()
	switch kind {
	case "auth":
		sr.status.Loss.RejectedAuth++
	case "oversized":
		sr.status.Loss.RejectedOversized++
	case "malformed":
		sr.status.Loss.RejectedMalformed++
	default:
		sr.status.Loss.SourceErrors++
	}
	sr.status.Loss.Complete = false
}

func (m *Manager) writerLoop(sr *sessionRuntime) {
	defer close(sr.flushDone)
	ticker := time.NewTicker(m.cfg.FlushInterval)
	defer ticker.Stop()

	for {
		select {
		case evt, ok := <-sr.bufCh:
			if !ok {
				return
			}
			m.persistEvent(sr, evt)
		case <-ticker.C:
			sr.mu.Lock()
			if sr.rawFile != nil {
				_ = sr.rawFile.Sync()
			}
			sr.mu.Unlock()
		}
	}
}

func (m *Manager) persistEvent(sr *sessionRuntime, evt Event) {
	line, err := json.Marshal(evt)
	if err != nil {
		m.recordRejection(sr, "malformed")
		return
	}
	line = append(line, '\n')

	sr.mu.Lock()
	if sr.status.BytesWritten+int64(len(line)) > m.cfg.MaxSessionBytes {
		sr.status.Loss.DroppedDiskLimit++
		sr.status.Loss.Complete = false
		sr.mu.Unlock()
		return
	}
	n, writeErr := sr.rawFile.Write(line)
	if writeErr != nil {
		sr.status.Loss.SourceErrors++
		sr.status.Loss.Complete = false
		sr.mu.Unlock()
		return
	}
	sr.status.BytesWritten += int64(n)
	sr.status.AcceptedEvents++
	sr.mu.Unlock()

	select {
	case sr.streamCh <- interfaces.TelemetryEvent{
		Sequence:  evt.HostSequence,
		Source:    evt.Source,
		Category:  string(evt.Category),
		Timestamp: evt.HostReceiptTimestamp,
		Payload:   line,
	}:
	default:
		// Non-blocking fan-out to streamCh; raw file already persisted the event.
	}
}

func (m *Manager) registerTelemetryEvidence(
	ctx context.Context,
	st SessionStatus,
	rawPath string,
) (interfaces.EvidenceID, interfaces.EvidenceID, error) {
	f, err := os.Open(rawPath)
	if err != nil {
		return "", "", fmt.Errorf("open raw telemetry for evidence registration: %w", err)
	}
	defer func() { _ = f.Close() }()

	rawRes, err := m.evidence.Acquire(ctx, evidence.AcquireRequest{
		CaseID:           st.CaseID,
		Class:            evidence.ClassRaw,
		Type:             "telemetry_raw",
		OriginalFilename: fmt.Sprintf("%s-telemetry-raw.jsonl", st.ExecutionID),
		AcquiredAt:       st.StartedAt,
		Provenance: evidence.Provenance{
			Source:    "telemetry-collector",
			Method:    "stage7_stream_capture",
			Actor:     "telemetry-collector",
			OriginRef: string(st.ExecutionID),
		},
	}, f)
	if err != nil {
		return "", "", fmt.Errorf("register raw telemetry evidence: %w", err)
	}

	summaryDoc := map[string]any{
		"schema_version":  SummarySchemaVersion,
		"execution_id":    st.ExecutionID,
		"case_id":         st.CaseID,
		"started_at":      st.StartedAt,
		"stopped_at":      st.StoppedAt,
		"accepted_events": st.AcceptedEvents,
		"bytes_written":   st.BytesWritten,
		"loss":            st.Loss,
		"raw_evidence_id": rawRes.Record.ID,
	}
	sumBytes, err := json.MarshalIndent(summaryDoc, "", "  ")
	if err != nil {
		return rawRes.Record.ID, "", err
	}
	sumBytes = append(sumBytes, '\n')

	sumRes, err := m.evidence.Acquire(ctx, evidence.AcquireRequest{
		CaseID:           st.CaseID,
		Class:            evidence.ClassDerived,
		Type:             "telemetry_summary",
		OriginalFilename: fmt.Sprintf("%s-telemetry-summary.json", st.ExecutionID),
		ParentEvidenceID: rawRes.Record.ID,
		Provenance: evidence.Provenance{
			Source:    "telemetry-collector",
			Method:    "stage7_loss_summary",
			Actor:     "telemetry-collector",
			OriginRef: string(st.ExecutionID),
		},
	}, bytes.NewReader(sumBytes))
	if err != nil {
		return rawRes.Record.ID, "", fmt.Errorf("register telemetry summary evidence: %w", err)
	}
	return rawRes.Record.ID, sumRes.Record.ID, nil
}

func (m *Manager) loadPersistedSessions() ([]SessionStatus, error) {
	sessionsRoot := filepath.Join(m.telemetryDir, "sessions")
	entries, err := os.ReadDir(sessionsRoot)
	if err != nil {
		return nil, err
	}
	out := make([]SessionStatus, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(sessionsRoot, e.Name(), "session.json"))
		if err != nil {
			continue
		}
		var st SessionStatus
		if json.Unmarshal(data, &st) == nil {
			out = append(out, st)
		}
	}
	return out, nil
}

func (m *Manager) sessionDir(id interfaces.ExecutionID) string {
	return filepath.Join(m.telemetryDir, "sessions", string(id))
}

func (m *Manager) isSourceEnabled(name string) bool {
	for _, s := range m.cfg.EnabledSources {
		if strings.EqualFold(strings.TrimSpace(s), name) {
			return true
		}
	}
	return false
}

func ensureSafeDir(dir string) error {
	info, err := os.Lstat(dir)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("path %q must be a non-symlink directory", dir)
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.MkdirAll(dir, telDirMode)
}

func writeJSONAtomic(tempDir, targetPath string, value any) error {
	payload, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	payload = append(payload, '\n')
	tmp, err := os.CreateTemp(tempDir, ".tmp-*.json")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	ok := false
	defer func() {
		if tmp != nil {
			_ = tmp.Close()
		}
		if !ok {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(payload); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		tmp = nil
		return err
	}
	tmp = nil
	if err := os.Chmod(tmpPath, telFileMode); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return err
	}
	ok = true
	return nil
}
