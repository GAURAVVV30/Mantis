package intake

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/GAURAVVV30/Mantis/internal/execution"
	"github.com/GAURAVVV30/Mantis/internal/interfaces"
)

var (
	// ErrTransferUnauthorized indicates missing case/job authorization or guest authentication failure.
	ErrTransferUnauthorized = errors.New("guest transfer unauthorized")
	// ErrTransferIntegrity indicates post-transfer SHA-256 or byte-count verification failed.
	ErrTransferIntegrity = errors.New("guest transfer integrity verification failed")
)

// TransferSpec describes an authorized, bounded host-to-guest artifact transfer.
type TransferSpec struct {
	TransferID     string `json:"transfer_id"`
	ExecutionID    string `json:"execution_id"`
	ArtifactID     string `json:"artifact_id"`
	ExpectedSHA256 string `json:"expected_sha256"`
	SizeBytes      int64  `json:"size_bytes"`
	ChunkBytes     int    `json:"chunk_bytes"`
	AuthToken      string `json:"auth_token,omitempty"`
}

// TransferAck is the untrusted guest acknowledgement verified independently by the orchestrator.
type TransferAck struct {
	Accepted      bool   `json:"accepted"`
	BytesReceived int64  `json:"bytes_received"`
	SHA256        string `json:"sha256"`
	GuestRef      string `json:"guest_ref,omitempty"`
	Error         string `json:"error,omitempty"`
}

// GuestTransport abstracts controlled host-to-guest artifact streaming (separate from Firecracker management API).
type GuestTransport interface {
	Transfer(ctx context.Context, spec TransferSpec, r io.Reader) (TransferAck, error)
}

// UDSGuestTransport streams artifacts over an authenticated Unix Domain Socket / virtio-vsock proxy.
type UDSGuestTransport struct {
	SocketPath string
	AuthToken  string
}

// Transfer connects to the guest UDS endpoint, authenticates, streams bounded chunks, and reads TransferAck.
func (t *UDSGuestTransport) Transfer(ctx context.Context, spec TransferSpec, r io.Reader) (TransferAck, error) {
	if strings.TrimSpace(t.SocketPath) == "" || len(t.SocketPath) > 107 {
		return TransferAck{}, errors.New("invalid guest transfer socket path")
	}
	info, err := os.Lstat(t.SocketPath)
	if err != nil {
		return TransferAck{}, fmt.Errorf("stat guest socket: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || info.Mode()&os.ModeSocket == 0 {
		return TransferAck{}, errors.New("guest transfer endpoint must be a non-symlink unix socket")
	}

	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", t.SocketPath)
	if err != nil {
		return TransferAck{}, fmt.Errorf("dial guest socket: %w", err)
	}
	defer conn.Close()

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	hdr := struct {
		AuthToken      string `json:"auth_token"`
		TransferID     string `json:"transfer_id"`
		ExecutionID    string `json:"execution_id"`
		ArtifactID     string `json:"artifact_id"`
		ExpectedSHA256 string `json:"expected_sha256"`
		SizeBytes      int64  `json:"size_bytes"`
	}{
		AuthToken:      t.AuthToken,
		TransferID:     spec.TransferID,
		ExecutionID:    spec.ExecutionID,
		ArtifactID:     spec.ArtifactID,
		ExpectedSHA256: spec.ExpectedSHA256,
		SizeBytes:      spec.SizeBytes,
	}
	hdrLine, err := json.Marshal(hdr)
	if err != nil {
		return TransferAck{}, err
	}
	hdrLine = append(hdrLine, '\n')
	if _, err := conn.Write(hdrLine); err != nil {
		return TransferAck{}, fmt.Errorf("write transfer header: %w", err)
	}

	chunkSize := spec.ChunkBytes
	if chunkSize <= 0 {
		chunkSize = 32 * 1024
	}
	buf := make([]byte, chunkSize)
	if _, err := io.CopyBuffer(conn, io.LimitReader(r, spec.SizeBytes), buf); err != nil {
		return TransferAck{}, fmt.Errorf("stream artifact bytes: %w", err)
	}
	if uc, ok := conn.(*net.UnixConn); ok {
		_ = uc.CloseWrite()
	}

	br := bufio.NewReader(io.LimitReader(conn, 8192))
	ackLine, err := br.ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return TransferAck{}, fmt.Errorf("read guest transfer ack: %w", err)
	}
	var ack TransferAck
	if err := json.Unmarshal(ackLine, &ack); err != nil {
		return TransferAck{}, fmt.Errorf("decode guest transfer ack: %w", err)
	}
	return ack, nil
}

// TransferRequest requests an authorized transfer of a validated archive into an execution's guest.
type TransferRequest struct {
	CaseID      string
	ArtifactID  string
	ExecutionID string
	Analyst     string
	Transport   GuestTransport
}

// InitiateTransfer verifies authorization, evidence integrity, and state machine rules before
// streaming the immutable archive to the guest and verifying its post-transfer SHA-256.
func (s *Service) InitiateTransfer(ctx context.Context, req TransferRequest) (*TransferRecord, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if hasUnsafeID(req.CaseID) || hasUnsafeID(req.ArtifactID) || hasUnsafeID(req.ExecutionID) {
		return nil, errors.New("invalid case_id, artifact_id, or execution_id")
	}
	if req.Transport == nil {
		return nil, errors.New("guest transport must not be nil")
	}

	actor := strings.TrimSpace(req.Analyst)
	if actor == "" {
		actor = "analyst"
	}

	art, err := s.GetArtifact(ctx, req.ArtifactID)
	if err != nil {
		return nil, err
	}
	if art.CaseID != req.CaseID {
		return nil, fmt.Errorf("%w: artifact %s does not belong to case %s", ErrTransferUnauthorized, req.ArtifactID, req.CaseID)
	}

	// Idempotent handling for existing non-failed transfer for the same (ArtifactID, ExecutionID)
	if existing, ok := s.findTransfer(req.ArtifactID, req.ExecutionID); ok {
		if existing.State == StateTransferVerified || existing.State == StateTransferring || existing.State == StateTransferPending {
			return existing, nil
		}
	}

	if art.State != StateValidated && art.State != StateTransferFailed {
		return nil, fmt.Errorf("%w: artifact state %s is not eligible for transfer", ErrInvalidTransition, art.State)
	}

	// Verify execution job belongs to the same case
	if err := s.verifyExecutionAuthorization(req.CaseID, req.ExecutionID); err != nil {
		return nil, err
	}

	// Verify Stage 3 raw evidence integrity before starting transfer
	if err := s.evStore.Verify(ctx, interfaces.EvidenceID(art.EvidenceID)); err != nil {
		return nil, fmt.Errorf("pre-transfer evidence integrity check failed: %w", err)
	}

	now := s.now()
	tr := &TransferRecord{
		SchemaVersion: SchemaVersion,
		TransferID:    newStage17ID("XFER", now),
		CaseID:        req.CaseID,
		ArtifactID:    req.ArtifactID,
		ExecutionID:   req.ExecutionID,
		EvidenceID:    art.EvidenceID,
		ExpectedSHA:   art.SHA256,
		BytesTotal:    art.SizeBytes,
		State:         StateTransferPending,
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	if err := s.transitionArtifact(art, StateTransferPending); err != nil {
		return nil, err
	}
	if err := s.persistTransfer(tr); err != nil {
		return nil, err
	}
	s.recordAudit(AuditEvent{
		EventID:     newStage17ID("IAUD", s.now()),
		EventType:   "transfer_authorized",
		CaseID:      req.CaseID,
		ArtifactID:  req.ArtifactID,
		TransferID:  tr.TransferID,
		ExecutionID: req.ExecutionID,
		Actor:       actor,
		Status:      string(tr.State),
		Timestamp:   s.now(),
	})

	if err := s.transitionArtifact(art, StateTransferring); err != nil {
		return tr, err
	}
	tr.State = StateTransferring
	tr.UpdatedAt = s.now()
	_ = s.persistTransfer(tr)
	s.recordAudit(AuditEvent{
		EventID:     newStage17ID("IAUD", s.now()),
		EventType:   "transfer_started",
		CaseID:      req.CaseID,
		ArtifactID:  req.ArtifactID,
		TransferID:  tr.TransferID,
		ExecutionID: req.ExecutionID,
		Actor:       actor,
		Status:      string(tr.State),
		Timestamp:   s.now(),
	})

	maxAttempts := 1 + s.cfg.Intake.MaxTransferRetries
	var lastErr error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		tr.Attempts = attempt
		runCtx, cancel := context.WithTimeout(ctx, s.cfg.Intake.TransferTimeout)

		rc, _, retErr := s.evStore.Retrieve(runCtx, interfaces.EvidenceID(art.EvidenceID), "stage17_guest_transfer")
		if retErr != nil {
			cancel()
			lastErr = retErr
			break
		}

		ack, tErr := req.Transport.Transfer(runCtx, TransferSpec{
			TransferID:     tr.TransferID,
			ExecutionID:    req.ExecutionID,
			ArtifactID:     req.ArtifactID,
			ExpectedSHA256: art.SHA256,
			SizeBytes:      art.SizeBytes,
			ChunkBytes:     s.cfg.Intake.TransferChunkBytes,
		}, rc)
		_ = rc.Close()
		cancel()

		if tErr != nil {
			lastErr = tErr
			if errors.Is(ctx.Err(), context.Canceled) || errors.Is(tErr, ErrTransferUnauthorized) {
				break
			}
			continue
		}

		if !ack.Accepted {
			lastErr = fmt.Errorf("%w: guest rejected transfer: %s", ErrTransferUnauthorized, ack.Error)
			break
		}
		if ack.BytesReceived != art.SizeBytes || !strings.EqualFold(strings.TrimSpace(ack.SHA256), art.SHA256) {
			lastErr = fmt.Errorf("%w: got sha256=%s bytes=%d, expected sha256=%s bytes=%d",
				ErrTransferIntegrity, ack.SHA256, ack.BytesReceived, art.SHA256, art.SizeBytes)
			break
		}

		// Verified success
		tr.BytesSent = ack.BytesReceived
		tr.VerifiedSHA = strings.ToLower(strings.TrimSpace(ack.SHA256))
		tr.GuestRef = sanitizeDisplayFilename(ack.GuestRef)
		tr.State = StateTransferVerified
		tr.UpdatedAt = s.now()
		_ = s.transitionArtifact(art, StateTransferVerified)
		_ = s.persistTransfer(tr)
		s.recordAudit(AuditEvent{
			EventID:     newStage17ID("IAUD", s.now()),
			EventType:   "transfer_integrity_verified",
			CaseID:      req.CaseID,
			ArtifactID:  req.ArtifactID,
			TransferID:  tr.TransferID,
			ExecutionID: req.ExecutionID,
			Actor:       actor,
			Status:      string(tr.State),
			Detail:      "sha256=" + tr.VerifiedSHA,
			Timestamp:   s.now(),
		})
		return tr, nil
	}

	if errors.Is(ctx.Err(), context.Canceled) {
		tr.State = StateCancelled
		_ = s.transitionArtifact(art, StateCancelled)
	} else {
		tr.State = StateTransferFailed
		_ = s.transitionArtifact(art, StateTransferFailed)
	}
	if lastErr != nil {
		tr.Error = lastErr.Error()
	}
	tr.UpdatedAt = s.now()
	_ = s.persistTransfer(tr)
	s.recordAudit(AuditEvent{
		EventID:     newStage17ID("IAUD", s.now()),
		EventType:   "transfer_failed",
		CaseID:      req.CaseID,
		ArtifactID:  req.ArtifactID,
		TransferID:  tr.TransferID,
		ExecutionID: req.ExecutionID,
		Actor:       actor,
		Status:      string(tr.State),
		Detail:      tr.Error,
		Timestamp:   s.now(),
	})
	return tr, lastErr
}

// GetTransfer retrieves a persisted TransferRecord by ID.
func (s *Service) GetTransfer(ctx context.Context, transferID string) (*TransferRecord, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if hasUnsafeID(transferID) {
		return nil, errors.New("invalid transfer_id")
	}
	raw, err := os.ReadFile(filepath.Join(s.intakeDir, "transfers", transferID+".json"))
	if err != nil {
		return nil, fmt.Errorf("transfer %q not found: %w", transferID, err)
	}
	var tr TransferRecord
	if err := json.Unmarshal(raw, &tr); err != nil {
		return nil, err
	}
	return &tr, nil
}

// ListTransfersByCase returns all persisted transfers for a case (newest first).
func (s *Service) ListTransfersByCase(ctx context.Context, caseID string) ([]TransferRecord, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if hasUnsafeID(caseID) {
		return nil, errors.New("invalid case_id")
	}
	files, _ := filepath.Glob(filepath.Join(s.intakeDir, "transfers", "*.json"))
	var out []TransferRecord
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var tr TransferRecord
		if json.Unmarshal(raw, &tr) == nil && tr.CaseID == caseID {
			out = append(out, tr)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out, nil
}

func (s *Service) findTransfer(artifactID, execID string) (*TransferRecord, bool) {
	files, _ := filepath.Glob(filepath.Join(s.intakeDir, "transfers", "*.json"))
	var latest *TransferRecord
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var tr TransferRecord
		if json.Unmarshal(raw, &tr) == nil && tr.ArtifactID == artifactID && tr.ExecutionID == execID {
			if tr.State == StateTransferVerified || tr.State == StateTransferring || tr.State == StateTransferPending {
				return &tr, true
			}
			if latest == nil || tr.CreatedAt.After(latest.CreatedAt) {
				copyTR := tr
				latest = &copyTR
			}
		}
	}
	if latest != nil {
		return latest, true
	}
	return nil, false
}

func (s *Service) verifyExecutionAuthorization(caseID, execID string) error {
	jobPath := filepath.Join(filepath.Clean(s.cfg.Storage.ExecutionDir), "jobs", execID, "job.json")
	raw, err := os.ReadFile(jobPath)
	if err != nil {
		return fmt.Errorf("%w: execution %q not found", ErrTransferUnauthorized, execID)
	}
	var job execution.Job
	if err := json.Unmarshal(raw, &job); err != nil {
		return fmt.Errorf("%w: invalid execution job", ErrTransferUnauthorized)
	}
	if string(job.CaseID) != caseID {
		return fmt.Errorf("%w: execution %q does not belong to case %q", ErrTransferUnauthorized, execID, caseID)
	}
	return nil
}

func (s *Service) persistTransfer(tr *TransferRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return writeJSONAtomic(filepath.Join(s.intakeDir, "transfers", tr.TransferID+".json"), tr)
}
