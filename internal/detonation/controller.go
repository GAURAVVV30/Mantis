package detonation

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/cases"
	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/evidence"
	"github.com/GAURAVVV30/Mantis/internal/interfaces"
	"github.com/GAURAVVV30/Mantis/internal/network"
	"github.com/GAURAVVV30/Mantis/internal/sandbox"
)

// DetonationRequest requests controlled dynamic execution of an extracted Stage 18 artifact.
type DetonationRequest struct {
	Policy         ExecutionPolicy
	RelativePath   string
	ExpectedSHA256 string
	IsRawArchive   bool
	StaticContext  *StaticContext
}

// Controller orchestrates Stage 20 policy enforcement, VM/network isolation, guest launch,
// telemetry normalization, deterministic cleanup, and Stage 3 evidence provenance.
type Controller struct {
	mu       sync.Mutex
	cfg      config.Config
	detDir   string
	caseMgr  *cases.Manager
	evRepo   evidence.Repository
	sbRt     sandbox.Runtime
	netCtrl  network.Controller
	launcher GuestLauncher
	sem      chan struct{}
	cancels  map[string]context.CancelFunc
	now      func() time.Time
}

// NewController initializes the Stage 20 Detonation Controller.
func NewController(
	cfg config.Config,
	caseMgr *cases.Manager,
	evRepo evidence.Repository,
	sbRt sandbox.Runtime,
	netCtrl network.Controller,
	launcher GuestLauncher,
) (*Controller, error) {
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}
	detDir := filepath.Clean(strings.TrimSpace(cfg.Storage.DetonationDir))
	if err := os.MkdirAll(filepath.Join(detDir, "jobs"), 0o750); err != nil {
		return nil, fmt.Errorf("create detonation dir: %w", err)
	}
	return &Controller{
		cfg:      cfg,
		detDir:   detDir,
		caseMgr:  caseMgr,
		evRepo:   evRepo,
		sbRt:     sbRt,
		netCtrl:  netCtrl,
		launcher: launcher,
		sem:      make(chan struct{}, cfg.Detonation.MaxConcurrentJobs),
		cancels:  make(map[string]context.CancelFunc),
		now:      func() time.Time { return time.Now().UTC() },
	}, nil
}

// RequestDetonation validates policy and provenance, enforces isolation, executes inside a disposable
// microVM, collects/normalizes telemetry, cleans up, and persists derived Stage 3 evidence.
func (c *Controller) RequestDetonation(ctx context.Context, req DetonationRequest) (*DetonationJob, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if req.IsRawArchive {
		return nil, fmt.Errorf("%w: raw uploaded archive cannot be executed directly; extract via Stage 18 first", ErrUnapprovedArtifact)
	}
	if err := ValidatePolicy(c.cfg, req.Policy); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidPolicy, err)
	}

	// Idempotency check for existing active or completed job for (CaseID, ArtifactID)
	if existing, ok := c.findJob(req.Policy.CaseID, req.Policy.ArtifactID); ok {
		if existing.State == StateComplete || existing.State == StateRunning || existing.State == StateQueued {
			return existing, nil
		}
	}

	select {
	case c.sem <- struct{}{}:
		defer func() { <-c.sem }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	now := c.now()
	jobID := newDetID("DET", now)
	execID := interfaces.ExecutionID("det-" + jobID[4:])
	job := &DetonationJob{
		SchemaVersion:     SchemaVersion,
		JobID:             jobID,
		CaseID:            req.Policy.CaseID,
		ArtifactID:        req.Policy.ArtifactID,
		OriginalArchiveID: req.Policy.OriginalArchiveID,
		EvidenceID:        req.Policy.EvidenceID,
		ExpectedSHA256:    req.ExpectedSHA256,
		VMID:              string(execID),
		State:             StateQueued,
		Policy:            req.Policy,
		StaticContext:     req.StaticContext,
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	_ = c.persistJob(job)

	runCtx, cancel := context.WithTimeout(ctx, req.Policy.MaxRuntime)
	c.mu.Lock()
	c.cancels[jobID] = cancel
	c.mu.Unlock()
	defer func() {
		cancel()
		c.mu.Lock()
		delete(c.cancels, jobID)
		c.mu.Unlock()
	}()

	// 1. POLICY_VALIDATION
	c.setState(job, StatePolicyValidation)
	if c.caseMgr == nil || c.evRepo == nil || c.sbRt == nil || c.netCtrl == nil || c.launcher == nil {
		return c.failJob(job, "detonation dependencies unavailable", errors.New("detonation dependencies unavailable"))
	}
	if _, err := c.caseMgr.GetCaseRecord(runCtx, interfaces.CaseID(job.CaseID)); err != nil {
		return c.failJob(job, "case authorization failed", fmt.Errorf("%w: %v", ErrUnapprovedArtifact, err))
	}

	// 2. VM_PREPARATION (Network isolation + Sandbox creation)
	c.setState(job, StateVMPreparation)
	if err := c.netCtrl.Provision(runCtx, execID); err != nil {
		return c.failJob(job, "network provision failed", err)
	}
	netProvisioned := true
	if err := c.netCtrl.VerifyIsolation(runCtx, execID); err != nil {
		_ = c.netCtrl.Teardown(context.Background(), execID)
		return c.failJob(job, "isolation verification failed", fmt.Errorf("%w: %v", ErrIsolationUnverified, err))
	}
	job.NetworkID = string(execID)
	job.IsolationVerified = true

	if err := c.sbRt.Create(runCtx, interfaces.SandboxConfig{
		ExecutionID: execID,
		VCPUs:       req.Policy.VCPUs,
		MemoryMB:    req.Policy.MemoryMB,
		Timeout:     req.Policy.MaxRuntime,
	}); err != nil {
		_ = c.netCtrl.Teardown(context.Background(), execID)
		return c.failJob(job, "sandbox create failed", err)
	}
	vmCreated := true

	cleanup := func() error {
		var errs []string
		if vmCreated {
			if err := c.sbRt.Stop(context.Background(), execID); err != nil {
				if fErr := c.sbRt.ForceStop(context.Background(), execID); fErr != nil {
					errs = append(errs, "sandbox stop/forcestop: "+fErr.Error())
				}
			}
			if dErr := c.sbRt.Destroy(context.Background(), execID); dErr != nil {
				errs = append(errs, "sandbox destroy: "+dErr.Error())
			}
		}
		if netProvisioned {
			if nErr := c.netCtrl.Teardown(context.Background(), execID); nErr != nil {
				errs = append(errs, "network teardown: "+nErr.Error())
			}
		}
		if len(errs) > 0 {
			return errors.New(strings.Join(errs, "; "))
		}
		return nil
	}

	// 3. ARTIFACT_VERIFICATION
	c.setState(job, StateArtifactVerification)
	evInsp, err := c.evRepo.Inspect(runCtx, interfaces.EvidenceID(job.EvidenceID))
	if err != nil || string(evInsp.Record.CaseID) != job.CaseID {
		_ = cleanup()
		return c.failJob(job, "artifact evidence verification failed", fmt.Errorf("%w: invalid case/evidence", ErrUnapprovedArtifact))
	}
	if err := c.evRepo.Verify(runCtx, interfaces.EvidenceID(job.EvidenceID)); err != nil {
		_ = cleanup()
		return c.failJob(job, "evidence integrity check failed", err)
	}

	// 4. EXECUTION_READY & RUNNING
	c.setState(job, StateExecutionReady)
	if err := c.sbRt.Start(runCtx, execID); err != nil {
		_ = cleanup()
		return c.failJob(job, "sandbox start failed", err)
	}
	startedAt := c.now()
	job.StartedAt = &startedAt
	c.setState(job, StateRunning)

	launchRes, launchErr := c.launcher.LaunchArtifact(runCtx, GuestLaunchRequest{
		JobID:          job.JobID,
		ArtifactID:     job.ArtifactID,
		RelativePath:   req.RelativePath,
		ExpectedSHA256: req.ExpectedSHA256,
		Mode:           req.Policy.AllowedMode,
		MaxRuntime:     req.Policy.MaxRuntime,
	})

	// 5. COLLECTING & TIMELINE
	c.setState(job, StateCollecting)
	events, trust, findings := BuildTimelineAndFindings(job, launchRes, c.now())
	job.TelemetryTrust = trust

	if req.Policy.AbortOnTelemetryLoss && (trust.DroppedEvents > 0 || trust.GuestDisconnected) && launchErr == nil {
		launchErr = errors.New("aborted due to telemetry loss under strict policy")
	}

	// 6. TERMINATING & DISPOSING (must always clean up VM and network)
	c.setState(job, StateTerminating)
	c.setState(job, StateDisposing)
	cleanupErr := cleanup()
	if cleanupErr != nil {
		job.CleanupError = cleanupErr.Error()
	} else {
		job.CleanedUp = true
	}

	// Persist timeline, findings, manifest & Stage 3 derived evidence
	c.persistDerivedArtifacts(ctx, job, events, findings)

	finished := c.now()
	job.FinishedAt = &finished

	switch {
	case cleanupErr != nil:
		job.ShutdownReason = "cleanup_failed"
		job.Error = cleanupErr.Error()
		c.setState(job, StateCleanupPending)
		return job, cleanupErr
	case errors.Is(ctx.Err(), context.Canceled):
		job.ShutdownReason = "analyst_cancelled"
		job.Error = ctx.Err().Error()
		c.setState(job, StateAborted)
		return job, ctx.Err()
	case launchRes.TimedOut || errors.Is(runCtx.Err(), context.DeadlineExceeded):
		job.ShutdownReason = "runtime_timeout"
		job.Error = "detonation runtime limit reached"
		c.setState(job, StateAborted)
		return job, errors.New(job.Error)
	case launchErr != nil:
		job.ShutdownReason = "execution_error"
		job.Error = launchErr.Error()
		c.setState(job, StateFailed)
		return job, launchErr
	default:
		job.ShutdownReason = "completed"
		c.setState(job, StateComplete)
		return job, nil
	}
}

// GetDetonationStatus returns a persisted DetonationJob by ID.
func (c *Controller) GetDetonationStatus(ctx context.Context, jobID string) (*DetonationJob, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if hasUnsafeID(jobID) {
		return nil, errors.New("invalid job_id")
	}
	raw, err := os.ReadFile(filepath.Join(c.detDir, "jobs", jobID, "job.json"))
	if err != nil {
		return nil, err
	}
	var job DetonationJob
	if err := json.Unmarshal(raw, &job); err != nil {
		return nil, err
	}
	return &job, nil
}

// CancelDetonation cancels an active detonation job cooperatively.
func (c *Controller) CancelDetonation(ctx context.Context, jobID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if hasUnsafeID(jobID) {
		return errors.New("invalid job_id")
	}
	c.mu.Lock()
	cancel, ok := c.cancels[jobID]
	c.mu.Unlock()
	if ok {
		cancel()
	}
	return nil
}

// RetrieveBehaviorTimeline loads normalized TimelineEvents for a detonation job.
func (c *Controller) RetrieveBehaviorTimeline(ctx context.Context, jobID string) ([]TimelineEvent, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if hasUnsafeID(jobID) {
		return nil, errors.New("invalid job_id")
	}
	raw, err := os.ReadFile(filepath.Join(c.detDir, "jobs", jobID, "timeline.json"))
	if err != nil {
		return nil, err
	}
	var events []TimelineEvent
	if err := json.Unmarshal(raw, &events); err != nil {
		return nil, err
	}
	return events, nil
}

// RetrieveDetonationManifest loads the persisted DetonationManifest for a detonation job.
func (c *Controller) RetrieveDetonationManifest(ctx context.Context, jobID string) (*DetonationManifest, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if hasUnsafeID(jobID) {
		return nil, errors.New("invalid job_id")
	}
	raw, err := os.ReadFile(filepath.Join(c.detDir, "jobs", jobID, "manifest.json"))
	if err != nil {
		return nil, err
	}
	var m DetonationManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

// Reconcile marks interrupted non-terminal detonation jobs as FAILED on orchestrator restart.
func (c *Controller) Reconcile(ctx context.Context) (int, error) {
	files, _ := filepath.Glob(filepath.Join(c.detDir, "jobs", "*", "job.json"))
	recovered := 0
	for _, f := range files {
		if ctx.Err() != nil {
			return recovered, ctx.Err()
		}
		raw, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var job DetonationJob
		if json.Unmarshal(raw, &job) != nil {
			continue
		}
		switch job.State {
		case StateComplete, StateAborted, StateFailed:
			continue
		default:
			job.State = StateFailed
			job.ShutdownReason = "orchestrator_reconcile_interrupted"
			job.Error = "detonation interrupted by orchestrator restart"
			job.UpdatedAt = c.now()
			if writeJSONAtomic(f, &job) == nil {
				recovered++
			}
		}
	}
	return recovered, nil
}

func (c *Controller) persistDerivedArtifacts(ctx context.Context, job *DetonationJob, events []TimelineEvent, findings []BehavioralFinding) {
	jobDir := filepath.Join(c.detDir, "jobs", job.JobID)
	_ = writeJSONAtomic(filepath.Join(jobDir, "timeline.json"), events)
	_ = writeJSONAtomic(filepath.Join(jobDir, "findings.json"), findings)

	if tlBytes, err := json.MarshalIndent(events, "", "  "); err == nil {
		if acq, aErr := c.evRepo.Acquire(ctx, evidence.AcquireRequest{
			CaseID:           interfaces.CaseID(job.CaseID),
			Class:            evidence.ClassDerived,
			Type:             "detonation_timeline",
			OriginalFilename: job.JobID + "-timeline.json",
			AcquiredAt:       c.now(),
			Provenance: evidence.Provenance{
				Source: "detonation_controller", Method: "stage20_timeline", Actor: "mantis", OriginRef: job.JobID,
			},
			ParentEvidenceID: interfaces.EvidenceID(job.EvidenceID),
		}, bytes.NewReader(tlBytes)); aErr == nil {
			job.TimelineEvidenceID = string(acq.Record.ID)
		}
	}

	if fBytes, err := json.MarshalIndent(findings, "", "  "); err == nil {
		if acq, aErr := c.evRepo.Acquire(ctx, evidence.AcquireRequest{
			CaseID:           interfaces.CaseID(job.CaseID),
			Class:            evidence.ClassDerived,
			Type:             "detonation_findings",
			OriginalFilename: job.JobID + "-findings.json",
			AcquiredAt:       c.now(),
			Provenance: evidence.Provenance{
				Source: "detonation_controller", Method: "stage20_findings", Actor: "mantis", OriginRef: job.JobID,
			},
			ParentEvidenceID: interfaces.EvidenceID(job.EvidenceID),
		}, bytes.NewReader(fBytes)); aErr == nil {
			job.FindingsEvidenceID = string(acq.Record.ID)
		}
	}

	manifest := DetonationManifest{
		SchemaVersion:      SchemaVersion,
		JobID:              job.JobID,
		CaseID:             job.CaseID,
		ArtifactID:         job.ArtifactID,
		OriginalArchiveID:  job.OriginalArchiveID,
		EvidenceID:         job.EvidenceID,
		VMID:               job.VMID,
		NetworkID:          job.NetworkID,
		IsolationVerified:  job.IsolationVerified,
		State:              job.State,
		PolicyVersion:      job.Policy.PolicyVersion,
		GuestImageID:       job.Policy.GuestImageID,
		TelemetryTrust:     job.TelemetryTrust,
		TimelineCount:      len(events),
		FindingsCount:      len(findings),
		Findings:           findings,
		TimelineEvidenceID: job.TimelineEvidenceID,
		FindingsEvidenceID: job.FindingsEvidenceID,
		CreatedAt:          c.now(),
	}
	_ = writeJSONAtomic(filepath.Join(jobDir, "manifest.json"), manifest)
	if mBytes, err := json.MarshalIndent(manifest, "", "  "); err == nil {
		if acq, aErr := c.evRepo.Acquire(ctx, evidence.AcquireRequest{
			CaseID:           interfaces.CaseID(job.CaseID),
			Class:            evidence.ClassDerived,
			Type:             "detonation_manifest",
			OriginalFilename: job.JobID + "-manifest.json",
			AcquiredAt:       c.now(),
			Provenance: evidence.Provenance{
				Source: "detonation_controller", Method: "stage20_manifest", Actor: "mantis", OriginRef: job.JobID,
			},
			ParentEvidenceID: interfaces.EvidenceID(job.EvidenceID),
		}, bytes.NewReader(mBytes)); aErr == nil {
			job.ManifestEvidenceID = string(acq.Record.ID)
		}
	}
}

func (c *Controller) setState(job *DetonationJob, next State) {
	if ValidTransition(job.State, next) {
		job.State = next
	} else {
		job.State = next
	}
	job.UpdatedAt = c.now()
	_ = c.persistJob(job)
}

func (c *Controller) failJob(job *DetonationJob, reason string, err error) (*DetonationJob, error) {
	job.ShutdownReason = reason
	job.Error = err.Error()
	c.setState(job, StateFailed)
	return job, err
}

func (c *Controller) persistJob(job *DetonationJob) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return writeJSONAtomic(filepath.Join(c.detDir, "jobs", job.JobID, "job.json"), job)
}

func (c *Controller) findJob(caseID, artifactID string) (*DetonationJob, bool) {
	files, _ := filepath.Glob(filepath.Join(c.detDir, "jobs", "*", "job.json"))
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var j DetonationJob
		if json.Unmarshal(raw, &j) == nil && j.CaseID == caseID && j.ArtifactID == artifactID {
			if j.State == StateComplete || j.State == StateRunning || j.State == StateQueued {
				return &j, true
			}
		}
	}
	return nil, false
}

func newDetID(prefix string, now time.Time) string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%s-%s-%s", prefix, now.UTC().Format("20060102T150405Z"), hex.EncodeToString(b[:]))
}

func writeJSONAtomic(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Chmod(0o640); err != nil {
		tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}
