package execution

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/cases"
	"github.com/GAURAVVV30/Mantis/internal/config"
	"github.com/GAURAVVV30/Mantis/internal/evidence"
	"github.com/GAURAVVV30/Mantis/internal/interfaces"
	"github.com/GAURAVVV30/Mantis/internal/logger"
	"github.com/GAURAVVV30/Mantis/internal/network"
	"github.com/GAURAVVV30/Mantis/internal/sandbox"
	"github.com/GAURAVVV30/Mantis/internal/telemetry"
)

var (
	// ErrPreconditionFailed indicates a mandatory security or environment precondition failed.
	ErrPreconditionFailed = errors.New("execution security precondition failed")
	// ErrDuplicateExecution indicates an active execution already exists for the case or ID.
	ErrDuplicateExecution = errors.New("concurrent execution already active for case")
	// ErrInvalidTransition indicates an illegal execution state transition.
	ErrInvalidTransition = errors.New("invalid execution state transition")
	// ErrInvalidRequest indicates a malformed execution request.
	ErrInvalidRequest = errors.New("invalid execution request")
)

// GuestMonitorFunc observes a running sandbox until completion, crash, or ctx cancellation.
type GuestMonitorFunc func(ctx context.Context, job Job, rt sandbox.Runtime) error

// Option customizes Controller behavior for testing or future telemetry hooks.
type Option func(*Controller)

// WithGuestMonitor overrides the default sandbox polling monitor.
func WithGuestMonitor(fn GuestMonitorFunc) Option {
	return func(c *Controller) {
		if fn != nil {
			c.monitorFn = fn
		}
	}
}

// WithTelemetry attaches a Stage 7 telemetry Manager to the execution controller.
func WithTelemetry(tm *telemetry.Manager) Option {
	return func(c *Controller) {
		c.telemetry = tm
	}
}

type activeRun struct {
	cancel context.CancelFunc
	done   chan struct{}
}

// Controller coordinates Stage 6 controlled detonation lifecycles across
// cases, evidence, sandbox runtime, and isolated network controllers.
type Controller struct {
	cfg       config.Config
	log       *slog.Logger
	cases     *cases.Manager
	evidence  evidence.Repository
	sandbox   sandbox.Runtime
	network   network.Controller
	telemetry *telemetry.Manager
	store     *jobStore
	monitorFn GuestMonitorFunc

	mu     sync.Mutex
	active map[interfaces.ExecutionID]*activeRun
}

var _ interfaces.ExecutionController = (*Controller)(nil)

// NewController constructs a Stage 6 execution Controller and reconciles interrupted jobs.
func NewController(
	cfg config.Config,
	log *slog.Logger,
	caseMgr *cases.Manager,
	evStore evidence.Repository,
	sbRuntime sandbox.Runtime,
	netCtrl network.Controller,
	opts ...Option,
) (*Controller, error) {
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid configuration: %w", err)
	}
	if caseMgr == nil || evStore == nil || sbRuntime == nil || netCtrl == nil {
		return nil, errors.New("controller requires non-nil case, evidence, sandbox, and network dependencies")
	}

	store, err := newJobStore(cfg.Storage.ExecutionDir)
	if err != nil {
		return nil, fmt.Errorf("init execution store: %w", err)
	}

	c := &Controller{
		cfg:      cfg,
		log:      logger.WithComponent(log, "execution-controller"),
		cases:    caseMgr,
		evidence: evStore,
		sandbox:  sbRuntime,
		network:  netCtrl,
		store:    store,
		active:   make(map[interfaces.ExecutionID]*activeRun),
	}
	c.monitorFn = c.defaultGuestMonitor
	for _, opt := range opts {
		opt(c)
	}

	return c, nil
}

// Execute implements interfaces.ExecutionController by resolving the case's raw sample evidence
// and launching a bounded controlled execution job.
func (c *Controller) Execute(ctx context.Context, caseID interfaces.CaseID, cfg interfaces.SandboxConfig) (interfaces.ExecutionID, error) {
	evList, err := c.evidence.ListByCase(ctx, caseID)
	if err != nil {
		return "", fmt.Errorf("%w: list case evidence: %v", ErrPreconditionFailed, err)
	}

	var sampleEvID interfaces.EvidenceID
	for _, ev := range evList {
		if ev.Class == evidence.ClassRaw && ev.Type == "sample" {
			sampleEvID = ev.ID
			break
		}
	}
	if sampleEvID == "" {
		return "", fmt.Errorf("%w: no raw sample evidence found for case %s", ErrPreconditionFailed, caseID)
	}

	job, err := c.StartJob(ctx, Request{
		CaseID:     caseID,
		EvidenceID: sampleEvID,
		VCPUs:      cfg.VCPUs,
		MemoryMB:   cfg.MemoryMB,
		Timeout:    cfg.Timeout,
		Actor:      "execution-controller",
	})
	if err != nil {
		return "", err
	}
	return job.ExecutionID, nil
}

// StartJob validates mandatory security preconditions, provisions network & sandbox,
// stages the verified sample, starts the VM, and returns once RUNNING.
func (c *Controller) StartJob(ctx context.Context, req Request) (Job, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	if req.CaseID == "" {
		return Job{}, fmt.Errorf("%w: case_id is required", ErrInvalidRequest)
	}
	if req.EvidenceID == "" {
		return Job{}, fmt.Errorf("%w: evidence_id is required", ErrInvalidRequest)
	}
	actor := req.Actor
	if actor == "" {
		actor = "operator"
	}

	timeout := req.Timeout
	if timeout <= 0 {
		timeout = c.cfg.Execution.DefaultTimeout
	}
	if timeout > c.cfg.Execution.MaxTimeout {
		return Job{}, fmt.Errorf("%w: requested timeout %v exceeds max_timeout %v", ErrPreconditionFailed, timeout, c.cfg.Execution.MaxTimeout)
	}

	vcpus := req.VCPUs
	if vcpus <= 0 {
		vcpus = c.cfg.Sandbox.DefaultVCPUs
	}
	memMB := req.MemoryMB
	if memMB <= 0 {
		memMB = c.cfg.Sandbox.DefaultMemoryMB
	}
	if vcpus > c.cfg.Sandbox.MaxVCPUs || memMB > c.cfg.Sandbox.MaxMemoryMB {
		return Job{}, fmt.Errorf("%w: requested resources (vcpus=%d mem=%dMB) exceed configured limits", ErrPreconditionFailed, vcpus, memMB)
	}

	// Enforce mandatory network isolation (cannot be disabled via execution request).
	if !c.cfg.Network.IsolationRequired {
		return Job{}, fmt.Errorf("%w: network.isolation_required must be true for execution", ErrPreconditionFailed)
	}

	// Check duplicate concurrent execution for the same case.
	if !c.cfg.Execution.AllowConcurrentPerCase {
		existingJobs, err := c.store.ListJobs(ctx)
		if err != nil {
			return Job{}, err
		}
		for _, j := range existingJobs {
			if j.CaseID == req.CaseID && !IsTerminal(j.State) {
				return Job{}, fmt.Errorf("%w: case %s already has active job %s (%s)", ErrDuplicateExecution, req.CaseID, j.ExecutionID, j.State)
			}
		}
	}

	now := time.Now().UTC()
	execID, err := NewExecutionID(now)
	if err != nil {
		return Job{}, err
	}

	job := Job{
		ExecutionID:      execID,
		CaseID:           req.CaseID,
		SourceEvidenceID: req.EvidenceID,
		RuntimeID:        string(execID),
		NetworkID:        string(execID),
		State:            StateCreated,
		Transitions: []StateTransition{{
			From:      "",
			To:        StateCreated,
			Timestamp: now,
			Reason:    "execution requested",
		}},
		VCPUs:     vcpus,
		MemoryMB:  memMB,
		Timeout:   timeout,
		CreatedAt: now,
		UpdatedAt: now,
	}

	jobDir, err := c.store.CreateJob(job)
	if err != nil {
		return Job{}, err
	}
	c.recordAudit(&job, "execution_requested", actor, "success", "", "job created")

	// VALIDATING preconditions (fail closed).
	if err := c.transition(&job, StateValidating, "verifying security preconditions"); err != nil {
		return Job{}, err
	}

	failValidation := func(cause error) (Job, error) {
		job.Error = cause.Error()
		_ = c.transition(&job, StateFailed, cause.Error())
		c.recordAudit(&job, "preconditions_validated", actor, "failure", "", cause.Error())
		return job, cause
	}

	if _, err := c.cases.GetCaseRecord(ctx, req.CaseID); err != nil {
		return failValidation(fmt.Errorf("%w: invalid case %s: %v", ErrPreconditionFailed, req.CaseID, err))
	}

	insp, err := c.evidence.Inspect(ctx, req.EvidenceID)
	if err != nil {
		return failValidation(fmt.Errorf("%w: invalid evidence %s: %v", ErrPreconditionFailed, req.EvidenceID, err))
	}
	if insp.Record.CaseID != req.CaseID {
		return failValidation(fmt.Errorf("%w: evidence %s belongs to case %s, not %s", ErrPreconditionFailed, req.EvidenceID, insp.Record.CaseID, req.CaseID))
	}
	if err := c.evidence.Verify(ctx, req.EvidenceID); err != nil {
		return failValidation(fmt.Errorf("%w: source evidence integrity failed: %v", ErrPreconditionFailed, err))
	}
	job.SourceSHA256 = insp.Record.SHA256
	_ = c.store.SaveJob(job)

	if rep := c.network.CheckPrerequisites(ctx); !rep.Ready {
		return failValidation(fmt.Errorf("%w: network isolation prerequisites not met (%s)", ErrPreconditionFailed, rep.Backend))
	}
	if rep := c.sandbox.CheckPrerequisites(ctx); !rep.Ready {
		return failValidation(fmt.Errorf("%w: sandbox runtime prerequisites not met (%s)", ErrPreconditionFailed, rep.Runtime))
	}
	c.recordAudit(&job, "preconditions_validated", actor, "success", job.SourceSHA256, "case, evidence, network, and sandbox verified")

	// PREPARING: provision network, check isolation, create sandbox, stage sample.
	if err := c.transition(&job, StatePreparing, "provisioning isolated network and sandbox"); err != nil {
		return Job{}, err
	}

	var netProvisioned, sbCreated bool
	cleanupOnPrepareErr := func(targetState State, cause error) (Job, error) {
		job.Error = cause.Error()
		_ = c.transition(&job, StateCleaning, "rolling back failed preparation")
		var cleanErrs []error
		if sbCreated {
			if err := c.sandbox.Destroy(context.Background(), execID); err != nil {
				cleanErrs = append(cleanErrs, err)
			}
		}
		if netProvisioned {
			if err := c.network.Teardown(context.Background(), execID); err != nil {
				cleanErrs = append(cleanErrs, err)
			}
		}
		if err := CleanupStaging(jobDir, execID); err != nil {
			cleanErrs = append(cleanErrs, err)
		}
		if c.telemetry != nil && c.cfg.Telemetry.Enabled {
			_, _ = c.telemetry.StopSession(context.Background(), execID)
			_ = c.telemetry.CleanupSession(execID)
		}
		if len(cleanErrs) > 0 {
			job.CleanupError = errors.Join(cleanErrs...).Error()
		}
		_ = c.transition(&job, targetState, cause.Error())
		c.recordAudit(&job, "execution_failed", actor, "failure", "", cause.Error())
		return job, cause
	}

	if err := c.network.Provision(ctx, execID); err != nil {
		return cleanupOnPrepareErr(StateFailed, fmt.Errorf("provision network: %w", err))
	}
	netProvisioned = true
	c.recordAudit(&job, "network_provisioned", "network-controller", "success", "", "isolated network provisioned")

	if err := c.transition(&job, StateIsolationCheck, "verifying network isolation"); err != nil {
		return cleanupOnPrepareErr(StateFailed, err)
	}
	if err := c.network.VerifyIsolation(ctx, execID); err != nil {
		c.recordAudit(&job, "isolation_verified", "network-controller", "failure", "", err.Error())
		return cleanupOnPrepareErr(StateFailed, fmt.Errorf("verify isolation: %w", err))
	}
	c.recordAudit(&job, "isolation_verified", "network-controller", "success", "", "default-deny isolation verified")

	sbCfg := interfaces.SandboxConfig{
		ExecutionID: execID,
		VCPUs:       vcpus,
		MemoryMB:    memMB,
		Timeout:     timeout,
	}
	if err := c.sandbox.Create(ctx, sbCfg); err != nil {
		return cleanupOnPrepareErr(StateFailed, fmt.Errorf("create sandbox: %w", err))
	}
	sbCreated = true
	c.recordAudit(&job, "runtime_allocated", "sandbox-runtime", "success", "", fmt.Sprintf("vcpus=%d mem_mb=%d", vcpus, memMB))

	staged, err := StageSample(ctx, c.evidence, jobDir, execID, req.EvidenceID, c.cfg.Execution.MaxStagingBytes)
	if err != nil {
		c.recordAudit(&job, "sample_staged", "execution-stager", "failure", "", err.Error())
		return cleanupOnPrepareErr(StateFailed, err)
	}
	job.StagedArtifact = &staged
	c.recordAudit(&job, "sample_staged", "execution-stager", "success", staged.StagedSHA256, fmt.Sprintf("bytes=%d", staged.SizeBytes))

	if err := c.transition(&job, StateReady, "sandbox and staged sample ready"); err != nil {
		return cleanupOnPrepareErr(StateFailed, err)
	}

	if c.telemetry != nil && c.cfg.Telemetry.Enabled {
		if _, _, err := c.telemetry.StartSession(ctx, req.CaseID, execID); err != nil {
			return cleanupOnPrepareErr(StateFailed, fmt.Errorf("start telemetry session: %w", err))
		}
		c.telemetry.IngestHostEvent(execID, "network_boundary", telemetry.CategoryNetwork, "isolation_verified", map[string]string{
			"backend": c.cfg.Network.FirewallBackend,
		})
	}

	// Start sandbox and transition to RUNNING.
	if err := c.sandbox.Start(ctx, execID); err != nil {
		return cleanupOnPrepareErr(StateFailed, fmt.Errorf("start sandbox: %w", err))
	}

	startedAt := time.Now().UTC()
	job.StartedAt = &startedAt
	if err := c.transition(&job, StateRunning, "controlled execution started"); err != nil {
		return cleanupOnPrepareErr(StateFailed, err)
	}
	if c.telemetry != nil && c.cfg.Telemetry.Enabled {
		c.telemetry.IngestHostEvent(execID, "execution_lifecycle", telemetry.CategoryExecution, "execution_started", nil)
		c.telemetry.IngestHostEvent(execID, "host_runtime", telemetry.CategoryRuntime, "sandbox_started", nil)
	}
	c.recordAudit(&job, "execution_started", actor, "success", staged.StagedSHA256, fmt.Sprintf("timeout=%s", timeout))

	runCtx, runCancel := context.WithCancel(context.Background())
	ar := &activeRun{
		cancel: runCancel,
		done:   make(chan struct{}),
	}
	c.mu.Lock()
	c.active[execID] = ar
	c.mu.Unlock()

	go c.superviseRun(runCtx, ar, job, jobDir, actor)

	return job, nil
}

// RunJob starts a controlled execution and waits for it to reach a terminal state.
func (c *Controller) RunJob(ctx context.Context, req Request) (Job, error) {
	job, err := c.StartJob(ctx, req)
	if err != nil {
		return job, err
	}
	return c.Wait(ctx, job.ExecutionID)
}

// Wait blocks until id reaches a terminal state or ctx is canceled (in which case it cancels id).
func (c *Controller) Wait(ctx context.Context, id interfaces.ExecutionID) (Job, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	c.mu.Lock()
	ar, ok := c.active[id]
	c.mu.Unlock()

	if ok {
		select {
		case <-ar.done:
		case <-ctx.Done():
			_ = c.Cancel(context.Background(), id)
			<-ar.done
		}
	}

	return c.store.GetJob(context.Background(), id)
}

// Cancel implements interfaces.ExecutionController and is idempotent.
func (c *Controller) Cancel(ctx context.Context, id interfaces.ExecutionID) error {
	if err := validateExecutionID(id); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidExecutionID, err)
	}

	c.mu.Lock()
	ar, ok := c.active[id]
	c.mu.Unlock()

	if ok {
		ar.cancel()
		select {
		case <-ar.done:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	job, err := c.store.GetJob(ctx, id)
	if err != nil {
		return err
	}
	if IsTerminal(job.State) {
		return nil
	}
	return nil
}

// Status returns the persisted Job state for id.
func (c *Controller) Status(ctx context.Context, id interfaces.ExecutionID) (Job, error) {
	return c.store.GetJob(ctx, id)
}

// List returns all persisted execution jobs newest first.
func (c *Controller) List(ctx context.Context) ([]Job, error) {
	return c.store.ListJobs(ctx)
}

// AuditEvents returns the ordered execution audit trail for id.
func (c *Controller) AuditEvents(ctx context.Context, id interfaces.ExecutionID) ([]AuditEvent, error) {
	return c.store.ReadAudit(ctx, id)
}

// Reconcile recovers any non-terminal persisted jobs left active by a prior crashed controller.
func (c *Controller) Reconcile(ctx context.Context) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	jobs, err := c.store.ListJobs(ctx)
	if err != nil {
		return 0, err
	}

	reconciled := 0
	for _, job := range jobs {
		if IsTerminal(job.State) {
			continue
		}
		c.mu.Lock()
		_, isRunningHere := c.active[job.ExecutionID]
		c.mu.Unlock()
		if isRunningHere {
			continue
		}

		var cleanErrs []error
		if err := c.sandbox.Destroy(ctx, job.ExecutionID); err != nil {
			cleanErrs = append(cleanErrs, err)
		}
		if err := c.network.Teardown(ctx, job.ExecutionID); err != nil {
			cleanErrs = append(cleanErrs, err)
		}
		if err := CleanupStaging(c.store.jobDir(job.ExecutionID), job.ExecutionID); err != nil {
			cleanErrs = append(cleanErrs, err)
		}
		if len(cleanErrs) > 0 {
			job.CleanupError = errors.Join(cleanErrs...).Error()
		}

		now := time.Now().UTC()
		prev := job.State
		job.State = StateFailed
		job.Error = "controller restarted during active execution"
		job.FinishedAt = &now
		job.UpdatedAt = now
		job.Transitions = append(job.Transitions, StateTransition{
			From:      prev,
			To:        StateFailed,
			Timestamp: now,
			Reason:    job.Error,
		})
		if err := c.store.SaveJob(job); err != nil {
			return reconciled, err
		}
		c.recordAudit(&job, "recovery_reconciled", "execution-controller", "recovered", "", job.Error)
		reconciled++
	}
	return reconciled, nil
}

func (c *Controller) superviseRun(runCtx context.Context, ar *activeRun, job Job, jobDir, actor string) {
	defer func() {
		close(ar.done)
		c.mu.Lock()
		delete(c.active, job.ExecutionID)
		c.mu.Unlock()
	}()

	timeoutCtx, cancelTimeout := context.WithTimeout(runCtx, job.Timeout)
	defer cancelTimeout()

	monErr := c.monitorFn(timeoutCtx, job, c.sandbox)

	targetOutcome := StateCompleted
	reason := "execution completed"

	switch {
	case runCtx.Err() != nil:
		targetOutcome = StateCancelled
		reason = "execution cancelled"
		c.recordAudit(&job, "execution_cancelled", actor, "cancelled", "", reason)
	case errors.Is(timeoutCtx.Err(), context.DeadlineExceeded):
		targetOutcome = StateTimedOut
		reason = fmt.Sprintf("execution exceeded timeout (%s)", job.Timeout)
		job.Error = reason
		c.recordAudit(&job, "execution_timed_out", "execution-controller", "timeout", "", reason)
	case monErr != nil:
		targetOutcome = StateFailed
		reason = monErr.Error()
		job.Error = reason
		c.recordAudit(&job, "execution_runtime_error", "sandbox-runtime", "failure", "", reason)
	}

	// STOPPING
	_ = c.transition(&job, StateStopping, "stopping sandbox runtime")
	stopCtx, cancelStop := context.WithTimeout(context.Background(), c.cfg.Sandbox.ShutdownTimeout)
	var stopErr error
	if targetOutcome == StateTimedOut || targetOutcome == StateCancelled {
		stopErr = c.sandbox.ForceStop(stopCtx, job.ExecutionID)
	} else {
		stopErr = c.sandbox.Stop(stopCtx, job.ExecutionID)
	}
	cancelStop()
	if stopErr != nil {
		c.recordAudit(&job, "runtime_stopped", "sandbox-runtime", "failure", "", stopErr.Error())
		if job.Error == "" {
			job.Error = stopErr.Error()
		}
	} else {
		c.recordAudit(&job, "runtime_stopped", "sandbox-runtime", "success", "", "sandbox stopped")
	}

	// COLLECTING
	_ = c.transition(&job, StateCollecting, "registering execution summary artifact")
	if c.telemetry != nil && c.cfg.Telemetry.Enabled {
		c.telemetry.IngestHostEvent(job.ExecutionID, "host_runtime", telemetry.CategoryRuntime, "sandbox_stopped", map[string]string{
			"outcome": string(targetOutcome),
		})
		telStatus, telErr := c.telemetry.StopSession(context.Background(), job.ExecutionID)
		if telErr != nil {
			c.recordAudit(&job, "telemetry_collected", "telemetry-collector", "failure", "", telErr.Error())
			job.CleanupError = fmt.Sprintf("telemetry stop: %v", telErr)
			targetOutcome = StateFailed
		} else {
			if telStatus.RawEvidenceID != "" {
				job.CollectedEvidenceIDs = append(job.CollectedEvidenceIDs, telStatus.RawEvidenceID)
			}
			if telStatus.SummaryEvidenceID != "" {
				job.CollectedEvidenceIDs = append(job.CollectedEvidenceIDs, telStatus.SummaryEvidenceID)
			}
			c.recordAudit(&job, "telemetry_collected", "telemetry-collector", "success", string(telStatus.RawEvidenceID), fmt.Sprintf("events=%d complete=%t", telStatus.AcceptedEvents, telStatus.Loss.Complete))
		}
		_ = c.telemetry.CleanupSession(job.ExecutionID)
	}

	evID, collectErr := c.collectExecutionSummary(context.Background(), &job, targetOutcome)
	if collectErr != nil {
		c.recordAudit(&job, "artifact_collected", "evidence-store", "failure", "", collectErr.Error())
		job.CleanupError = fmt.Sprintf("collect artifact: %v", collectErr)
		targetOutcome = StateFailed
	} else if evID != "" {
		job.CollectedEvidenceIDs = append(job.CollectedEvidenceIDs, evID)
		c.recordAudit(&job, "artifact_collected", "evidence-store", "success", "", string(evID))
	}

	// CLEANING
	_ = c.transition(&job, StateCleaning, "destroying sandbox, network, and staging")
	var cleanErrs []error
	if err := c.sandbox.Destroy(context.Background(), job.ExecutionID); err != nil {
		cleanErrs = append(cleanErrs, fmt.Errorf("destroy sandbox: %w", err))
	}
	if err := c.network.Teardown(context.Background(), job.ExecutionID); err != nil {
		cleanErrs = append(cleanErrs, fmt.Errorf("teardown network: %w", err))
	}
	if err := CleanupStaging(jobDir, job.ExecutionID); err != nil {
		cleanErrs = append(cleanErrs, fmt.Errorf("cleanup staging: %w", err))
	}

	if len(cleanErrs) > 0 {
		combined := errors.Join(cleanErrs...)
		if job.CleanupError != "" {
			job.CleanupError += "; " + combined.Error()
		} else {
			job.CleanupError = combined.Error()
		}
		c.recordAudit(&job, "cleanup_completed", "execution-controller", "failure", "", job.CleanupError)
		targetOutcome = StateFailed
		if job.Error == "" {
			job.Error = "cleanup failed: " + job.CleanupError
		}
	} else {
		c.recordAudit(&job, "cleanup_completed", "execution-controller", "success", "", "sandbox, network, and staging cleaned")
	}

	finished := time.Now().UTC()
	job.FinishedAt = &finished
	_ = c.transition(&job, targetOutcome, reason)
	c.log.Info("execution_job_finished",
		slog.String("execution_id", string(job.ExecutionID)),
		slog.String("case_id", string(job.CaseID)),
		slog.String("state", string(job.State)),
	)
}

func (c *Controller) collectExecutionSummary(ctx context.Context, job *Job, outcome State) (interfaces.EvidenceID, error) {
	summary := map[string]any{
		"schema_version":     "mantis.stage6.execution_summary/v1",
		"execution_id":       job.ExecutionID,
		"case_id":            job.CaseID,
		"source_evidence_id": job.SourceEvidenceID,
		"source_sha256":      job.SourceSHA256,
		"outcome":            outcome,
		"vcpus":              job.VCPUs,
		"memory_mb":          job.MemoryMB,
		"timeout":            job.Timeout.String(),
		"error":              job.Error,
		"recorded_at":        time.Now().UTC(),
	}
	payload, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		return "", err
	}
	payload = append(payload, '\n')
	if int64(len(payload)) > c.cfg.Execution.MaxArtifactBytes {
		return "", errors.New("execution summary exceeds max_artifact_bytes")
	}

	res, err := c.evidence.Acquire(ctx, evidence.AcquireRequest{
		CaseID:           job.CaseID,
		Class:            evidence.ClassDerived,
		Type:             "execution_summary",
		OriginalFilename: fmt.Sprintf("%s-summary.json", job.ExecutionID),
		ParentEvidenceID: job.SourceEvidenceID,
		Provenance: evidence.Provenance{
			Source:    "execution-controller",
			Method:    "controlled_detonation",
			Actor:     "execution-controller",
			OriginRef: string(job.ExecutionID),
		},
	}, bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	return res.Record.ID, nil
}

func (c *Controller) defaultGuestMonitor(ctx context.Context, job Job, rt sandbox.Runtime) error {
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()

	for {
		info, err := rt.Inspect(ctx, job.ExecutionID)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		switch info.State {
		case sandbox.StateStopped, sandbox.StateDestroyed:
			return nil
		case sandbox.StateFailed:
			if info.ExitError != "" {
				return fmt.Errorf("sandbox crashed: %s", info.ExitError)
			}
			return errors.New("sandbox exited in failed state")
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func (c *Controller) transition(job *Job, next State, reason string) error {
	if !ValidTransition(job.State, next) {
		return fmt.Errorf("%w: %s -> %s", ErrInvalidTransition, job.State, next)
	}
	now := time.Now().UTC()
	prev := job.State
	job.State = next
	job.UpdatedAt = now
	job.Transitions = append(job.Transitions, StateTransition{
		From:      prev,
		To:        next,
		Timestamp: now,
		Reason:    reason,
	})
	return c.store.SaveJob(*job)
}

func (c *Controller) recordAudit(job *Job, eventType, actor, result, integrityRef, detail string) {
	evt := AuditEvent{
		ExecutionID:  job.ExecutionID,
		CaseID:       job.CaseID,
		EvidenceID:   job.SourceEvidenceID,
		RuntimeID:    job.RuntimeID,
		EventType:    eventType,
		Timestamp:    time.Now().UTC(),
		Actor:        actor,
		Result:       result,
		IntegrityRef: integrityRef,
		Detail:       detail,
	}
	if err := c.store.AppendAudit(evt); err != nil {
		c.log.Error("append_execution_audit_failed",
			slog.String("execution_id", string(job.ExecutionID)),
			slog.String("event_type", eventType),
			slog.String("error", err.Error()),
		)
	}
}
