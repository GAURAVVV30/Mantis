package kernelprofile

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

// KernelAnalysisRequest requests isolated kernel-targeted dynamic analysis under a specific KernelProfile.
type KernelAnalysisRequest struct {
	Policy          KernelExecutionPolicy `json:"policy"`
	ArtifactPath    string                `json:"artifact_path,omitempty"`
	ArtifactBytes   []byte                `json:"-"`
	RelativePath    string                `json:"relative_path"`
	ExpectedSHA256  string                `json:"expected_sha256"`
	StaticReportRef string                `json:"static_report_ref,omitempty"`
	IsRawArchive    bool                  `json:"is_raw_archive,omitempty"`
}

// Controller orchestrates Stage 21 kernel profile selection, compatibility checks, host-enforced
// VM/network isolation, capability validation, telemetry normalization, cleanup, and provenance.
type Controller struct {
	mu        sync.Mutex
	cfg       config.Config
	kernelDir string
	registry  *Registry
	caseMgr   *cases.Manager
	evRepo    evidence.Repository
	sbRt      sandbox.Runtime
	netCtrl   network.Controller
	runner    GuestKernelRunner
	sem       chan struct{}
	cancels   map[string]context.CancelFunc
	now       func() time.Time
}

// NewController initializes the Stage 21 kernel analysis Controller.
func NewController(
	cfg config.Config,
	registry *Registry,
	caseMgr *cases.Manager,
	evRepo evidence.Repository,
	sbRt sandbox.Runtime,
	netCtrl network.Controller,
	runner GuestKernelRunner,
) (*Controller, error) {
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}
	if registry == nil {
		registry = NewRegistry(cfg)
	}
	kDir := filepath.Clean(strings.TrimSpace(cfg.Storage.KernelDir))
	if err := os.MkdirAll(filepath.Join(kDir, "jobs"), 0o750); err != nil {
		return nil, fmt.Errorf("create kernel analysis dir: %w", err)
	}
	return &Controller{
		cfg:       cfg,
		kernelDir: kDir,
		registry:  registry,
		caseMgr:   caseMgr,
		evRepo:    evRepo,
		sbRt:      sbRt,
		netCtrl:   netCtrl,
		runner:    runner,
		sem:       make(chan struct{}, cfg.Kernel.MaxConcurrentJobs),
		cancels:   make(map[string]context.CancelFunc),
		now:       func() time.Time { return time.Now().UTC() },
	}, nil
}

// ListKernelProfiles returns all registered immutable kernel analysis profiles.
func (c *Controller) ListKernelProfiles() []KernelProfile {
	return c.registry.ListProfiles()
}

// GetKernelProfile returns an immutable copy of a registered kernel analysis profile.
func (c *Controller) GetKernelProfile(profileID string) (KernelProfile, error) {
	return c.registry.GetProfile(profileID)
}

// RequestKernelAnalysis validates profile, compatibility, policy, and isolation, then runs bounded
// kernel analysis inside a disposable microVM and persists Stage 3 derived evidence.
func (c *Controller) RequestKernelAnalysis(ctx context.Context, req KernelAnalysisRequest) (*KernelAnalysisJob, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if req.IsRawArchive {
		return nil, fmt.Errorf("%w: raw uploaded archive cannot be analyzed directly; extract via Stage 18 first", ErrUnapprovedArtifact)
	}

	profileID := strings.TrimSpace(req.Policy.ProfileID)
	if profileID == "" {
		profileID = c.cfg.Kernel.DefaultProfileID
		req.Policy.ProfileID = profileID
	}
	prof, err := c.registry.GetProfile(profileID)
	if err != nil {
		return nil, err
	}
	if err := ValidatePolicy(c.cfg, prof, req.Policy); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidPolicy, err)
	}

	// Idempotency for existing active or completed job
	if existing, ok := c.findJob(req.Policy.CaseID, req.Policy.ArtifactID, prof.ProfileID); ok {
		return existing, nil
	}

	select {
	case c.sem <- struct{}{}:
		defer func() { <-c.sem }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	if c.caseMgr == nil || c.evRepo == nil || c.sbRt == nil || c.netCtrl == nil || c.runner == nil {
		return nil, errors.New("kernel analysis controller dependencies are not fully configured")
	}
	if _, err := c.caseMgr.GetCase(ctx, interfaces.CaseID(req.Policy.CaseID)); err != nil {
		return nil, fmt.Errorf("%w: invalid case_id %q: %v", ErrUnapprovedArtifact, req.Policy.CaseID, err)
	}
	if err := c.evRepo.Verify(ctx, interfaces.EvidenceID(req.Policy.EvidenceID)); err != nil {
		return nil, fmt.Errorf("%w: evidence verification failed for %q: %v", ErrUnapprovedArtifact, req.Policy.EvidenceID, err)
	}

	now := c.now()
	jobID := newKernelID("kjob", now)
	vmID := newKernelID("kvm", now)
	job := &KernelAnalysisJob{
		SchemaVersion:     SchemaVersion,
		JobID:             jobID,
		CaseID:            req.Policy.CaseID,
		ArtifactID:        req.Policy.ArtifactID,
		EvidenceID:        req.Policy.EvidenceID,
		OriginalArchiveID: req.Policy.OriginalArchiveID,
		StaticReportRef:   req.StaticReportRef,
		ExpectedSHA256:    req.ExpectedSHA256,
		VMID:              vmID,
		NetworkID:         vmID,
		State:             StateQueued,
		ProfileSnapshot:   prof, // Immutable snapshot locked at job creation
		ProfileConfigHash: prof.ConfigHash,
		Policy:            req.Policy,
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	_ = c.persistJob(job)

	// 1. Profile validation
	c.setState(job, StateProfileValidation)

	// 2. Genuine kernel compatibility check
	c.setState(job, StateCompatibilityCheck)
	var compat CompatibilityReport
	switch {
	case strings.TrimSpace(req.ArtifactPath) != "":
		var cErr error
		compat, cErr = InspectCompatibility(ctx, req.ArtifactPath, prof)
		if cErr != nil {
			return c.failJob(job, cErr)
		}
	case len(req.ArtifactBytes) > 0:
		compat = InspectCompatibilityReader(ctx, bytes.NewReader(req.ArtifactBytes), prof)
	default:
		compat = CompatibilityReport{
			Compatible:     true,
			ArtifactClass:  ClassUnknownKernel,
			DetectedFormat: "unspecified",
			Limitations:    []string{"No artifact bytes or path provided for static ELF/modinfo compatibility inspection."},
		}
	}
	job.Compatibility = compat
	if (c.cfg.Kernel.RequireCompatibilityCheck || req.Policy.RequireCompatibilityMatch) && !compat.Compatible {
		return c.failJob(job, fmt.Errorf("%w: %s", ErrIncompatibleArtifact, strings.Join(compat.MismatchReasons, "; ")))
	}

	// 3. VM & network preparation (fail-closed isolation)
	c.setState(job, StateVMPreparation)
	execID := interfaces.ExecutionID(vmID)
	if err := c.netCtrl.Provision(ctx, execID); err != nil {
		return c.failJob(job, fmt.Errorf("network provision failed: %w", err))
	}
	if err := c.netCtrl.VerifyIsolation(ctx, execID); err != nil {
		_ = c.netCtrl.Teardown(context.Background(), execID)
		return c.failJob(job, fmt.Errorf("%w: %v", ErrIsolationUnverified, err))
	}
	job.IsolationVerified = true

	sbCfg := interfaces.SandboxConfig{
		ExecutionID: execID,
		VCPUs:       req.Policy.VCPUs,
		MemoryMB:    req.Policy.MemoryMB,
		Timeout:     req.Policy.MaxRuntime,
	}
	if err := c.sbRt.Create(ctx, sbCfg); err != nil {
		_ = c.netCtrl.Teardown(context.Background(), execID)
		return c.failJob(job, fmt.Errorf("sandbox create failed: %w", err))
	}
	_ = c.sbRt.Configure(ctx, execID, sandbox.BootAssets{
		KernelPath: prof.KernelPath,
		RootfsPath: prof.RootfsPath,
		KernelArgs: prof.KernelArgs,
	})
	if err := c.sbRt.Start(ctx, execID); err != nil {
		_ = c.sbRt.Destroy(context.Background(), execID)
		_ = c.netCtrl.Teardown(context.Background(), execID)
		return c.failJob(job, fmt.Errorf("sandbox start failed: %w", err))
	}

	// 4. Instrumentation capability validation (pre-execution check against profile)
	c.setState(job, StateInstrumentationValidation)
	capRep, capErr := EvaluateCapabilities(prof, req.Policy.RequiredInstrumentation, nil)
	job.Instrumentation = capRep
	if capErr != nil {
		c.disposeVM(job, execID)
		return c.failJob(job, capErr)
	}

	// 5. Controlled execution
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

	started := c.now()
	job.StartedAt = &started
	c.setState(job, StateExecution)

	res, runErr := c.runner.RunKernelAnalysis(runCtx, GuestKernelRequest{
		JobID:          jobID,
		ProfileID:      prof.ProfileID,
		ArtifactID:     req.Policy.ArtifactID,
		RelativePath:   req.RelativePath,
		ExpectedSHA256: req.ExpectedSHA256,
		Mode:           req.Policy.AllowedMode,
		MaxRuntime:     req.Policy.MaxRuntime,
	})

	// 6. Telemetry collection & post-probe capability update
	c.setState(job, StateTelemetryCollection)
	if res.Probe != nil {
		updatedCap, probeErr := EvaluateCapabilities(prof, req.Policy.RequiredInstrumentation, res.Probe)
		job.Instrumentation = updatedCap
		if probeErr != nil && runErr == nil {
			runErr = probeErr
		}
	}

	// 7. Host-controlled termination & disposal (never trust guest to clean itself)
	c.setState(job, StateTermination)
	c.setState(job, StateDisposal)
	cleanupErr := c.disposeVM(job, execID)

	finished := c.now()
	job.FinishedAt = &finished

	cancelled := errors.Is(ctx.Err(), context.Canceled) || errors.Is(runCtx.Err(), context.Canceled)
	job.Integrity = EvaluateIntegrity(job, res, finished)
	job.Failure = ClassifyCrashOrFailure(res, runErr, cancelled)

	events, findings := NormalizeKernelTelemetry(job, res, job.Integrity, job.Failure, finished)

	switch {
	case cleanupErr != nil:
		job.CleanupError = cleanupErr.Error()
		job.Error = cleanupErr.Error()
		c.setState(job, StateCleanupPending)
		c.persistDerivedArtifacts(ctx, job, events, findings)
		return job, cleanupErr
	case cancelled || res.TimedOut || (req.Policy.AbortOnTelemetryLoss && (res.AgentDisconnected || res.DroppedEvents > 0)):
		if runErr != nil {
			job.Error = runErr.Error()
		}
		c.setState(job, StateAborted)
	case res.KernelPanic || res.UnexpectedReboot || res.AgentDisconnected || res.DroppedEvents > 0:
		if runErr != nil {
			job.Error = runErr.Error()
		}
		c.setState(job, StatePartial)
	case runErr != nil:
		job.Error = runErr.Error()
		c.setState(job, StateFailed)
	default:
		c.setState(job, StateComplete)
	}

	c.persistDerivedArtifacts(ctx, job, events, findings)
	_ = c.persistJob(job)
	if job.State == StateFailed && runErr != nil {
		return job, runErr
	}
	return job, nil
}

// GetKernelAnalysisStatus loads persisted job status.
func (c *Controller) GetKernelAnalysisStatus(ctx context.Context, jobID string) (*KernelAnalysisJob, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if hasUnsafeID(jobID) {
		return nil, errors.New("invalid job_id")
	}
	raw, err := os.ReadFile(filepath.Join(c.kernelDir, "jobs", jobID, "job.json"))
	if err != nil {
		return nil, err
	}
	var job KernelAnalysisJob
	if err := json.Unmarshal(raw, &job); err != nil {
		return nil, err
	}
	return &job, nil
}

// CancelKernelAnalysis cancels an active kernel analysis job.
func (c *Controller) CancelKernelAnalysis(ctx context.Context, jobID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if hasUnsafeID(jobID) {
		return errors.New("invalid job_id")
	}
	c.mu.Lock()
	cancel, ok := c.cancels[jobID]
	c.mu.Unlock()
	if ok && cancel != nil {
		cancel()
		return nil
	}
	job, err := c.GetKernelAnalysisStatus(ctx, jobID)
	if err != nil {
		return err
	}
	if job.State == StateComplete || job.State == StatePartial || job.State == StateAborted || job.State == StateFailed {
		return fmt.Errorf("job %s already in terminal state %s", jobID, job.State)
	}
	return nil
}

// RetrieveKernelTelemetry loads normalized KernelTelemetryEvents for a job.
func (c *Controller) RetrieveKernelTelemetry(ctx context.Context, jobID string) ([]KernelTelemetryEvent, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if hasUnsafeID(jobID) {
		return nil, errors.New("invalid job_id")
	}
	raw, err := os.ReadFile(filepath.Join(c.kernelDir, "jobs", jobID, "telemetry.json"))
	if err != nil {
		return nil, err
	}
	var events []KernelTelemetryEvent
	if err := json.Unmarshal(raw, &events); err != nil {
		return nil, err
	}
	return events, nil
}

// RetrieveKernelManifest loads the persisted KernelAnalysisManifest for a job.
func (c *Controller) RetrieveKernelManifest(ctx context.Context, jobID string) (*KernelAnalysisManifest, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if hasUnsafeID(jobID) {
		return nil, errors.New("invalid job_id")
	}
	raw, err := os.ReadFile(filepath.Join(c.kernelDir, "jobs", jobID, "manifest.json"))
	if err != nil {
		return nil, err
	}
	var m KernelAnalysisManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

// Reconcile marks interrupted non-terminal kernel analysis jobs as FAILED on orchestrator restart.
func (c *Controller) Reconcile(ctx context.Context) (int, error) {
	files, _ := filepath.Glob(filepath.Join(c.kernelDir, "jobs", "*", "job.json"))
	recovered := 0
	for _, f := range files {
		if ctx.Err() != nil {
			return recovered, ctx.Err()
		}
		raw, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var job KernelAnalysisJob
		if json.Unmarshal(raw, &job) != nil {
			continue
		}
		switch job.State {
		case StateComplete, StatePartial, StateAborted, StateFailed:
			continue
		default:
			job.State = StateFailed
			job.Error = "kernel analysis interrupted by orchestrator restart"
			job.UpdatedAt = c.now()
			if writeJSONAtomic(f, &job) == nil {
				recovered++
			}
		}
	}
	return recovered, nil
}

func (c *Controller) disposeVM(job *KernelAnalysisJob, execID interfaces.ExecutionID) error {
	cleanCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var errs []error
	if err := c.sbRt.Stop(cleanCtx, execID); err != nil {
		if fErr := c.sbRt.ForceStop(cleanCtx, execID); fErr != nil {
			errs = append(errs, fmt.Errorf("force_stop: %w", fErr))
		}
	}
	if err := c.sbRt.Destroy(cleanCtx, execID); err != nil {
		errs = append(errs, fmt.Errorf("destroy: %w", err))
	}
	if err := c.netCtrl.Teardown(cleanCtx, execID); err != nil {
		errs = append(errs, fmt.Errorf("teardown: %w", err))
	}
	if len(errs) == 0 {
		job.CleanedUp = true
		return nil
	}
	return errors.Join(errs...)
}

func (c *Controller) persistDerivedArtifacts(ctx context.Context, job *KernelAnalysisJob, events []KernelTelemetryEvent, findings []KernelFinding) {
	jobDir := filepath.Join(c.kernelDir, "jobs", job.JobID)
	_ = writeJSONAtomic(filepath.Join(jobDir, "telemetry.json"), events)
	_ = writeJSONAtomic(filepath.Join(jobDir, "findings.json"), findings)

	if tlBytes, err := json.MarshalIndent(events, "", "  "); err == nil {
		if acq, aErr := c.evRepo.Acquire(ctx, evidence.AcquireRequest{
			CaseID:           interfaces.CaseID(job.CaseID),
			Class:            evidence.ClassDerived,
			Type:             "kernel_telemetry",
			OriginalFilename: job.JobID + "-telemetry.json",
			AcquiredAt:       c.now(),
			Provenance: evidence.Provenance{
				Source: "kernel_analysis_controller", Method: "stage21_telemetry", Actor: "mantis", OriginRef: job.JobID,
			},
			ParentEvidenceID: interfaces.EvidenceID(job.EvidenceID),
		}, bytes.NewReader(tlBytes)); aErr == nil {
			job.TelemetryEvidenceID = string(acq.Record.ID)
		}
	}

	if fBytes, err := json.MarshalIndent(findings, "", "  "); err == nil {
		if acq, aErr := c.evRepo.Acquire(ctx, evidence.AcquireRequest{
			CaseID:           interfaces.CaseID(job.CaseID),
			Class:            evidence.ClassDerived,
			Type:             "kernel_findings",
			OriginalFilename: job.JobID + "-findings.json",
			AcquiredAt:       c.now(),
			Provenance: evidence.Provenance{
				Source: "kernel_analysis_controller", Method: "stage21_findings", Actor: "mantis", OriginRef: job.JobID,
			},
			ParentEvidenceID: interfaces.EvidenceID(job.EvidenceID),
		}, bytes.NewReader(fBytes)); aErr == nil {
			job.FindingsEvidenceID = string(acq.Record.ID)
		}
	}

	manifest := KernelAnalysisManifest{
		SchemaVersion:       SchemaVersion,
		JobID:               job.JobID,
		CaseID:              job.CaseID,
		ArtifactID:          job.ArtifactID,
		EvidenceID:          job.EvidenceID,
		StaticReportRef:     job.StaticReportRef,
		ProfileID:           job.ProfileSnapshot.ProfileID,
		ProfileConfigHash:   job.ProfileConfigHash,
		KernelVersion:       job.ProfileSnapshot.KernelVersion,
		KernelBuildID:       job.ProfileSnapshot.KernelBuildID,
		GuestImageSHA256:    job.ProfileSnapshot.GuestImageSHA256,
		VMID:                job.VMID,
		NetworkID:           job.NetworkID,
		IsolationVerified:   job.IsolationVerified,
		State:               job.State,
		Compatibility:       job.Compatibility,
		Instrumentation:     job.Instrumentation,
		Integrity:           job.Integrity,
		Failure:             job.Failure,
		TelemetryCount:      len(events),
		FindingsCount:       len(findings),
		Findings:            findings,
		TelemetryEvidenceID: job.TelemetryEvidenceID,
		FindingsEvidenceID:  job.FindingsEvidenceID,
		CreatedAt:           c.now(),
	}
	_ = writeJSONAtomic(filepath.Join(jobDir, "manifest.json"), manifest)
	if mBytes, err := json.MarshalIndent(manifest, "", "  "); err == nil {
		if acq, aErr := c.evRepo.Acquire(ctx, evidence.AcquireRequest{
			CaseID:           interfaces.CaseID(job.CaseID),
			Class:            evidence.ClassDerived,
			Type:             "kernel_manifest",
			OriginalFilename: job.JobID + "-manifest.json",
			AcquiredAt:       c.now(),
			Provenance: evidence.Provenance{
				Source: "kernel_analysis_controller", Method: "stage21_manifest", Actor: "mantis", OriginRef: job.JobID,
			},
			ParentEvidenceID: interfaces.EvidenceID(job.EvidenceID),
		}, bytes.NewReader(mBytes)); aErr == nil {
			job.ManifestEvidenceID = string(acq.Record.ID)
		}
	}
}

func (c *Controller) setState(job *KernelAnalysisJob, next State) {
	job.State = next
	job.UpdatedAt = c.now()
	_ = c.persistJob(job)
}

func (c *Controller) failJob(job *KernelAnalysisJob, err error) (*KernelAnalysisJob, error) {
	job.Error = err.Error()
	c.setState(job, StateFailed)
	return job, err
}

func (c *Controller) persistJob(job *KernelAnalysisJob) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return writeJSONAtomic(filepath.Join(c.kernelDir, "jobs", job.JobID, "job.json"), job)
}

func (c *Controller) findJob(caseID, artifactID, profileID string) (*KernelAnalysisJob, bool) {
	files, _ := filepath.Glob(filepath.Join(c.kernelDir, "jobs", "*", "job.json"))
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var j KernelAnalysisJob
		if json.Unmarshal(raw, &j) == nil && j.CaseID == caseID && j.ArtifactID == artifactID && j.ProfileSnapshot.ProfileID == profileID {
			if j.State == StateComplete || j.State == StatePartial || j.State == StateExecution || j.State == StateQueued {
				return &j, true
			}
		}
	}
	return nil, false
}

func newKernelID(prefix string, now time.Time) string {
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
