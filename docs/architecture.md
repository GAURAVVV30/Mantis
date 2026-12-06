# MANTIS Architecture Baseline

## 1. Overview

**MANTIS** (**M**alware **A**nalysis & **N**etwork **T**hreat **I**nvestigation **S**ystem) is a local-first, offline-capable, single-host malware analysis and forensic investigation platform written in Go.

This document records the **Stage 0 baseline audit** and the **Stage 1 foundation architecture**. Any future stage components shown in the target logical architecture are **NOT_STARTED** unless explicitly marked otherwise in [component-status.md](component-status.md).

## 2. Stage 0 Repository Baseline Audit

Inspected state prior to Stage 1 implementation:

- **Branch:** `main` (tracking `origin/main`)
- **HEAD commit:** `204e330` (`first commit`)
- **Working tree:** Clean
- **Existing files:**
  - `README.md` (1 line: `# Mantis`)
- **Existing Go modules / packages:** None (`go.mod` absent)
- **Existing tests:** None
- **Go toolchain available on host:** `go1.27.4 linux/amd64`, `gofmt`, `make`, `git`

### Baseline Deviation & Discrepancy Notes

1. **Empty implementation baseline:** Prior to Stage 1, no Go source code, configuration files, documentation (beyond `README.md`), or test suites existed in the repository.
2. **CLI command naming note:** The Stage 1 specification lists `maa version`, `maa config validate`, `maa doctor`, and `maa serve`, whereas the repository directory specification defines `cmd/mantis/main.go`. To preserve the repository structure and project identity, the binary is built from `cmd/mantis` as `mantis` and implements the exact subcommands (`version`, `config validate`, `doctor`, `serve`).

## 3. Target Logical Architecture (Architectural Contract)

The normative multi-stage architecture for MANTIS is:

```text
                         MANTIS
                           |
             +-------------+-------------+
             |                           |
       Go Orchestrator              Analyst CLI/API
             |
      +------+---------------------------+
      |                                  |
  Case Manager                     Workflow Engine
      |                                  |
  Sample Ingestion                 Sandbox Manager
      |                                  |
  Evidence Store                   Execution Controller
                                         |
                              +----------+----------+
                              |                     |
                         Firecracker              INetSim
                          microVM             Network Simulator
                              |
                    +---------+----------+
                    |                    |
               Malware Process      Telemetry Agent
                    |                    |
                    +---------+----------+
                              |
                      Telemetry Channel
                       virtio-vsock
                              |
                    Host-side Collector
                              |
                  Normalization & Correlation
                              |
               +--------------+--------------+
               |                             |
         Threat Intelligence             AI Analyzer
               |                             |
         MITRE ATT&CK                Local LLM + RAG
               |                             |
               +--------------+--------------+
                              |
                    Evidence Correlation
                              |
                     Risk Assessment
                              |
                     Report Generator
                              |
                    XML Forensic Report
```

### Architectural Constraints

- **Go** is the orchestration and integration layer.
- **Firecracker** is the primary microVM runtime; **Kata Containers** is a non-default alternative only if explicitly approved.
- **INetSim** operates inside an isolated analysis network.
- **Local AI** (Ollama or llama.cpp) operates in the management/analysis environment with local-first, offline operation.
- **Malware never executes on the host.**
- **Host/guest communication** uses narrowly scoped channels (`virtio-vsock`, Unix Domain Sockets).
- **XML forensic reports** must be schema-validated and grounded in preserved evidence.

## 4. Stage 1 Foundation Architecture

Stage 1 establishes only the Go application foundation without sandbox, execution, network simulation, telemetry, AI, or XML reporting implementations:

- `cmd/mantis/main.go`: Thin entrypoint passing OS args and environment into `internal/cli`.
- `internal/cli/root.go`: Subcommand router (`version`, `config validate`, `doctor`, `serve`) and global flags (`--config`, `--log-level`, `--log-format`).
- `internal/config/`: Typed configuration model (`config.go`), YAML + environment loader (`loader.go`), and strict validation (`validation.go`).
- `internal/logger/logger.go`: Structured `log/slog` logger factory supporting JSON and text formats and log levels.
- `internal/app/`: Orchestrator application container (`app.go`) and explicit lifecycle state machine (`lifecycle.go`) with ordered startup and reverse-order graceful shutdown.
- `internal/health/health.go`: HTTP health (`/healthz`) and readiness (`/readyz`) handlers backed by registered check functions.
- `internal/platform/signals.go`: OS signal handling (`SIGINT`, `SIGTERM`) for graceful shutdown.
- `internal/interfaces/contracts.go`: Minimal interface contracts for Stages 2–12 so future modules can bind cleanly without coupling.

## 5. Stage 2 Sample Ingestion & Case Management Architecture

Stage 2 implements safe sample acquisition and forensic case registration without executing samples or introducing Stage 3+ evidence/sandbox components:

- `internal/sample/`:
  - `identify.go`: Passive magic-byte header identification (up to 512 bytes) and display-only filename sanitization.
  - `store.go`: Streaming SHA-256 hashing, temporary staging in `storage.temp_dir`, configurable byte limits (`ingestion.max_sample_bytes`), content-addressed read-only (`0400`) persistence under `<samples_dir>/<sha256[:2]>/<sha256>`, and non-overwrite duplicate preservation.
- `internal/cases/`:
  - `case.go`: Collision-resistant `CASE-YYYYMMDD-<hex>` IDs, explicit case lifecycle states (`registered`, `duplicate`, `queued`, `archived`, `failed`) with validated transitions, and Stage 2 ingestion manifests.
  - `manager.go`: Thread-safe file-backed case repository (`<cases_dir>/records/<case_id>.json`) and SHA-256 duplicate index (`<cases_dir>/by-hash/<sha256>.json`), implementing `interfaces.CaseManager`.
- `internal/ingest/ingest.go`: Orchestrates input path validation (traversal/NUL/symlink/regular-file checks, optional `allowed_base_dir` confinement, `O_NOFOLLOW`), streaming ingestion into `sample.Store`, case registration in `cases.Manager`, and structured `log/slog` audit events, implementing `interfaces.SampleIngestor`.
- `internal/cli/root.go`: Exposes `mantis sample ingest <path>`, `mantis case list`, and `mantis case get <case-id>`.

See [stage2-ingestion.md](stage2-ingestion.md) for detailed Stage 2 behavior and contracts.

## 6. Stage 3 Evidence Storage & Provenance Architecture

Stage 3 adds verifiable forensic evidence storage and chain-of-custody tracking independent of any future sandbox runtime:

- `internal/evidence/`:
  - `model.go`: Defines `Record` (`mantis.stage3.evidence/v1`), `Class` (`raw` vs `derived`), `Provenance`, `State` (`acquired`, `verified`, `finalized`, `corrupted`), `VerificationStatus`, `CustodyEvent`, and `Manifest` (`mantis.stage3.manifest/v1`).
  - `store.go`: Local filesystem vault (`blobs/raw/`, `blobs/derived/`, `records/`, `custody/`) implementing `interfaces.EvidenceStore` (`Put`, `Verify`) and `evidence.Repository` (`Acquire`, `Retrieve`, `Export`, `VerifyReport`, `Finalize`, `Inspect`, `ListByCase`, `ListAll`, `Manifest`).
  - `custody.go`: Append-only hash-chained JSONL custody log (`Sequence`, `PrevIntegrityRef`, `EventHash`) recording `acquired`, `registered`, `verified`, `retrieved`, `exported`, and `finalized` events.
- `internal/ingest/ingest.go`: Automatically registers ingested samples as `raw` evidence (`Type: "sample"`) in `evidence.Store`, linking `CaseID` and recording initial `acquired` and `registered` custody events.
- `internal/cli/root.go`: Exposes `mantis evidence list`, `inspect`, `verify`, `manifest`, and `finalize`.

## 7. Stage 4 Sandbox Runtime & Firecracker Architecture

Stage 4 implements the microVM runtime abstraction and Firecracker adapter without introducing networking (Stage 5), sample transfer/detonation (Stage 6), or telemetry (Stage 7):

- `internal/sandbox/`:
  - `model.go` & `runtime.go`: Defines `State` (`created`, `configured`, `starting`, `running`, `stopping`, `stopped`, `failed`, `destroyed`), `ValidTransition`, `ResourceLimits`, `BootAssets`, `InstanceInfo`, `PrerequisiteReport`, `RuntimeStatus`, and `sandbox.Runtime` extending `interfaces.SandboxRuntime`.
  - `prerequisites.go`: Passive host verification for `/dev/kvm` R/W access, `firecracker` binary, optional `jailer` binary, trusted kernel/rootfs assets, and `runtime_dir` (fail-closed; never falls back to weaker isolation).
  - `overlay.go`: Per-instance workspace `<runtime_dir>/instances/<execution_id>/` (`0700`) with `.mantis-owner.json` ownership verification, disposable writable rootfs copy (`rootfs.ext4`, `0600`) from read-only base rootfs, and Linux `sun_path` (`<= 107` bytes) socket validation.
  - `apiclient.go`: Unix-domain-socket-only HTTP client (`net.DialContext("unix", ...)`), socket `0600`/non-symlink verification, and Firecracker REST API calls (`/machine-config`, `/boot-source`, `/drives/rootfs`, `/actions`).
  - `process.go`: Controlled process supervision (`OSProcessRunner`) with stripped `PATH`-only environment, `Setpgid: true` process-group isolation, and `BuildFirecrackerArgs` / `BuildJailerArgs`.
  - `firecracker.go`: `FirecrackerRuntime` implementing `Create`, `Configure`, `Start`, `Inspect`, `Stop`, `ForceStop`, `Destroy`, `CheckPrerequisites`, and `Status`, with unexpected-exit monitoring and bounded startup/shutdown timeouts.
- `internal/cli/root.go`: Exposes `mantis sandbox check` and `mantis sandbox status`.

## 8. Stage 5 Network Isolation & INetSim Architecture

Stage 5 implements per-instance default-deny network isolation and supervised INetSim simulation without introducing sample execution (Stage 6) or telemetry (Stage 7):

- **Topology:** Each `ExecutionID` receives a dedicated `/30` point-to-point subnet carved from `network.subnet_cidr` (`.1` simulation IP, `.2` guest IP), an isolated Linux network namespace (`<prefix>_ns_<8hex>`), a TAP interface (`mt_<8hex>`), and an ownership-marked workspace (`<network_dir>/instances/<execution_id>/.mantis-net-owner.json`).
- **Firewall (`internal/network/firewall.go`):** Single-backend `nftables` (`inet <prefix>_iso_<8hex>`) applied inside the instance namespace via `nft -f -` without flushing global host rules. Enforces `policy drop` on `input`, `forward`, and `output`, permitting only allowlisted `AllowedServices` (`dns`, `http`, `https`, `smtp`, `ftp`) between `GuestIP` and `SimulationIP`.
- **INetSim (`internal/network/inetsim.go`):** Generates an isolated `inetsim.conf` bound strictly to `SimulationIP` and supervises INetSim inside the instance namespace with bounded startup/shutdown timeouts.
- **Controller (`internal/network/manager.go`):** `IsolationManager` implements `interfaces.NetworkController` (`Provision`, `VerifyIsolation`, `Teardown`) and `network.Controller` (`Inspect`, `VerifyReport`, `CheckPrerequisites`, `Status`).
- **CLI (`internal/cli/root.go`):** Exposes `mantis network check` and `mantis network status`.

## 9. Stage 6 Execution Controller & Detonation Lifecycle Architecture

Stage 6 coordinates controlled execution across `cases`, `evidence`, `sandbox`, and `network` without introducing Stage 7+ telemetry, AI, or reporting:

- `internal/execution/`:
  - `model.go`: Defines the 13-state lifecycle (`CREATED` → `VALIDATING` → `PREPARING` → `ISOLATION_CHECK` → `READY` → `RUNNING` → `STOPPING` → `COLLECTING` → `CLEANING` → `COMPLETED` | `FAILED` | `CANCELLED` | `TIMED_OUT`), legal transition rules (`ValidTransition`), `Job`, `StagedArtifact`, and `AuditEvent`.
  - `staging.go`: Safe sample staging (`StageSample`, `CleanupStaging`) that verifies source evidence SHA-256, streams immutable bytes into `<execution_dir>/jobs/<exec_id>/staging/sample.bin` (`0400`), re-verifies SHA-256, and cleans up on failure.
  - `store.go`: Atomic job persistence (`job.json`), `.mantis-exec-owner.json` ownership markers, and append-only `audit.jsonl` event logs.
  - `controller.go`: `Controller` implementing `interfaces.ExecutionController` (`Execute`, `Cancel`) plus `StartJob`, `RunJob`, `Wait`, `Status`, `List`, `AuditEvents`, and `Reconcile` (recovers interrupted non-terminal jobs on controller restart as `FAILED` and cleans owned resources).
- `internal/cli/root.go`: Exposes `mantis execution start`, `status`, `cancel`, and `list`.

## 10. Stage 7 Telemetry & Behavioral Monitoring Architecture

Stage 7 adds bounded, execution-scoped telemetry collection without introducing Stage 8+ correlation, threat intel, AI, or reporting:

- `internal/telemetry/`:
  - `model.go`: Versioned schema (`mantis.stage7.telemetry/v1`), strict `GuestFrame` validation (`message_type == "telemetry_event"`, bounded metadata/strings, rejecting unknown commands), `TrustLevel` (`host_observed` vs `guest_untrusted`), and `LossSummary` (`dropped_buffer_full`, `dropped_rate_limit`, `dropped_disk_limit`, `rejected_malformed`, `rejected_oversized`, `rejected_auth`, `source_errors`, `complete`).
  - `sources.go`: `SourceCatalog` documenting `host_runtime`, `network_boundary`, `execution_lifecycle`, and `guest_vsock` with mechanisms, required permissions, tamperability, and blind spots.
  - `transport.go`: Per-session `guest.sock` (`0600`, `sun_path <= 107` bytes) authenticated via 32-byte random per-session token using constant-time comparison and bounded frame reading.
  - `collector.go`: `Manager` implementing `interfaces.TelemetryCollector` (`Collect`) plus `StartSession`, `IngestHostEvent`, `StopSession`, `Status`, `InspectSession`, and `Sources`. Enforces bounded buffer capacity, per-second rate limits, and max session disk bytes, then registers raw JSONL (`telemetry_raw`, `ClassRaw`) and loss summary (`telemetry_summary`, `ClassDerived`) as Stage 3 evidence.
- `internal/execution/controller.go`: Integrates optional `WithTelemetry` lifecycle hooks to start/stop collection and attach telemetry evidence IDs to `Job.CollectedEvidenceIDs`.
- `internal/cli/root.go`: Exposes `mantis telemetry status`, `sources`, and `inspect`.

## 11. Stage 8 Telemetry Processing & Correlation Architecture

Stage 8 transforms raw Stage 7 telemetry into deterministic, evidence-backed behavioral records without introducing Stage 9+ threat intel, AI, MITRE mapping, or XML reporting:

- `internal/correlation/`:
  - `model.go`: Defines `NormalizedEvent` (`mantis.stage8.normalized/v1`), `Correlation` (`mantis.stage8.rules/v1`), `BehavioralRecord` (`mantis.stage8.behavior/v1`), `ProcessingStatus`, and `TimestampConfidence` (`high`, `medium`, `low`).
  - `normalize.go`: Streaming JSONL ingestion (`NormalizeStream`) enforcing `max_input_bytes`, `max_events`, and `max_line_bytes`, schema version checks, clock-skew detection, deterministic duplicate fingerprinting, sequence gap detection (`OrderingUncertain`), and deterministic sorting.
  - `correlate.go`: Case/execution-scoped correlation engine (`R001_PROCESS_ANCESTRY`, `R002_PROCESS_FILE_ACTIVITY`, `R003_DNS_NETWORK_PROXIMITY`, `R004_EXECUTION_RUNTIME_LIFECYCLE`) emitting factual, non-verdict `BehavioralRecord` summaries.
  - `pipeline.go`: `Processor` verifying raw telemetry SHA-256, enforcing `max_concurrent_jobs`, supporting idempotent reprocessing via `SourceSHA256` + `ConfigDigest`, and registering `normalized_telemetry`, `telemetry_correlations`, and `behavioral_records` as `evidence.ClassDerived` artifacts in Stage 3.
- `internal/cli/root.go`: Exposes `mantis telemetry process`, `correlations`, `behavior`, and `processing-status`.

## 12. Stage 9 Threat Intelligence & Local Knowledge Base Architecture

Stage 9 provides an offline-first, provenance-preserving local threat intelligence knowledge base without introducing Stage 10+ AI/RAG, MITRE ATT&CK risk scoring, or XML reporting:

- `internal/intel/`:
  - `model.go`: Defines versioned schemas (`mantis.stage9.intel/v1`, `mantis.stage9.feed/v1`, `mantis.stage9.enrichment/v1`, `KBSchemaVersion = 1`), indicator normalization (`sha256`, `domain`, `ip`, `url` without DNS), `FreshnessState` (`fresh`, `expired`, `no_expiration`, `revoked`), `ConflictSummary`, and canonical `RecordSHA256` digests.
  - `feed.go`: Bounded, symlink/traversal-safe local feed parser (`ParseLocalFeedFile`) supporting MANTIS-native JSON (`mantis.stage9.feed/v1`) and STIX 2.1 JSON bundles (`indicator`/`identity` objects), recording rejected entries with index and reason.
  - `store.go`: `Store` implementing `interfaces.ThreatIntelProvider` (`LookupIOC`) with atomic file-backed persistence under `storage.intel_dir`, schema migration checks, rollback-safe `ImportFile`, `Lookup`, `ListSources`, `Status`, `VerifyIntegrity`, and `EnrichObservations` / `EnrichExecution` (registering `intel_enrichment` as `evidence.ClassDerived` in Stage 3).
- `internal/cli/intel.go` & `internal/cli/root.go`: Exposes `mantis intel import`, `lookup`, `sources`, `status`, `verify`, and `enrich`.

## 13. Stage 10 Local AI Analysis & RAG Architecture

Stage 10 adds an evidence-grounded, read-only local AI analysis subsystem without introducing Stage 11+ MITRE ATT&CK mapping, risk scoring, or XML reporting:

- `internal/ai/`:
  - `model.go`: Defines `ModelOutput` (`mantis.stage10.analysis/v1`), `Finding` (`observation` vs `interpretation`), `AnalysisRecord`, `StatusReport`, and `ValidateModelOutput` (`DisallowUnknownFields()`, bounded lengths, and strict citation verification against retrieved references).
  - `backend.go`: Loopback-only `Backend` abstraction with `OllamaBackend` (`/api/tags`, `/api/chat`) and `LlamaCppBackend` (`/v1/models`, `/v1/chat/completions`) over `net/http` with redirects disabled and no cloud fallback.
  - `retriever.go`: Deterministic, case-scoped `Retriever` over Stage 3 evidence records, Stage 6 execution jobs, Stage 8 normalized/correlated/behavioral artifacts, and Stage 9 local threat intel, enforcing `max_retrieved_items`, `max_evidence_item_bytes`, and `max_context_tokens`.
  - `prompt.go`: `BuildPrompt` separating system rules from `<untrusted_evidence_data>`-delimited artifacts and neutralizing embedded closing tags.
  - `analyzer.go`: `Analyzer` implementing `interfaces.AIAnalyzer` (`AnalyzeCase`) with concurrency/timeout bounds, atomic non-overwriting persistence under `storage.ai_dir`, and Stage 3 `evidence.ClassDerived` (`ai_analysis`) registration.
- `internal/cli/ai.go` & `internal/cli/root.go`: Exposes `mantis ai status`, `models`, `analyze`, and `analysis`.

## 14. Stage 11 MITRE ATT&CK Mapping & Risk Assessment Architecture

Stage 11 adds deterministic, evidence-backed ATT&CK behavioral mapping and explainable risk scoring without introducing Stage 12+ XML reporting or frontend UI:

- `internal/attack/`:
  - `dataset.go`: `DatasetStore` managing versioned local ATT&CK datasets (`mantis.stage11.attack-dataset/v1` and STIX 2.1 `attack-pattern` bundles) with SHA-256 hashing, sub-technique parent validation, and `active`/`deprecated`/`revoked` status preservation.
  - `mapper.go`: `Mapper` evaluating Stage 8 observations and optional validated AI proposals against the active local dataset, preserving `observed` vs `inferred` classifications, confidence semantics, and registering `attack_mapping` as `evidence.ClassDerived` in Stage 3.
- `internal/risk/`:
  - `assessor.go`: `Assessor` implementing a documented 5-factor weighted model (`mantis.stage11.risk/v1`, `0–100` scale) with deduplicated observations, stale-intel filtering, `insufficient_evidence` guard, separate confidence assessment, reassessment history (`superseded` tracking), and Stage 3 `risk_assessment` derived evidence registration.
- `internal/cli/attack_risk.go` & `internal/cli/root.go`: Exposes `mantis attack <status|dataset|map|mappings|techniques>` and `mantis risk <assess|show|history>`.

## 15. Stage 12 XML Forensic Report Generation Architecture

Stage 12 produces schema-validated, integrity-hashed XML forensic reports from Stage 2–11 artifacts without introducing Stage 13+ UI or broad hardening:

- `schemas/mantis-forensic-report-v1.xsd` (and embedded `internal/report/schema/mantis-forensic-report-v1.xsd`): Versioned W3C XSD (`urn:mantis:forensic-report:v1`) defining metadata, case, sample, completeness, executions, findings, telemetry summary, threat intel, ATT&CK mappings, risk assessment, AI summary, and evidence provenance.
- `internal/report/`:
  - `model.go`: `ForensicReport` XML model and deterministic canonical digest procedure (`MarshalCanonicalAndDigest`, `VerifyReportDigest`).
  - `xsd.go`: XXE/DTD-safe XML parser and pure-Go XSD validator (`ValidateXMLBytes`).
  - `generator.go`: `Generator` implementing `interfaces.ReportGenerator` (`GenerateXML`) plus `GenerateReport`, `ListReports`, `InspectReport`, `ValidateXMLFile`, and `VerifyReport`, persisting immutable revisions under `storage.report_dir/reports/` and registering `forensic_xml_report` as `evidence.ClassDerived` in Stage 3.
- `internal/cli/report.go` & `internal/cli/root.go`: Exposes `mantis report generate`, `list`, `inspect`, `validate`, and `verify`.

## 16. Stage 13 Analyst Interface Architecture

Stage 13 adds a local-only, offline-first Analyst REST API and embedded Web UI served by `mantis serve` (`internal/app/app.go`):

- `internal/analyst/server.go`: Exposes `/api/v1/*` endpoints (`dashboard`, `cases`, `samples`, `executions`, `evidence`, `telemetry`, `intel`, `attack`, `risk`, `ai`, `reports`) alongside `/healthz` and `/readyz`, applying strict CSP and `nosniff` headers.
- `internal/analyst/static/`: Embedded zero-dependency HTML5/CSS/ES2022 modules (`index.html`, `styles.css`, `api.js`, `app.js`) implementing all 11 analyst views with `textContent`-only DOM construction, skip-links, ARIA live regions, and keyboard focus management.

## 17. Stage 17 Secure Archive Intake & Controlled Guest Transfer Architecture

Stage 17 adds bounded, metadata-only compressed archive intake and authenticated host-to-guest streaming transfer without host-side archive extraction:

- `internal/intake/`:
  - `model.go`: 10-state intake/transfer lifecycle (`RECEIVING` → `RECEIVED` → `VALIDATING` → `VALIDATED` | `REJECTED` → `TRANSFER_PENDING` → `TRANSFERRING` → `TRANSFER_VERIFIED` | `TRANSFER_FAILED` | `CANCELLED`), `ArtifactRecord`, `TransferRecord`, `AuditEvent`.
  - `archive.go`: `ValidateArchiveFile` inspecting `zip` central directory, `tar` 512-byte USTAR headers, and `gzip` RFC 1952 header/trailer WITHOUT decompressing or extracting payload bytes on the host.
  - `service.go`: `Service.UploadArchive` streaming uploads to private temp files, hashing SHA-256, committing `0400` storage via `sample.Store`, and registering `evidence.ClassRaw` (`archive_<format>`) in Stage 3.
  - `transfer.go`: `GuestTransport` interface + `UDSGuestTransport` (authenticated UDS/vsock proxy separate from Firecracker management API), chunked streaming, bounded retries, and independent post-transfer SHA-256 + byte-count verification.
- `internal/analyst/`: Exposes `/api/v1/intake/upload`, `/api/v1/intake/artifacts`, `/api/v1/intake/transfer`, `/api/v1/intake/transfers`, and the `#intake` Web UI view.

## 18. Stage 18 Secure Guest-Side Archive Processing Architecture

Stage 18 implements bounded, non-executing archive extraction strictly inside a disposable guest workspace (never imported into host-side ingestion):

- `internal/guestextract/`:
  - `model.go`: 11-state guest processing lifecycle (`RECEIVED` → `INTEGRITY_CHECK` → `INSPECTING` → `EXTRACTING` → `COMPLETE` | `PARTIAL` | `REJECTED` | `FAILED` | `CANCELLED` → `CLEANUP_PENDING` → `CLEANED`), `ExtractionPolicy`, `ExtractionManifest`, `ManifestEntry`, and log-injection sanitization (`SanitizeLogField`).
  - `extractor.go`: `ExtractArchiveIntoWorkspace` verifying pre-extraction SHA-256/size, detecting format by content signature, rejecting traversal/absolute/symlink/hardlink/special-file/collision entries, enforcing streaming `MaxEntryBytes` and `MaxTotalExtractedBytes` (decompression-bomb defense), writing `0400` non-executable files via `O_NOFOLLOW`, and handling content-detected nested archives under `MaxNestedDepth`/`MaxNestedArchives` + hash cycle detection.
  - `service.go` & `rpc.go`: Job-scoped workspace confinement, idempotent `CleanupWorkspace`, and authenticated UDS `RPCServer`/`RPCClient` (`ProcessArtifact`, `GetProcessingStatus`, `CancelProcessing`, `RetrieveManifest`).
- `internal/intake/manifest.go`: `RegisterExtractionManifest` persisting guest manifests as Stage 3 `ClassDerived` (`guest_extraction_manifest`) evidence linked to the Stage 17 `ClassRaw` archive.

## 19. Stage 19 Static Malware Analysis Pipeline Architecture

Stage 19 provides a bounded, read-only, non-executing static analysis pipeline (`internal/staticanalysis/`) operating over Stage 18 extracted guest artifacts:

- `model.go`: `ArtifactReport` & `BatchReport` (`mantis.stage19.static/v1`), `Finding` distinguishing `directly_observed`, `parser_derived`, `heuristic_inference`, and `unverified_hypothesis`.
- `identify_hash.go`: Single-pass streaming SHA-256/SHA-1/MD5 + 512-byte content identification and extension-conflict checks.
- `pe.go` & `elf.go`: Panic-guarded `debug/pe` & `debug/elf` structural parsers extracting headers, sections, Shannon entropy, W+X regions, overlays, imports, and API-family hypotheses.
- `strings_embed_sig.go`: Bounded ASCII/UTF-8/UTF-16LE string extraction, non-recursive embedded signature detection, and versioned local `SignatureRule` matching.
- `orchestrator.go`: `Pipeline` with per-artifact timeouts, concurrency semaphore, and `AnalyzeExtractionManifest` isolating malformed-file errors per artifact.

## 20. Stage 20 Controlled Dynamic Analysis & Detonation Architecture

Stage 20 provides controlled, policy-bounded dynamic analysis inside disposable Firecracker microVMs (`internal/detonation/`) reusing Stage 4 (`sandbox.Runtime`), Stage 5 (`network.Controller`), Stage 2 (`cases.Manager`), and Stage 3 (`evidence.Repository`):

- `model.go`: `mantis.stage20.detonation/v1` schema, 13-state lifecycle (`QUEUED` → `POLICY_VALIDATION` → `VM_PREPARATION` → `ARTIFACT_VERIFICATION` → `EXECUTION_READY` → `RUNNING` → `COLLECTING` → `TERMINATING` → `DISPOSING` → `COMPLETE` | `ABORTED` | `FAILED` | `CLEANUP_PENDING`), `ExecutionPolicy` + `ValidatePolicy`, `TrustLevel` (`host_observed`, `guest_observed`, `application_reported`, `simulated`, `derived`), and `FindingStatus` (`attempted`, `observed`, `simulated`, `inferred`).
- `launcher.go`: `GuestLauncher` interface and `UDSGuestLauncher` communicating over an authenticated non-symlink Unix domain socket with typed `GuestLaunchRequest`s (never arbitrary shell strings).
- `timeline.go`: `BuildTimelineAndFindings` normalizing host lifecycle, guest telemetry, and simulated network observations while explicitly tracking `DroppedEvents`, `GuestDisconnected`, and `TamperingIndicators` in `TelemetryTrustSummary`.
- `controller.go`: `Controller` enforcing raw-archive rejection, fail-closed `VerifyIsolation` checks before `sbRt.Start`, deterministic `Stop`/`ForceStop` → `Destroy` → `Teardown` cleanup, `Reconcile` for interrupted jobs, and Stage 3 `ClassDerived` provenance registration (`detonation_timeline`, `detonation_findings`, `detonation_manifest`).
- `internal/analyst/server.go`: Exposes `/api/v1/detonation/{id}`, `/api/v1/detonation/{id}/timeline`, `/api/v1/detonation/{id}/manifest`, and same-origin `POST /api/v1/detonation/{id}/cancel`.

## 21. Stage 21 Kernel Malware Analysis Profile Architecture

Stage 21 implements a dedicated, guest-compromise-aware kernel malware analysis subsystem (`internal/kernelprofile/`) targeting disposable Firecracker Linux guest kernels (never modifying the host kernel or loading untrusted modules into the host):

- `model.go`: `mantis.stage21.kernel/v1` schema, 14-state lifecycle (`QUEUED` → `PROFILE_VALIDATION` → `COMPATIBILITY_CHECK` → `VM_PREPARATION` → `INSTRUMENTATION_VALIDATION` → `EXECUTION` → `TELEMETRY_COLLECTION` → `TERMINATION` → `DISPOSAL` → `COMPLETE` | `PARTIAL` | `FAILED` | `ABORTED` | `CLEANUP_PENDING`), `KernelExecutionPolicy` + `ValidatePolicy` (rejecting AI authorization), and 7-level `TrustLevel` (`host_observed`, `guest_kernel_observed`, `guest_agent_reported`, `simulated`, `derived`, `unverified`, `suspected_tampered`).
- `registry.go`: Controlled `Registry` with reproducible guest kernel profiles (`linux-6.1-lts-x86_64-kprobes-v1`, `linux-6.6-lts-x86_64-ebpf-v1`) locked by `ConfigHash`.
- `compatibility.go`: Panic-guarded `debug/elf` + `.modinfo` (`vermagic`, `depends`, `license`) + kernel symbol inspection (`__this_module`, `init_module`, `commit_creds`, `prepare_kernel_cred`), failing closed on architecture or `vermagic` mismatch without silent substitution.
- `instrumentation.go`: Explicit capability detection (`ebpf_tracepoints`, `ebpf_lsm`, `tracepoints`, `kprobes`, `ftrace_syscalls`, `auditd`, `module_notifier`, `proc_connector`, `inetsim_boundary`) documenting unsupported telemetry explicitly, plus `UDSGuestKernelRunner`.
- `telemetry.go` & `controller.go`: `EvaluateIntegrity`, `ClassifyCrashOrFailure` (`sample_induced_suspected` vs `infrastructure_failure` vs `execution_timeout` vs `host_termination`), `NormalizeKernelTelemetry`, `sandbox.Runtime.Configure(BootAssets)` integration, deterministic host-controlled disposal, `Reconcile`, and Stage 3 `ClassDerived` provenance (`kernel_telemetry`, `kernel_findings`, `kernel_manifest`).
- `internal/analyst/server.go`: Exposes `/api/v1/kernel/profiles`, `/api/v1/kernel/profiles/{id}`, `POST /api/v1/kernel/analysis`, `/api/v1/kernel/analysis/{id}`, `/api/v1/kernel/analysis/{id}/telemetry`, `/api/v1/kernel/analysis/{id}/manifest`, and `POST /api/v1/kernel/analysis/{id}/cancel`.

### Stage 21 Supported Kernel & Instrumentation Matrix

| Profile ID | Kernel | Arch | Enabled Instrumentation | Limitations |
| --- | --- | --- | --- | --- |
| `linux-6.1-lts-x86_64-kprobes-v1` | `6.1.90` | `x86_64` | `tracepoints`, `kprobes`, `ftrace_syscalls`, `auditd`, `module_notifier`, `proc_connector`, `inetsim_boundary` | `ebpf_tracepoints`/`ebpf_lsm` unavailable; guest rootkits may hide modules from in-guest lists |
| `linux-6.6-lts-x86_64-ebpf-v1` | `6.6.45` | `x86_64` | `ebpf_tracepoints`, `ebpf_lsm`, `tracepoints`, `ftrace_syscalls`, `auditd`, `module_notifier`, `inetsim_boundary` | Arbitrary kernel-write rootkits may unhook eBPF/ftrace inside guest |

### Stage 21 Residual Risks & Limitations

- Live Firecracker KVM boot, real `vmlinux`/rootfs images, and in-guest kernel agent binaries are host-gated on hosts lacking `/dev/kvm`, `firecracker`, and `inetsim`.
- Guest-originated telemetry is inherently tamperable upon guest kernel compromise; host lifecycle and network boundary observations remain the sole authoritative containment proof.

## 22. Stage 22 Telemetry Data Lake & Parquet Storage Architecture

Stage 22 implements a 4-layer, provenance-aware telemetry data lake (`internal/datalake/`) preparing Stage 7/19/20/21 observations for Stage 23 DuckDB/Polars analytics:

- **Layer A (`raw.go`):** `RawStore` preserves immutable `0400` raw event records (`RawEventRecord`) independently of normalization success, referencing upstream Stage 3 `evidence_reference`s instead of duplicating large binary payloads.
- **Layer B (`schema.go`, `normalize.go`):** `CanonicalEvent` (`mantis.stage22.telemetry/v1`, evolvable to `v2` via `CheckSchemaEvolution`), heterogeneous adapters (`FromStaticReport`, `FromDetonationTimeline`, `FromKernelTelemetry`, `FromStage7Event`), clock-drift/late-event classification without overwriting original `EventTimestamp`, trust-level preservation, and `Deduplicator` (deduplicating on `(Source, SourceEventID)` or `DeliverySequence` while preserving legitimate repeated events).
- **Layer C (`parquet.go`):** Pure-Go Apache Parquet binary writer & reader (`PAR1` header/trailer, Thrift Compact Protocol `FileMetaData`/`RowGroup`/`ColumnChunk`/`PageHeader`, RLE definition levels, PLAIN encoding, `gzip`/`uncompressed`, bounded `MaxRowsPerRowGroup`, atomic write-to-temp + `fsync` + `0440` + `os.Rename`).
- **Layer D (`catalog.go`, `pipeline.go`):** Low-cardinality partitioning (`date=.../case=.../category=.../source_class=.../profile=...`), `Catalog` (`VerifyDatasetIntegrity`, `ReadDatasetRows` read-only interface for Stage 23), `ApplyRetention` with `PreservationHold` (never deleting Stage 3 evidence), bounded ingestion queue with backpressure, retries, `DeadLetterRecord`s, startup `.tmp-*` recovery, and `MetricsSnapshot`.
- `internal/analyst/server.go`: Exposes `/api/v1/datalake/metrics`, `/api/v1/datalake/datasets`, `/api/v1/datalake/datasets/{id}`, `/api/v1/datalake/datasets/{id}/verify`, and `/api/v1/datalake/dlq`.

### Stage 22 Integrity Model & Residual Risks

- Dataset SHA-256 hashes and `PAR1` structural validation protect published Parquet files against silent corruption or post-publication tampering; they do not replace Stage 3 cryptographic chain-of-custody logs (`custody/*.jsonl`), which remain authoritative for forensic evidence.
- Pure-Go Parquet writer currently supports `PLAIN` + RLE definition levels with `gzip`/`uncompressed` (dictionary encoding and Snappy/Zstd codecs can be added in future schema/writer revisions if needed).

## 23. Stage 23 DuckDB + Polars Telemetry Analytics Architecture

Stage 23 implements an offline analytical subsystem (`internal/analytics/` + `analytics/mantis_analytics/`) over Stage 22 Parquet datasets:

- **Query Security (`security.go`, `analytics/mantis_analytics/security.py`):** Prohibits arbitrary SQL (`allow_arbitrary_sql: false`), enforces allowlisted `QueryTemplate`s, rejects SQL injection/traversal/symlinks via `ConfineDatasetPath`, and locks DuckDB (`enable_external_access=false`, `allow_unsigned_extensions=false`, `lock_configuration=true`, memory/temp/thread limits).
- **Correlation & Features (`correlate_features.go`, `analytics/mantis_analytics/engine.py`):** Scopes correlations strictly to `(CaseID, AnalysisJobID)` (`CORR-001`–`CORR-003`), computes 5 documented features (`mantis.stage23.features/v1`), surfaces `DataQualityReport` issues without silently repairing them, and persists immutable `DerivedDatasetManifest`s with Stage 22 `InputDatasetIDs`/`InputParquetSHA256s` and `IdempotencyKey`.
- `internal/analyst/server.go`: Exposes `/api/v1/analytics/query`, `/api/v1/analytics/features`, `/api/v1/analytics/datasets`, `/api/v1/analytics/datasets/{id}`, `/api/v1/analytics/catalog`, `/api/v1/analytics/metrics`, and `/api/v1/analytics/jobs/{id}/cancel`.
- See `docs/stage23_*.md` for the feature catalog, query security, data lineage, benchmarks, and implementation report.
