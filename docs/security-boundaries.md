# MANTIS Security Boundaries

## 1. Core Security Principles

MANTIS is designed around strict isolation between untrusted malware artifacts, analysis environments, management services, and host resources:

1. **No host-side sample execution:** Untrusted binaries must never execute on the host OS.
2. **Default-deny egress & network separation:** Future microVM analysis traffic must be isolated from the host management plane and real Internet.
3. **Management plane containment:** Local HTTP endpoints and future APIs bind to loopback (`127.0.0.1`) by default and enforce strict timeouts.
4. **Evidence integrity & provenance:** Raw forensic artifacts remain immutable and separate from derived AI conclusions.
5. **Untrusted telemetry & AI outputs:** Guest telemetry and LLM outputs are treated as untrusted inputs subject to schema and provenance validation.

## 2. Stage 1 Security Boundaries

Although Stage 1 does not handle malware samples, VMs, or AI inference, it establishes foundational security controls:

| Boundary | Control in Stage 1 | Verification |
| --- | --- | --- |
| Management HTTP server exposure | Default listen address is `127.0.0.1:8080`. Wildcard (`0.0.0.0`, `::`) or non-loopback addresses are rejected unless `server.allow_non_loopback: true` is explicitly configured. | Config validation unit tests |
| HTTP server DoS protection | Explicit `ReadHeaderTimeout`, `ReadTimeout`, `WriteTimeout`, `IdleTimeout`, and `MaxHeaderBytes` enforced. Health/readiness endpoints reject non-`GET`/`HEAD` methods with `405 Method Not Allowed`. | Health & app HTTP tests |
| Configuration parsing safety | YAML decoder uses `KnownFields(true)` to reject unknown/misspelled security-sensitive keys and rejects trailing YAML documents. | Config loader unit tests |
| Path hygiene | Configured `storage.data_dir` and `storage.temp_dir` are validated against empty strings, NUL bytes, and `..` traversal segments. | Config validation unit tests |
| Environment overrides | Only explicit `MANTIS_*` environment keys are mapped to known configuration fields. | Config loader unit tests |
| Diagnostic safety (`doctor`) | `mantis doctor` performs passive read/permission checks only; it never executes binaries found in sample paths or triggers privilege escalation. | CLI unit/integration tests |
| Error disclosure | Health endpoints expose operational status (`ok`/`degraded`) and check names without leaking secrets, stack traces, or host credentials. | Health handler tests |

## 3. Stage 2 Security Boundaries (Sample Ingestion & Case Management)

Stage 2 treats every submitted file and filename as hostile:

| Boundary | Control in Stage 2 | Verification |
| --- | --- | --- |
| No sample execution or shell invocation | Submitted samples are opened read-only and streamed purely as byte data; no `exec.Command`, dynamic loader, or interpreter is ever invoked on sample inputs. | `internal/ingest`, `internal/sample` code & tests |
| Path traversal & symlink containment | Rejects empty paths, NUL bytes, `..` segments, symlink targets, symlink parent directory components, non-regular files (directories/FIFOs/devices), and opens targets with `O_NOFOLLOW`. Optional `ingestion.allowed_base_dir` confines submissions to an explicit directory. | `TestIngestSecurityAndFailureCases`, `TestIngestAllowedBaseDirAndInterruptedStream` |
| Size limits & streaming | Enforces `ingestion.max_sample_bytes` and rejects zero-byte samples (`allow_empty_samples: false` default) using a 32 KiB streaming buffer and SHA-256 without loading full files into memory. | `TestStoreRejectionsAndCleanup`, `TestIngestSecurityAndFailureCases` |
| Storage collision & overwrite prevention | Samples are stored content-addressed under `<samples_dir>/<sha256[:2]>/<sha256>` with `0400` read-only permissions; filenames are sanitized for display only. Existing identical hashes are integrity-checked and preserved without overwriting. | `TestIngestFileDuplicateAndFilenameCollision`, `TestStorePutStreamAndIntegrity` |
| Fail-closed interrupted ingestion | Context cancellation or stream read failures clean up temporary staging files in `storage.temp_dir` and never create case records. | `TestStoreRejectionsAndCleanup`, `TestIngestAllowedBaseDirAndInterruptedStream` |
| Untrusted extension / MIME resistance | File identification inspects magic bytes (first 512 bytes) only, ignoring file extensions and external MIME claims. | `TestIdentifyHeader` |
| Safe audit logging | Structured `log/slog` ingestion events log case IDs, SHA-256, sizes, and sanitized filenames without logging raw sample content. | `TestIngestFileValidAndAuditLogging` |

## 4. Stage 3 Security Boundaries (Evidence Storage & Provenance)

Stage 3 establishes verifiable local evidence storage and custody tracking:

| Boundary | Control in Stage 3 | Verification |
| --- | --- | --- |
| Raw vs derived separation | Raw acquired artifacts are stored in `blobs/raw/<sha256[:2]>/<sha256>` and derived artifacts in `blobs/derived/<sha256[:2]>/<sha256>`; derived writes cannot overwrite raw blobs or records. | `TestEvidenceAcquireRetrieveVerifyCustodyAndFinalize` |
| Non-user-controlled storage IDs | Evidence records use `EVD-YYYYMMDD-<hex>` IDs and content-addressed `StorageRef` paths; `OriginalFilename` is sanitized for display only and never determines storage paths. | `TestEvidenceAcquireRetrieveVerifyCustodyAndFinalize`, `TestSecurityAndFailureModes` |
| Path confinement & symlink defense | `resolveSafeStoragePath` rejects `..`, `.`, empty segments, NUL bytes, absolute paths, and any symlink component under the vault root; files are opened with `O_NOFOLLOW`. | `TestSecurityAndFailureModes` |
| Post-storage verification & tamper detection | Streams enforce `max_evidence_bytes`, verify committed blobs on disk immediately after atomic commit, re-verify SHA-256 before `Retrieve`/`Export`, and detect blob or custody tampering via `Verify`/`Manifest`. | `TestUnauthorizedModificationDetection`, `TestStage3EvidenceLifecycleAndTamperDetectionIntegration` |
| Finalization immutability | `Finalize` verifies blob and custody integrity, writes `StateFinalized`, and seals metadata `records/<id>.json` read-only (`0400`); subsequent `Finalize` or `Put` with duplicate `EvidenceID` fails closed. | `TestEvidenceAcquireRetrieveVerifyCustodyAndFinalize`, `TestDuplicateAndCrossCaseEvidence` |
| Chain-of-custody semantics | Append-only `custody/<id>.jsonl` records monotonic `Sequence`, UTC timestamps, actor, operation, `PrevIntegrityRef`, and `EventHash` across `acquired`, `registered`, `verified`, `retrieved`, `exported`, and `finalized`. | `TestEvidenceAcquireRetrieveVerifyCustodyAndFinalize` |

### Stage 3 Integrity Guarantees & Honest Limitations

- **What is guaranteed:** Any out-of-band byte modification to a stored blob, deletion of a blob, or single-line alteration/reordering of a custody log entry is deterministically detected on `Verify`, `VerifyReport`, `Retrieve`, `Export`, and `Manifest`.
- **Remaining limitations:** On a single local host where the same OS user or `root` has filesystem write access, `0400` permissions and application-level SHA-256 hash chaining provide **tamper detection**, not hardware-enforced WORM **tamper-proofing** against a privileged host compromise (an attacker with root/filesystem write access could rewrite both a blob, its JSON record, and the entire custody chain simultaneously unless records are anchored off-host or on append-only/WORM media).

## 5. Stage 4 Security Boundaries (Sandbox Runtime & Firecracker)

Stage 4 establishes hardware-virtualization-backed microVM lifecycle isolation without executing malware samples or enabling networking:

| Boundary | Control in Stage 4 | Verification |
| --- | --- | --- |
| Fail-closed prerequisites | `CheckHostPrerequisites` requires `/dev/kvm` R/W char device access, executable `firecracker` binary, and trusted regular non-symlink kernel/rootfs assets. Never falls back to chroot, Docker, or host execution. | `TestPrerequisitesAndKVMUnavailable`, `TestCLISandboxStatusAndCheck` |
| Process supervision boundary | Spawns Firecracker (or `jailer` with non-root `uid`/`gid` and optional cgroup parent) directly via `exec.Command` (never shell) with stripped `PATH`-only env and `Setpgid: true` process-group termination. | `TestBuildArgs`, `TestForcedStopTimeoutAndPartialStartupCleanup` |
| Unix-socket-only API | `APIClient` dials `unix` domain sockets exclusively (no TCP/HTTP network bind), enforces `<= 107` byte `sun_path`, rejects symlinks, and rejects overly permissive (`& 0o077 != 0`) socket modes. | `TestSocketValidationAndOwnershipChecks` |
| Read-only base rootfs & disposable overlay | Base rootfs is opened `O_RDONLY|O_NOFOLLOW` and copied into `<runtime_dir>/instances/<execution_id>/rootfs.ext4` (`0600`); host rootfs and sample paths are never mounted into the VM. | `TestLifecycleTransitionsAndResourceValidation` |
| Ownership-verified cleanup | `.mantis-owner.json` is verified before removing stale sockets or instance directories, preventing cross-instance resource destruction. | `TestSocketValidationAndOwnershipChecks` |
| Resource limits & timeouts | Enforces `max_vcpus`, `max_memory_mb`, `max_disk_mb`, `startup_timeout`, `shutdown_timeout`, and `api_timeout`. | `TestLifecycleTransitionsAndResourceValidation`, `TestForcedStopTimeoutAndPartialStartupCleanup` |

### Stage 4 Isolation Assumptions & Residual Host Risks

- Firecracker + KVM provides hardware-assisted virtualization isolation, **not** complete containment by itself.
- Full host protection requires Linux kernel/KVM security updates, Firecracker `jailer` (`chroot`, non-root UID/GID, seccomp, cgroups) in production deployments, Stage 5 network isolation (default-deny egress + INetSim), and host hardening.
- Unsupported environments: non-Linux hosts, hosts without `/dev/kvm` R/W access, or hosts missing `firecracker` cannot boot live microVMs.

## 6. Stage 5 Security Boundaries (Network Isolation & INetSim)

Stage 5 enforces default-deny containment for sandbox analysis traffic:

| Boundary | Control in Stage 5 | Verification |
| --- | --- | --- |
| Default-deny nftables policy | Per-instance `inet <prefix>_iso_<id>` table inside the instance netns enforces `policy drop` on `input`, `forward`, and `output`, never flushing global host rules. | `TestBuildNFTRulesetDefaultDenyAndNoGlobalFlush` |
| No Internet egress or forwarding | `forward` chain drops all traffic; `output` chain permits only replies to `GuestIP` over the instance TAP; no NAT/masquerade or external route is configured. | `TestBuildNFTRulesetDefaultDenyAndNoGlobalFlush` |
| Host management & cross-case isolation | Each instance receives a distinct `/30` subnet and netns; `network.subnet_cidr` is validated not to overlap `server.listen_addr` or loopback `127.0.0.0/8`. | `TestValidationSecurityPolicies`, `TestPointToPointSubnetAllocationAndExhaustion` |
| Controlled INetSim binding | `inetsim.conf` binds strictly to `SimulationIP` inside the isolated netns with only `AllowedServices` (`dns`, `http`, `https`, `smtp`, `ftp`) enabled. | `TestResolveServiceEndpointsAndINetSimConfig` |
| Fail-closed prerequisites & rollback | When `isolation_required: true`, missing `ip`, `nft`, `inetsim`, or `CAP_NET_ADMIN` aborts `Provision` without fallback; partial failures roll back netns, rules, and workspace. | `TestIsolationManagerProvisionVerifyTeardownAndRollback` |
| Ownership-safe teardown | `.mantis-net-owner.json` is verified before deleting instance workspaces, nft tables, or namespaces. | `TestOwnershipChecks` |

### Configured vs. Empirically Verified Isolation & Limitations

- **Configured isolation** means rules/configs were generated and validated; **empirically verified isolation** requires `VerifyIsolation` confirming live netns/TAP existence, active `nftables` `policy drop` chains, and live INetSim process health in the host kernel.
- **HTTPS simulation limitation:** INetSim uses self-signed TLS certificates; malware/guests performing strict certificate pinning or rejecting untrusted CAs will fail TLS handshakes unless a simulation CA is provisioned in the guest image in later stages.
- **Privilege requirement:** Creating Linux network namespaces and `nftables` tables requires `CAP_NET_ADMIN` (or root). On unprivileged hosts, live namespace provisioning fails closed and privileged integration tests are skipped.

## 7. Stage 6 Security Boundaries (Execution Controller & Detonation Lifecycle)

Stage 6 enforces fail-closed orchestration across case/evidence validation, network isolation, runtime readiness, sample staging, and cleanup:

| Boundary | Control in Stage 6 | Verification |
| --- | --- | --- |
| Fail-closed preconditions | Requires valid case, verified source evidence belonging to the case, `network.isolation_required: true`, ready network prerequisites, ready sandbox prerequisites, and bounded `timeout <= max_timeout` and CPU/memory limits before `PREPARING`. | `TestPreconditionsFailClosed` |
| Safe sample staging | `StageSample` verifies source SHA-256, retrieves immutable bytes into `<execution_dir>/jobs/<exec_id>/staging/sample.bin` (`0400`), re-verifies SHA-256, enforces `max_staging_bytes`, and cleans up partial files on error. | `TestControlledExecutionSuccessAndProvenance`, `TestDuplicateConcurrentExecutionAndStagingLimit` |
| No arbitrary host execution | No shell command execution or arbitrary host command API is exposed; execution only coordinates `sandbox.Runtime` and `network.Controller`. | `internal/execution`, `internal/cli` |
| Duplicate & crash recovery | Rejects concurrent active runs per case (`allow_concurrent_per_case: false` default); `Reconcile` marks interrupted non-terminal jobs `FAILED` and cleans owned resources without re-running them. | `TestDuplicateConcurrentExecutionAndStagingLimit`, `TestReconcileInterruptedJobs` |
| Cleanup & provenance integrity | Jobs never report `COMPLETED` if artifact registration or cleanup fails (`CleanupError` recorded, state `FAILED`). Derived `execution_summary` artifacts remain distinct from raw source evidence. | `TestTimeoutCancellationCrashAndCleanupFailure` |

### Stage 6 Limitations & Residual Risks

- Execution timeout and cancellation bound wall-clock execution duration, **not** guest-side isolation; containment relies on Stage 4 KVM/Firecracker/jailer and Stage 5 `nftables`/INetSim isolation.
- `audit.jsonl` is an append-only local operational audit log (sequenced, UTC), not tamper-proof against a privileged host/root compromise.

## 8. Stage 7 Security Boundaries (Telemetry & Behavioral Monitoring)

Stage 7 enforces strict separation between host-observed facts and untrusted guest telemetry:

| Boundary | Control in Stage 7 | Verification |
| --- | --- | --- |
| Host vs guest trust separation | Host sources (`host_runtime`, `network_boundary`, `execution_lifecycle`) are tagged `host_observed`; guest frames (`guest_vsock`) are tagged `guest_untrusted` with separate `SourceTimestamp` and host-assigned `HostReceiptTimestamp` + `HostSequence`. | `TestSessionLifecycleGuestTransportAndEvidence` |
| Authenticated guest transport | Per-session `guest.sock` (`0600`, `sun_path <= 107` bytes, non-symlink) validates a 32-byte random per-session token via `subtle.ConstantTimeCompare`. | `TestSessionLifecycleGuestTransportAndEvidence` |
| Strict schema & command rejection | `ValidateGuestFrame` accepts only `message_type == "telemetry_event"` and allowlisted categories; arbitrary commands, oversized frames (`> max_event_bytes`), malformed JSON, and control characters are rejected and counted. | `TestValidateGuestFrame`, `TestSessionLifecycleGuestTransportAndEvidence` |
| Bounded resources & loss accounting | Enforces `buffer_capacity`, `max_events_per_sec`, `max_session_bytes`, and `max_concurrent_sessions`; drops are never silent (`LossSummary.Complete` flips `false`). | `TestRateLimitDiskLimitAndConcurrentIsolation` |
| Evidence preservation | Raw telemetry JSONL (`ClassRaw`) and loss summary (`ClassDerived`) are registered separately in Stage 3 `evidence.Store`. | `TestSessionLifecycleGuestTransportAndEvidence`, `TestStage7ExecutionWithTelemetryIntegration` |

### Stage 7 Known Blind Spots & Residual Risks

- Malware running with guest privileges can disable, blind, or spoof the guest telemetry agent; MANTIS never treats guest telemetry as sole ground truth.
- Host-side `host_runtime` and `network_boundary` observe lifecycle and boundary metadata only and cannot see internal guest syscalls when a guest agent is absent or disabled.

## 9. Stage 8 Security Boundaries (Telemetry Processing & Correlation)

Stage 8 preserves raw evidence immutability and prevents unsupported or cross-case inferences:

| Boundary | Control in Stage 8 | Verification |
| --- | --- | --- |
| Input integrity & scoping | Verifies `telemetry_raw` SHA-256 before streaming; rejects events whose `CaseID` or `ExecutionID` mismatches the target execution. | `TestNormalizeStreamEdgeCases`, `TestProcessorEndToEndAndIdempotency` |
| Malformed/unsupported resilience | Malformed JSON, oversized lines, and unsupported `schema_version` values are recorded in `ProcessingStatus.Errors` (`state="partial"`) without crashing or silently discarding failures. | `TestNormalizeStreamEdgeCases` |
| Chronology & uncertainty honesty | Clock skew (`> max_clock_skew`), missing guest timestamps, and sequence gaps explicitly set `TimestampConfidence: low` and `OrderingUncertain: true`. | `TestNormalizeStreamEdgeCases` |
| Explainable, factual correlation | Rules (`R001`–`R004`) distinguish `direct_evidence` from `temporal_heuristic`, avoid arbitrary numeric confidence scores, and emit factual summaries without malware/C2 verdicts. | `TestCorrelateDeterminismAndFactualSummaries` |
| Bounded resources & idempotency | Enforces `max_input_bytes`, `max_events`, `max_line_bytes`, `max_derived_records`, and `max_concurrent_jobs`; identical `SourceSHA256` + `ConfigDigest` reuses derived artifacts. | `TestNormalizeStreamEdgeCases`, `TestProcessorEndToEndAndIdempotency` |

## 10. Stage 9 Security Boundaries (Threat Intelligence & Local Knowledge Base)

Stage 9 operates strictly offline-first and treats all imported threat intelligence feeds as untrusted inputs:

| Boundary | Control in Stage 9 | Verification |
| --- | --- | --- |
| Offline-first & no implicit network calls | `intel.allow_online_fetch` defaults to `false` and is rejected if `true` when `security.offline_mode: true`; `NormalizeIndicator`, `Lookup`, `Status`, `Sources`, `VerifyIntegrity`, and `EnrichExecution` never perform DNS lookups or HTTP fetches. | `internal/config/config_test.go`, `internal/intel/intel_test.go` |
| Bounded untrusted feed ingestion | `ParseLocalFeedFile` rejects `..` traversal, symlinks (`os.Lstat` + `O_NOFOLLOW`), non-regular files, and files exceeding `max_import_bytes`; enforces `max_records_per_import`, `max_feed_records`, and `max_string_len`, and never executes patterns (`eval` absent; strict STIX regex equality parsing). | `TestSecurityBoundsAndSchemaMigration` |
| Provenance, conflict & freshness honesty | Records preserve `SourceID`, `SourceTrust`, `ImportSHA256`, `RecordSHA256`, and `FreshnessState` (`fresh`, `expired`, `no_expiration`, `revoked`). Conflicting sources are never collapsed (`ConflictSummary` surfaced); missing matches state "not found in local KB (absence is not proof of benignity)". | `TestImportMantisJSONAndSTIX21WithDeduplicationAndConflicts` |
| Atomic rollback & integrity | Mid-import write failures roll back staged record/index/source files; `VerifyIntegrity` checks canonical `RecordSHA256` digests and detects out-of-band tampering; Stage 8 enrichments are stored as `ClassDerived` evidence without mutating raw evidence. | `TestImportMantisJSONAndSTIX21WithDeduplicationAndConflicts`, `TestEnrichObservationsWithEvidenceStore` |

## 11. Stage 10 Security Boundaries (Local AI Analysis & RAG)

Stage 10 treats the AI as a read-only analytical assistant, never an execution authority or source of truth:

| Boundary | Control in Stage 10 | Verification |
| --- | --- | --- |
| Loopback-only local inference & no cloud fallback | `ai.endpoint` rejects non-loopback hosts unless `ai.allow_non_loopback: true`; HTTP redirects are disabled; `CheckAvailability` never triggers model downloads or cloud fallback. | `internal/config/config_test.go`, `TestOllamaAndLlamaCppBackendsHTTPContract` |
| Case-scoped bounded RAG | `Retriever.Retrieve` enforces `CaseID` matching across Stage 3, Stage 6, Stage 8, and Stage 9 artifacts, deduplicates, sorts deterministically, and bounds `max_retrieved_items`, `max_evidence_item_bytes`, and `max_context_tokens` while recording exclusions. | `TestRetrieverCaseIsolationAndBounds` |
| Prompt-injection defense-in-depth | System instructions are separated from evidence; retrieved artifacts are wrapped in `<untrusted_evidence_data>...</untrusted_evidence_data>` with embedded closing tags neutralized; the model has zero filesystem, shell, network, or tool access. | `TestPromptInjectionDelimitingAndValidation` |
| Strict schema & citation validation | `ValidateModelOutput` decodes JSON with `DisallowUnknownFields()`, enforces `max_response_bytes` and field bounds, and verifies every cited `ref_id` exists in the retrieved set; invalid outputs are persisted as `StatusInvalid` and rejected. | `TestPromptInjectionDelimitingAndValidation`, `TestAnalyzerLifecycleAndFailureModes` |
| Provenance & immutable raw evidence | Analyses are persisted atomically under `<ai_dir>/analyses/` with unique IDs (never overwriting prior runs) and registered as `evidence.ClassDerived` (`ai_analysis`) in Stage 3 without modifying raw evidence. | `TestAnalyzerLifecycleAndFailureModes`, `TestStage10RAGAndLocalAIAnalysisIntegration` |

### Stage 10 Limitations & Assumptions

- Local inference (Ollama / `llama.cpp`) is only offline if the local daemon itself is configured without external model pulls or remote telemetry; MANTIS never initiates model downloads.
- LLM outputs may be non-deterministic across model versions or hardware even at `temperature: 0.0`; `AnalysisRecord.DeterministicNote` records this explicitly.

## 12. Stage 11 Security Boundaries (MITRE ATT&CK Mapping & Risk Assessment)

Stage 11 enforces deterministic, evidence-backed behavioral classification and explainable risk scoring without fabricating ATT&CK data or malware verdicts:

| Boundary | Control in Stage 11 | Verification |
| --- | --- | --- |
| Untrusted ATT&CK dataset import | `DatasetStore` rejects `..` traversal, symlinks (`O_NOFOLLOW`), non-regular files, oversized files (`max_dataset_bytes`), invalid IDs, duplicate IDs, and sub-techniques missing a parent technique; never auto-downloads external datasets. | `TestDatasetValidationImportAndSecurityBounds` |
| No fabricated ATT&CK techniques | If no local dataset is imported, `ActiveDataset()` returns `ErrDatasetNotLoaded` and mapping fails safely; deterministic rules only emit techniques present and `active` in the imported dataset. | `TestDatasetValidationImportAndSecurityBounds`, `TestMapperDeterministicRulesAISuggestionsAndProvenance` |
| Untrusted AI proposal validation | AI-suggested ATT&CK mappings are rejected if technique ID is absent/inactive in the dataset or if any cited evidence ID is nonexistent; valid AI suggestions remain `inferred` and are never promoted to `observed`. | `TestMapperDeterministicRulesAISuggestionsAndProvenance` |
| Explainable, non-double-counted risk | `Assessor` deduplicates underlying observations, ignores stale/revoked intel by default, caps ATT&CK corroboration, returns `insufficient_evidence` (`Score: nil`) when data is insufficient, separates `Confidence` from `RiskCategory`, and preserves superseded history. | `TestRiskAssessmentInsufficientEvidenceAndDeterminism` |

## 13. Stage 12 Security Boundaries (XML Forensic Report Generation)

Stage 12 treats all XML inputs as untrusted and preserves immutable forensic provenance:

| Boundary | Control in Stage 12 | Verification |
| --- | --- | --- |
| XXE, DTD & entity expansion defense | `ValidateXMLBytes` rejects `<!DOCTYPE` and `<!ENTITY` before decoding, sets `xml.Decoder.Entity = map[string]string{}`, enforces `maxXMLDepth` (`32`) and `report.max_report_bytes`, and performs no network/schema fetches. | `TestXMLSecurityXXEDTDAndOutputPathGuards` |
| XSD schema & version enforcement | Embedded `mantis-forensic-report-v1.xsd` (`urn:mantis:forensic-report:v1`) rules enforce exact element sequence, required attributes, `schemaVersion == "mantis.stage12.report/v1"`, enumerations, `xs:dateTime`, and `sha256Hex` patterns. | `TestXMLGenerationXSDValidationAndDigestTamperDetection`, `TestXMLSecurityXXEDTDAndOutputPathGuards` |
| Safe output & immutable revisions | Output paths reject `..` traversal, symlinks, and existing-file collisions; stored reports use `0440` permissions, unique `RPT-*` IDs (no silent overwrite), and Stage 3 `evidence.ClassDerived` registration. | `TestXMLSecurityXXEDTDAndOutputPathGuards`, `TestXMLGenerationXSDValidationAndDigestTamperDetection` |
| Canonical digest vs authenticity | `ReportSHA256` is computed deterministically over canonical XML with zero-placeholder `ReportSHA256`; `VerifyReport` detects tampering, while `EvidenceProvenance.AuthenticityNote` distinguishes integrity from off-host chain-of-custody authenticity. | `TestXMLGenerationXSDValidationAndDigestTamperDetection` |

## 14. Stage 13 Security Boundaries (Analyst Interface)

Stage 13 exposes a local-only analyst web UI and REST API over `mantis serve` (`127.0.0.1:8080` by default):

| Boundary | Control in Stage 13 | Verification |
| --- | --- | --- |
| Local-only deployment & auth honesty | Binds to loopback (`127.0.0.1`) by default (`security.require_loopback_management: true`); UI banner explicitly states single-analyst local mode with no multi-user auth/RBAC. | `internal/config/validation.go`, `internal/analyst/static/index.html` |
| Strict CSP & XSS prevention | Responses enforce `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`; `app.js` uses `document.createElement` + `textContent` exclusively (zero `.innerHTML`). | `TestAnalystAPIEndpointsAndSecurityHeaders`, `TestEmbeddedStaticUIXSSSAndAccessibilityInvariants` |
| Route & parameter validation | API handlers validate all IDs (`hasUnsafeID`), reject `..`/`/`/`\`/NUL with `400`, enforce `GET` vs `POST` method restrictions (`405`), and serve XML downloads with `Content-Disposition: attachment`. | `TestAnalystAPIEndpointsAndSecurityHeaders` |
| Read-only sample & safe actions | Sample bytes are never served or rendered; no sandbox execution or host shell endpoints exist; report generation requires explicit confirmation and serializes concurrent writes. | `internal/analyst/server.go`, `internal/analyst/static/app.js` |

## 15. Stage 14 Security Hardening, Remediation Log & Residual Risks

Stage 14 audited Stages 0–13 and remediated four confirmed findings, backed by `tests/adversarial_security_test.go`:

| Finding ID | Severity | Component | Remediation | Verification |
| --- | --- | --- | --- | --- |
| `F-14-001` | Medium | `internal/analyst/server.go` | Added `requireSameOrigin` (`Sec-Fetch-Site` / `Origin` checks), `Content-Type: application/json` enforcement on `POST /api/v1/reports/generate`, and strict allowlist `hasUnsafeID` (`[A-Za-z0-9._:-]`). | `TestStage14AdversarialSecurityRegressionSuite` |
| `F-14-002` | Low | `internal/analyst/server.go` | Sanitized `handleReportGenerate` error responses so host filesystem paths are not disclosed. | `TestStage14AdversarialSecurityRegressionSuite` |
| `F-14-003` | Low | `internal/report/xsd.go` | Added `maxXMLTokens` (`250000`) bound in `parseNodeTree` alongside `maxXMLDepth` (`32`) and `max_report_bytes`. | `TestStage14AdversarialSecurityRegressionSuite` |
| `F-14-004` | Medium | `internal/ai/backend.go` | Added defense-in-depth loopback host check inside `ai.NewBackend` when `allow_non_loopback` is `false`. | `TestStage14AdversarialSecurityRegressionSuite` |

### Control Assurance Classification & Residual Risks

- **Tested Controls (Automated):** Path traversal/symlink rejection, `O_NOFOLLOW` reads, XXE/DOCTYPE/entity-expansion rejection, XSD validation, canonical report digest tamper detection, Stage 3 evidence tamper detection, AI prompt delimiting & citation validation, Analyst API CSRF/ID/CSP/XSS defenses.
- **Host-Gated / Unverified on This Host:** Live Firecracker KVM isolation (`TestStage4LiveFirecrackerMicroVMLifecycle`), live `nftables`/netns/INetSim containment (`TestStage5PrivilegedNetworkIsolationAndINetSim`), live Ollama inference (`TestStage10LiveOllamaIntegration`), and headless-browser E2E UI tests (Node/Playwright absent).
- **Residual Risks:**
  1. Single-analyst local deployment has no multi-user authentication/RBAC; `mantis serve` must remain bound to `127.0.0.1` on a trusted single-analyst host.
  2. Single-host `0400`/`0440` permissions and SHA-256 chaining provide **tamper detection**, not hardware-enforced WORM tamper-proofing against a compromised root user.
  3. No `govulncheck`/`gosec` binary was installed on this host; `go.mod` contains only `gopkg.in/yaml.v3 v3.0.1` plus Go `1.27.4` stdlib.
