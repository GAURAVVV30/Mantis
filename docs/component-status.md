# MANTIS Component Status Matrix

This matrix tracks the implementation, testing, and verification status of every MANTIS component. No component may be marked implemented or complete unless verified in code and tests.

## Legend

- **Implemented**: Code exists and fulfills current stage requirements.
- **Tested**: Automated tests exist and pass for the component.
- **Verified**: Implementation, automated tests, and runtime checks verified.
- **Partially Implemented**: Skeleton or contract exists; full logic deferred to a later stage.
- **Not Implemented**: Not yet built (scheduled for future stage).

## Stage 0 Baseline (Before Stage 1)

At the initial repository inspection (`204e330`), zero Go components existed; only `README.md` (`# Mantis`) was present.

## Component Matrix (Stages 0–3)

| Component | Package / Path | Target Stage | Status | Notes |
| --- | --- | --- | --- | --- |
| Entrypoint | `cmd/mantis/main.go` | Stage 1 | Verified | Invokes `cli.Execute` and maps exit codes |
| CLI Router | `internal/cli/root.go` | Stage 1–3 | Verified | `version`, `config validate`, `doctor`, `serve`, `sample ingest`, `case ...`, `evidence ...` |
| Config Model & Loader | `internal/config/config.go`, `loader.go` | Stage 1–3 | Tested | Strict YAML (`gopkg.in/yaml.v3`, `KnownFields(true)`) + `MANTIS_*` env overrides incl. Stage 2–3 settings |
| Config Validation | `internal/config/validation.go` | Stage 1–3 | Tested | Loopback bind checks, timeout/path/level/format/sample-limit/evidence-limit validation |
| Structured Logger | `internal/logger/logger.go` | Stage 1 | Tested | Go `log/slog` JSON/text handler with service/component attributes |
| App & Lifecycle | `internal/app/app.go`, `lifecycle.go` | Stage 1 | Tested | State machine, ordered startup, rollback, graceful shutdown, `RunDoctor` |
| Health & Readiness | `internal/health/health.go` | Stage 1 | Tested | `/healthz` and `/readyz` HTTP endpoints with method restrictions |
| Platform Signals | `internal/platform/signals.go` | Stage 1 | Verified | `SIGINT` / `SIGTERM` context cancellation verified via `mantis serve` |
| Future Contracts | `internal/interfaces/contracts.go` | Stage 1 | Verified | All Stage 2–12 contracts (`SampleIngestor`, `CaseManager`, `EvidenceStore`, `SandboxRuntime`, `NetworkController`, `ExecutionController`, `TelemetryCollector`, `ThreatIntelProvider`, `AIAnalyzer`, `ReportGenerator`) implemented |
| Sample Identification & Store | `internal/sample/` | Stage 2 | Tested | Magic-byte identification, streaming SHA-256, `0400` content-addressed storage, non-overwrite |
| Case Management | `internal/cases/` | Stage 2 | Tested | `CASE-*` IDs, lifecycle state transitions, SHA-256 duplicate index, manifests, `interfaces.CaseManager` |
| Sample Ingestion Service | `internal/ingest/` | Stage 2–3 | Verified | Path/symlink/regular-file validation, audit logs, Stage 3 raw evidence registration |
| Evidence Storage & Provenance | `internal/evidence/` | Stage 3 | Verified | `blobs/raw` vs `blobs/derived`, `0400` sealed records, hash-chained custody log, manifests, `interfaces.EvidenceStore` |
| Firecracker Sandbox Runtime | `internal/sandbox/` | Stage 4 | Verified (mock/unit; live VM host-gated) | `FirecrackerRuntime`, UDS API client, process supervisor, disposable rootfs overlay, prerequisite checks, `interfaces.SandboxRuntime`; live VM boot skipped when `firecracker`/assets absent |
| Network Isolation & INetSim | `internal/network/` | Stage 5 | Verified (mock/unit; privileged netns host-gated) | `IsolationManager`, `/30` netns/TAP topology, `nftables` default-deny rules, INetSim config & supervisor, `interfaces.NetworkController`; privileged netns test skipped when `CAP_NET_ADMIN`/`inetsim` absent |
| Execution Controller | `internal/execution/` | Stage 6–7 | Verified (mock/unit; live VM/netns host-gated) | `Controller`, 13-state lifecycle, fail-closed preconditions, safe staging, timeout/cancel/crash/reconcile recovery, telemetry hooks, `interfaces.ExecutionController` |
| Telemetry & Behavioral Monitoring | `internal/telemetry/` | Stage 7 | Verified (unit/UDS/integration) | Bounded collector, authenticated guest UDS (`guest.sock`), host-vs-guest trust tags, loss accounting, raw & summary evidence registration, `interfaces.TelemetryCollector` |
| Telemetry Processing & Correlation | `internal/correlation/` | Stage 8 | Verified (unit/integration) | Deterministic streaming normalization, clock-skew & gap handling, duplicate fingerprinting, `R001`–`R004` correlation rules, factual behavioral records, derived evidence registration |
| Threat Intel & Local KB | `internal/intel/` | Stage 9 | Verified (unit/CLI/integration) | Offline-first local KB (`schema.json` v1, atomic records & hashed index), MANTIS JSON & STIX 2.1 bounded importers, normalization, conflict & freshness tracking, Stage 8 enrichment, `interfaces.ThreatIntelProvider` |
| Local AI Analysis & RAG | `internal/ai/` | Stage 10 | Verified (unit/CLI/fake-LLM; live Ollama host-gated) | `OllamaBackend` & `LlamaCppBackend` (loopback-only), deterministic case-scoped RAG retriever, prompt-injection delimiting, strict JSON & citation validator, `interfaces.AIAnalyzer`, derived evidence registration |
| MITRE ATT&CK & Risk Scoring | `internal/attack/`, `internal/risk/` | Stage 11 | Verified (unit/CLI/integration) | Versioned local ATT&CK dataset store, deterministic & AI-validated mapping, 5-factor explainable risk model, reassessment history, derived evidence registration |
| XML Forensic Report | `internal/report/`, `schemas/` | Stage 12 | Verified (unit/CLI/integration) | Versioned XSD (`urn:mantis:forensic-report:v1`), XXE-safe pure-Go XSD validator, canonical SHA-256 digest, immutable revisions, `interfaces.ReportGenerator` |
| Analyst UI / API | `internal/analyst/`, `internal/app/` | Stage 13 | Verified (API/embed UI; headless browser E2E host-gated) | Loopback `/api/v1/*` REST endpoints + embedded offline HTML5/ES2022 UI (`textContent`-only DOM, strict CSP, ARIA landmarks); single-analyst local mode (no multi-user auth) |
