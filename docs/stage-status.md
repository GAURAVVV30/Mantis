# MANTIS Stage Status Tracker

Status states: `NOT_STARTED`, `IN_PROGRESS`, `IMPLEMENTED`, `TESTED`, `VERIFIED`, `BLOCKED`, `ACCEPTED`.

| Stage | Title | Status | Notes |
| --- | --- | --- | --- |
| Stage 0 | Repository Audit & Architecture Baseline | VERIFIED | Baseline audited (`204e330`); architecture, component matrix, dependency map, security boundaries, and roadmap created. |
| Stage 1 | Project Foundation & Go Orchestrator | VERIFIED | Go foundation, CLI (`version`, `config validate`, `doctor`, `serve`), YAML/env config, `log/slog`, lifecycle, `/healthz`, `/readyz`, and minimal contracts implemented and verified. |
| Stage 2 | Sample Ingestion & Case Management | VERIFIED | Implemented `internal/sample`, `internal/cases`, `internal/ingest`, `mantis sample ingest` / `case list` / `case get`, config extensions, and unit/integration tests. |
| Stage 3 | Evidence Storage & Provenance | VERIFIED | Implemented `internal/evidence`, Stage 2 ingestion integration, CLI `evidence` commands, and tamper-detection tests. |
| Stage 4 | Sandbox Runtime Abstraction | VERIFIED | Implemented `internal/sandbox`, `sandbox` config & validation, `mantis sandbox check|status`, and unit/mock integration tests (live VM test host-gated). |
| Stage 5 | Network Isolation & INetSim | VERIFIED | Implemented `internal/network`, `network` config & validation, `mantis network check|status`, and unit/mock tests (privileged netns/INetSim test host-gated). |
| Stage 6 | Execution Controller & Detonation Lifecycle | VERIFIED | Implemented `internal/execution`, `execution` config & CLI (`start|status|cancel|list`), and unit/fake-runtime integration tests. |
| Stage 7 | Telemetry & Behavioral Monitoring | VERIFIED | Implemented `internal/telemetry`, Stage 6 integration, `telemetry` config & CLI (`status|sources|inspect`), and unit/integration tests. |
| Stage 8 | Telemetry Processing & Correlation | VERIFIED | Implemented `internal/correlation` (streaming normalization, clock-skew/gap detection, duplicate fingerprinting, `R001`–`R004` correlation rules, factual behavioral records, derived evidence registration, idempotent reprocessing), `processing` config & CLI (`process|correlations|behavior|processing-status`), and unit/integration tests (`gofmt`, `go vet`, `go test -race`, `go build`, `verify.sh` passed). Pending user acceptance (`ACCEPTED`). |
| Stage 9 | Threat Intelligence & Local Knowledge Base | NOT_STARTED | — |
| Stage 10 | Local AI Analysis & RAG | NOT_STARTED | — |
| Stage 11 | MITRE ATT&CK Mapping & Risk Assessment | NOT_STARTED | — |
| Stage 12 | XML Forensic Report Generation | NOT_STARTED | — |
| Stage 13 | Analyst Interface & Investigation Experience | NOT_STARTED | — |
| Stage 14 | Security Hardening & Adversarial Validation | NOT_STARTED | — |
| Stage 15 | End-to-End Integration & Release | NOT_STARTED | — |
