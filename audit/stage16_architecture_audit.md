# MANTIS — Stage 16: Architecture Gap Audit & Readiness Assessment

## 1. Executive Summary

- **What is genuinely complete (Implemented and verified via Go source inspection and safe offline tests):**
  - Core Go orchestrator (`cmd/mantis`, `internal/app`, `internal/config`, `internal/logger`, `internal/health`, `internal/platform`, `internal/interfaces`).
  - Safe host-side sample ingestion, magic-byte identification, `0400` content-addressed storage, case management, and hash-chained Stage 3 evidence vault (`internal/sample`, `internal/cases`, `internal/ingest`, `internal/evidence`).
  - Stage 8 JSONL normalization and deterministic correlation (`R001`–`R004`), Stage 9 offline threat intel KB (JSON/STIX 2.1), Stage 10 loopback Ollama/`llama.cpp` HTTP adapter + deterministic RAG + citation validation, Stage 11 local ATT&CK dataset + 5-factor risk model, Stage 12 XSD-validated XML reporting (`urn:mantis:forensic-report:v1`), Stage 13 loopback Analyst REST API + embedded ES2022 Web UI, Stage 14 security hardening (`F-14-001`–`F-14-004`), and Stage 15 reproducible release packaging (`scripts/release.sh`).
- **What is partially implemented or host-gated:**
  - Firecracker microVM runtime (`internal/sandbox`) and `nftables`/netns/INetSim isolation (`internal/network`): host-side Go adapters and unit/mock tests are implemented, but live VM boot and live `CAP_NET_ADMIN` + `inetsim` containment remain **Unable to verify** on this host due to missing `firecracker`, `/dev/kvm`, `inetsim`, and `CAP_NET_ADMIN`.
  - Telemetry (`internal/telemetry`): host-side authenticated UDS collector (`guest.sock`) is implemented, but the in-guest telemetry agent is **Missing**.
  - Static analysis (`internal/sample/identify.go`): magic-byte identification only; PE/ELF/Mach-O parsing, strings, imports, sections, and signatures are **Missing**.
  - Analyst UI (`internal/analyst`): read/inspect/report views exist, but compressed sample upload (`POST`) is **Missing**.
- **What is completely missing vs. target Stages 17–25 workflow:**
  - Compressed archive intake policy & upload API, gRPC/protobuf host↔guest control & file-transfer channel, guest-side archive extraction, static PE/ELF analyzer, kernel-analysis guest instrumentation, Apache Parquet / DuckDB / Polars analytics pipeline, SLM fine-tuning/LoRA workflow, and ReAct tool-calling agent orchestration.

## 2. Current Verified Architecture

```text
CLI (internal/cli) / Loopback HTTP UI & API (internal/analyst @ 127.0.0.1:8080)
  └── Orchestrator (internal/app, internal/config, internal/cases, internal/evidence)
        ├── Sample Intake (internal/ingest, internal/sample) [host-side, no extraction]
        ├── Execution & Isolation (internal/execution, internal/sandbox, internal/network) [live KVM/netns host-gated]
        ├── Telemetry & Correlation (internal/telemetry, internal/correlation) [JSONL; guest agent missing]
        ├── Threat Intel & ATT&CK/Risk (internal/intel, internal/attack, internal/risk) [atomic JSON stores]
        ├── Local AI & RAG (internal/ai -> Ollama/llama.cpp loopback HTTP) [live LLM host-gated]
        └── XML Forensic Reporting (internal/report + schemas/mantis-forensic-report-v1.xsd)
```

## 3. Existing Component Inventory & Actual Status (Stages 0–15)

| Stage | Component / Package | Classification | Evidence |
| --- | --- | --- | --- |
| Stage 0 | Baseline & Docs (`docs/`) | Implemented and verified | `docs/architecture.md`, `docs/security-boundaries.md`, `docs/stage-status.md` |
| Stage 1 | Go Foundation (`cmd/mantis`, `internal/app`, `config`, `logger`, `health`) | Implemented and verified | `go vet`, `go build`, `internal/app`, `internal/config`, `internal/health` tests pass |
| Stage 2 | Sample Ingestion & Cases (`internal/sample`, `cases`, `ingest`) | Implemented and verified | Magic-byte ID (`identify.go`), `0400` store, `O_NOFOLLOW` ingestion, tests pass |
| Stage 3 | Evidence Vault (`internal/evidence`) | Implemented and verified | Raw vs derived blobs, hash-chained `custody/*.jsonl`, `Verify` tamper tests pass |
| Stage 4 | Firecracker Runtime (`internal/sandbox`) | Partially implemented | `FirecrackerRuntime`, UDS `APIClient`, overlay/process pass unit tests; `TestStage4LiveFirecrackerMicroVMLifecycle` skipped (`firecracker`/`/dev/kvm` absent) |
| Stage 5 | Network Isolation (`internal/network`) | Partially implemented | `IsolationManager` & `nftables` ruleset unit tests pass; `TestStage5PrivilegedNetworkIsolationAndINetSim` skipped (`inetsim`/`CAP_NET_ADMIN` absent) |
| Stage 6 | Execution Controller (`internal/execution`) | Implemented and verified | 13-state lifecycle, `StageSample` (host dir), `Reconcile` pass with fake runtime/network; no guest transfer transport yet |
| Stage 7 | Telemetry Collector (`internal/telemetry`) | Partially implemented | Host-side `guest.sock` UDS server & loss accounting pass; in-guest telemetry agent binary missing |
| Stage 8 | Telemetry Processing (`internal/correlation`) | Implemented and verified | Streaming JSONL normalizer & `R001`–`R004` correlator pass; JSON only (no Parquet/DuckDB/Polars) |
| Stage 9 | Threat Intel KB (`internal/intel`) | Implemented and verified | Atomic JSON/index store, MANTIS JSON & STIX 2.1 bounded importers, Stage 8 enrichment pass |
| Stage 10 | Local AI & RAG (`internal/ai`) | Partially implemented | Loopback Ollama/`llama.cpp` HTTP clients, deterministic RAG, prompt-injection delimiting, citation validator pass with fake HTTP server; live Ollama skipped; no fine-tuning/ReAct |
| Stage 11 | ATT&CK & Risk (`internal/attack`, `internal/risk`) | Implemented and verified | Versioned dataset store, deterministic rules + validated AI proposals, 5-factor risk model pass |
| Stage 12 | XML Reporting (`internal/report`, `schemas/`) | Implemented and verified | Pure-Go XXE-safe XSD validator, canonical SHA-256 digest, immutable revisions pass |
| Stage 13 | Analyst Interface (`internal/analyst`) | Partially implemented | Loopback `/api/v1/*` + embedded ES2022 UI pass `httptest`; no sample upload API, no multi-user auth, no headless browser E2E |
| Stage 14 | Security Hardening (`tests/adversarial_security_test.go`) | Implemented and verified | `F-14-001`–`F-14-004` remediated & tested; `govulncheck` absent on host |
| Stage 15 | Integration & Release (`scripts/release.sh`, `tests/stage15_e2e_test.go`) | Implemented and verified | Full E2E with mocks + reproducible `make release` (`SHA256SUMS`, `sbom-modules.json`) pass |

## 4. Confirmed Gaps & Architectural Inconsistencies

1. **Host-to-Guest Transport Gap:** `execution.StageSample` writes to a host staging directory, and `telemetry.transport` opens a host UDS (`guest.sock`), but no gRPC/protobuf or vsock file-transfer/control channel exists to push samples into a running Firecracker microVM.
2. **Missing Guest Agent & Kernel Instrumentation:** No guest binary exists to extract archives inside the VM, launch samples, or stream process/file/network/syscall telemetry back to `guest.sock`.
3. **Static Analysis Depth:** `internal/sample/identify.go` only inspects the first 512 bytes for magic numbers; no PE/ELF/Mach-O structural parser, string extractor, import table analyzer, or signature engine exists.
4. **Data Analytics Stack:** Stage 8 persists JSON files; Apache Parquet, DuckDB, and Polars are absent from `go.mod` and `internal/`.
5. **AI Lifecycle Gaps:** `internal/ai` supports single-turn grounded JSON generation over HTTP; SLM fine-tuning, LoRA adapters, ReAct multi-step orchestration, and formal tool-call authorization are absent.
6. **Sample Upload in Analyst UI:** `internal/analyst/server.go` exposes read endpoints and report generation, but no multipart/JSON sample intake endpoint (`POST`) exists for the Web UI.
7. **Doc vs. Code Naming Minor Drift:** Early roadmap docs mentioned SQLite for Stage 9 and React/Node for Stage 13; actual implementation uses atomic JSON persistence (`internal/intel`) and embedded vanilla ES2022 (`internal/analyst/static`) to remain 100% offline and dependency-free.

## 5. Risks & Readiness Assessment

- **High Risk if unaddressed before live detonation:** Attempting live malware archive analysis without gRPC/vsock transfer + guest-side bounded extraction risks either non-functional detonation or unsafe host-side archive handling.
- **Readiness Decision:** The Stage 0–15 Go foundation, evidence vault, reporting, and security boundaries are **solid and ready for reuse**. Stage 17 (Compressed Sample Intake & Archive Policy) can begin immediately once its scope is locked to **host-side validation and metadata-only storage without host extraction**.
