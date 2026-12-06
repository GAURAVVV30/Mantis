# Mantis

**MANTIS** (**M**alware **A**nalysis & **N**etwork **T**hreat **I**nvestigation **S**ystem) is a local-first, offline-capable malware analysis and forensic investigation platform written in Go.

## Current Status

- **Stage 0 (Repository Audit & Architecture Baseline):** Verified
- **Stage 1 (Project Foundation & Go Orchestrator):** Verified
- **Stage 2 (Sample Ingestion & Case Management):** Verified
- **Stage 3 (Evidence Storage & Provenance):** Verified
- **Stage 4 (Sandbox Runtime Abstraction & Firecracker Integration):** Verified (mock/unit verified; live VM test requires host `firecracker` + kernel/rootfs)
- **Stage 5 (Network Isolation & INetSim Integration):** Verified (mock/unit verified; live netns/INetSim test requires `CAP_NET_ADMIN` + `inetsim`)
- **Stage 6 (Execution Controller & Detonation Lifecycle):** Verified (mock/fake-runtime verified; live VM/netns execution requires Stage 4+5 host prerequisites)
- **Stage 7 (Telemetry & Behavioral Monitoring):** Verified (unit/UDS/Stage-6 integration verified; live in-guest eBPF agent requires Stage 4+5 host prerequisites)
- **Stage 8 (Telemetry Processing & Correlation):** Verified (deterministic normalization, correlation rules, factual behavioral records, derived evidence)
- **Stage 9 (Threat Intelligence & Local Knowledge Base):** Verified (offline-first local KB, MANTIS JSON & STIX 2.1 bounded importers, provenance/conflict/freshness tracking, Stage 8 enrichment)
- **Stage 10 (Local AI Analysis & RAG):** Verified (loopback Ollama/`llama.cpp` adapter, case-scoped RAG, prompt-injection delimiting, strict JSON & citation validation; live Ollama test host-gated)
- **Stage 11 (MITRE ATT&CK Mapping & Risk Assessment):** Verified (versioned local ATT&CK dataset store, deterministic & AI-validated mapping, 5-factor explainable risk model, reassessment history)
- **Stage 12 (XML Forensic Report Generation):** Verified (`mantis-forensic-report-v1.xsd`, XXE-safe pure-Go XSD validator, canonical SHA-256 digest, immutable revisions, Stage 3 derived evidence)
- **Stage 13 (Analyst Interface & Investigation Experience):** Verified (loopback `/api/v1/*` REST API + embedded offline ES2022 Web UI on `mantis serve`, strict CSP, `textContent`-only DOM; live browser E2E requires Node/Playwright)
- **Stage 14 (Security Hardening & Adversarial Validation):** Verified (Stages 0–13 security audit, `F-14-001`–`F-14-004` remediations, adversarial regression suite; privileged KVM/netns/Ollama/browser E2E host-gated)
- **Stage 15 (End-to-End Integration & Release):** Verified (full E2E & degradation tests, reproducible `make release` with `SHA256SUMS` & `sbom-modules.json`, [docs/release-notes.md](docs/release-notes.md); `RELEASE_READY_FOR_REVIEW`)
- **Stage 16 (Architecture Gap Audit & Readiness):** Verified (read-only audit in `audit/`)
- **Stage 17 (Secure Archive Intake & Controlled Guest Transfer):** Verified (`internal/intake`, metadata-only `zip`/`tar`/`gzip` validation without host extraction, authenticated `UDSGuestTransport`, `/api/v1/intake/*` APIs & `#intake` UI)
- **Stage 18 (Secure Guest-Side Archive Processing):** Verified (`internal/guestextract`, bounded guest-only `zip`/`tar`/`gzip` extraction, decompression-bomb/traversal/symlink/collision guards, nested archive limits, UDS RPC & Stage 3 derived manifest provenance)
- **Stage 19 (Static Malware Analysis Pipeline):** Verified (`internal/staticanalysis`, panic-guarded `debug/pe` & `debug/elf`, entropy/W+X/overlay, bounded strings, embedded signatures, local static rules, Stage 18 manifest batch integration)
- **Stage 20 (Controlled Dynamic Analysis & Detonation):** Verified (`internal/detonation`, policy-enforced disposable microVM lifecycle, fail-closed `VerifyIsolation` gating, `UDSGuestLauncher`, normalized timeline/trust/findings, deterministic cleanup + `Reconcile`, Stage 3 derived provenance, `/api/v1/detonation/*`)
- **Stage 21 (Kernel Malware Analysis Profile):** Verified (`internal/kernelprofile`, immutable guest kernel profile registry, ELF/`.modinfo`/`vermagic` compatibility checks, capability detection, 7-level guest-compromise-aware trust model, crash/integrity classification, `/api/v1/kernel/*`)
- **Stage 22 (Telemetry Data Lake & Parquet Storage):** Verified (`internal/datalake`, 4-layer raw/norm/Parquet/catalog pipeline, pure-Go `PAR1` Parquet writer+reader with `gzip`/`uncompressed`, low-cardinality partitioning, SHA-256 integrity manifests, bounded queue/backpressure/DLQ, retention with `PreservationHold`, `/api/v1/datalake/*`)
- **Stage 23 (DuckDB + Polars Telemetry Analytics Engine):** Verified (`internal/analytics` + `analytics/mantis_analytics/`, allowlisted query templates, path/SQLi confinement, execution-scoped correlations, versioned derived features & lineage, `native_go` Parquet backend + locked DuckDB/Polars runner, `/api/v1/analytics/*`)

See [docs/stage-status.md](docs/stage-status.md) and [docs/component-status.md](docs/component-status.md) for current details.

## Repository Layout

```text
mantis/
├── cmd/mantis/           # CLI entrypoint
├── internal/
│   ├── ai/               # Stage 10 local AI adapter, case-scoped RAG & citation validator
│   ├── analyst/          # Stage 13 loopback REST API & embedded offline Web UI
│   ├── app/              # Application wiring & lifecycle state machine
│   ├── attack/           # Stage 11 versioned ATT&CK dataset store & behavioral mapper
│   ├── cases/            # Stage 2 forensic case registration & duplicate index
│   ├── cli/              # CLI subcommand router
│   ├── config/           # YAML loader, MANTIS_* env overrides & validation
│   ├── correlation/      # Stage 8 telemetry normalization & correlation engine
│   ├── evidence/         # Stage 3 verifiable evidence vault & custody log
│   ├── execution/        # Stage 6 controlled detonation lifecycle controller
│   ├── health/           # HTTP /healthz and /readyz handlers
│   ├── ingest/           # Stage 2 sample validation, audit logs & orchestration
│   ├── intel/            # Stage 9 offline-first threat intel KB & Stage 8 enrichment
│   ├── interfaces/       # Minimal module contracts (Stages 2–12)
│   ├── logger/           # Structured log/slog logger
│   ├── network/          # Stage 5 isolated netns/nftables & INetSim controller
│   ├── platform/         # OS signal handling
│   ├── report/           # Stage 12 XSD-validated XML forensic report generator
│   ├── risk/             # Stage 11 explainable risk assessment & history
│   ├── sample/           # Stage 2 magic-byte ID & content-addressed store
│   ├── sandbox/          # Stage 4 sandbox runtime & Firecracker adapter
│   └── telemetry/        # Stage 7 bounded telemetry collector & guest UDS transport
├── configs/              # Example YAML configuration
├── docs/                 # Architecture, status, dependency & security docs
├── scripts/              # Verification scripts
└── tests/                # Foundation integration tests
```

## Quick Start (Stage 1)

### Build

```bash
make build
```

### CLI Commands

Note: The Stage 1 specification lists `maa` command examples (`maa version`, `maa config validate`, `maa doctor`, `maa serve`). In this repository, the compiled binary is `mantis`:

```bash
./bin/mantis version
./bin/mantis config validate --config configs/config.example.yaml
./bin/mantis doctor --config configs/config.example.yaml
./bin/mantis serve --config configs/config.example.yaml
./bin/mantis sample ingest --config configs/config.example.yaml /path/to/sample.bin
./bin/mantis sample ingest --config configs/config.example.yaml --json /path/to/sample.bin
./bin/mantis case list --config configs/config.example.yaml
./bin/mantis case get --config configs/config.example.yaml <CASE-ID>
./bin/mantis evidence list --config configs/config.example.yaml [--case <CASE-ID>]
./bin/mantis evidence inspect --config configs/config.example.yaml <EVIDENCE-ID>
./bin/mantis evidence verify --config configs/config.example.yaml (<EVIDENCE-ID> | --case <CASE-ID>)
./bin/mantis evidence manifest --config configs/config.example.yaml <CASE-ID>
./bin/mantis evidence finalize --config configs/config.example.yaml <EVIDENCE-ID>
./bin/mantis sandbox check --config configs/config.example.yaml
./bin/mantis sandbox status --config configs/config.example.yaml
./bin/mantis network check --config configs/config.example.yaml
./bin/mantis network status --config configs/config.example.yaml
./bin/mantis execution start --config configs/config.example.yaml --case <CASE-ID> --evidence <EVIDENCE-ID>
./bin/mantis execution status --config configs/config.example.yaml <EXECUTION-ID>
./bin/mantis execution cancel --config configs/config.example.yaml <EXECUTION-ID>
./bin/mantis execution list --config configs/config.example.yaml
./bin/mantis telemetry status --config configs/config.example.yaml
./bin/mantis telemetry sources --config configs/config.example.yaml
./bin/mantis telemetry inspect --config configs/config.example.yaml <EXECUTION-ID>
./bin/mantis telemetry process --config configs/config.example.yaml <EXECUTION-ID>
./bin/mantis telemetry correlations --config configs/config.example.yaml <EXECUTION-ID>
./bin/mantis telemetry behavior --config configs/config.example.yaml <EXECUTION-ID>
./bin/mantis telemetry processing-status --config configs/config.example.yaml <EXECUTION-ID>
./bin/mantis intel import --config configs/config.example.yaml /path/to/feed.json
./bin/mantis intel lookup --config configs/config.example.yaml <INDICATOR>
./bin/mantis intel sources --config configs/config.example.yaml
./bin/mantis intel status --config configs/config.example.yaml
./bin/mantis intel verify --config configs/config.example.yaml
./bin/mantis intel enrich --config configs/config.example.yaml <EXECUTION-ID>
./bin/mantis ai status --config configs/config.example.yaml
./bin/mantis ai models --config configs/config.example.yaml
./bin/mantis ai analyze --config configs/config.example.yaml --case <CASE-ID> [--execution <EXECUTION-ID>]
./bin/mantis ai analysis --config configs/config.example.yaml <ANALYSIS-ID>
./bin/mantis attack status --config configs/config.example.yaml
./bin/mantis attack dataset validate --config configs/config.example.yaml /path/to/attack.json
./bin/mantis attack dataset import --config configs/config.example.yaml /path/to/attack.json
./bin/mantis attack map --config configs/config.example.yaml <EXECUTION-ID>
./bin/mantis attack techniques --config configs/config.example.yaml <EXECUTION-ID>
./bin/mantis risk assess --config configs/config.example.yaml <EXECUTION-ID>
./bin/mantis risk show --config configs/config.example.yaml <ASSESSMENT-ID>
./bin/mantis risk history --config configs/config.example.yaml <EXECUTION-ID>
./bin/mantis report generate --config configs/config.example.yaml [--execution <EXECUTION-ID>] <CASE-ID>
./bin/mantis report list --config configs/config.example.yaml [<CASE-ID>]
./bin/mantis report inspect --config configs/config.example.yaml <REPORT-ID>
./bin/mantis report validate --config configs/config.example.yaml /path/to/report.xml
./bin/mantis report verify --config configs/config.example.yaml <REPORT-ID>
```

### Stage 4 Host Prerequisites (Firecracker)

Live microVM execution requires a Linux host with:

1. `/dev/kvm` character device with read/write access for the service user.
2. `firecracker` binary in `PATH` (or configured via `sandbox.firecracker_bin`).
3. `jailer` binary when `sandbox.require_jailer: true` (recommended for production).
4. Trusted guest kernel image (`sandbox.kernel_path`) and read-only base rootfs (`sandbox.rootfs_path`).

To run the optional live Firecracker VM integration test:

```bash
MANTIS_TEST_KERNEL_PATH=/path/to/vmlinux MANTIS_TEST_ROOTFS_PATH=/path/to/rootfs.ext4 go test -v ./tests -run TestStage4LiveFirecrackerMicroVMLifecycle
```

### Health & Readiness Endpoints

When `mantis serve` is running (bound to `127.0.0.1:8080` by default):

- `GET /healthz` — Liveness probe
- `GET /readyz` — Readiness probe (returns `503 Service Unavailable` during startup/shutdown)

### Verification

```bash
./scripts/verify.sh
```
