# MANTIS — Stage 16: Intended Workflow Gap Analysis (A–J)

## A. Compressed Sample Intake
- **Expected behavior:** Frontend & CLI accept permitted archive formats, backend validates archive metadata without host-side extraction, computes SHA-256, enforces size/format limits, and registers immutable raw evidence.
- **Current behavior:** CLI (`mantis sample ingest`) and `internal/ingest` accept any regular non-symlink file <= `max_sample_bytes`, identify magic bytes (`zip`, `gzip`, `tar` recognized in `internal/sample/identify.go`), and store `0400` raw bytes without extracting. No Analyst UI/API upload endpoint exists.
- **Verified implementation:** `internal/ingest/ingest.go`, `internal/sample/store.go`, `internal/sample/identify.go`.
- **Missing functionality:** `POST /api/v1/samples/ingest` in `internal/analyst`, explicit archive format allowlist/policy, archive metadata envelope (`archive_format`, `is_archive`), and UI upload screen.
- **Required dependencies:** `internal/ingest`, `internal/evidence`, `internal/cases`, `internal/analyst`.
- **Proposed acceptance criteria:** Permitted archives uploaded via UI or CLI are stored raw (`0400`), never extracted on host, and rejected if oversized/disallowed/symlinked.

## B. Controlled Guest Transfer
- **Expected behavior:** Go orchestrator initiates controlled transfer into Firecracker microVM over an authenticated gRPC/vsock channel with post-transfer SHA-256 verification.
- **Current behavior:** `internal/execution/staging.go` stages `sample.bin` into a host directory (`jobs/<exec_id>/staging/sample.bin`); `internal/telemetry/transport.go` opens a host UDS (`guest.sock`) for JSONL telemetry only. Zero `.proto`/gRPC definitions exist.
- **Verified implementation:** `internal/execution/staging.go`, `internal/telemetry/transport.go`.
- **Missing functionality:** Protobuf/gRPC service contract, host client + guest server over `virtio-vsock`, mutual/token authentication, chunked bounded transfer, and guest-side SHA-256 ack.
- **Required dependencies:** `google.golang.org/grpc` + `protobuf` (or stdlib/vsock framing), Firecracker `vsock` device config, guest agent binary.
- **Proposed acceptance criteria:** Host transfers staged archive/sample to guest over authenticated channel; guest verifies SHA-256 before execution; host never exposes host filesystem mounts.

## C. Guest-Side Extraction
- **Expected behavior:** Archive extraction occurs strictly inside disposable guest workspace with zip-slip traversal rejection, decompression-ratio/byte limits, nested-depth limits, and timeouts.
- **Current behavior:** Missing.
- **Verified implementation:** None (`grep` for `archive/zip` / `archive/tar` returned 0 matches).
- **Missing functionality:** In-guest bounded extractor + provenance manifest of extracted member hashes sent back to host as derived metadata.
- **Required dependencies:** Stage 18 gRPC/vsock guest transport, guest rootfs workspace.
- **Proposed acceptance criteria:** Zip-slip (`../`), symlinks, and decompression bombs fail safely inside the guest without affecting the host.

## D. Static Analysis
- **Expected behavior:** File ID, hashing, PE/ELF/Mach-O parsing, strings, imports, section entropy/characteristics, signatures, and structured static results.
- **Current behavior:** Only 512-byte magic-byte identification and SHA-256 (`internal/sample/identify.go`, `internal/sample/store.go`).
- **Verified implementation:** `internal/sample/identify.go`.
- **Missing functionality:** `debug/pe`, `debug/elf`, `debug/macho` parsers, bounded ASCII/UTF-16 string extraction, section entropy, signature/YARA matching, and Stage 3 derived `static_analysis` evidence registration.
- **Required dependencies:** Go stdlib `debug/pe`, `debug/elf`, `debug/macho`, `internal/evidence`.
- **Proposed acceptance criteria:** Malformed PE/ELF binaries cannot panic parsers; bounded static JSON registers as `ClassDerived` evidence.

## E. Dynamic Analysis
- **Expected behavior:** Disposable Firecracker microVM, explicit execution policy, resource limits, network isolation, INetSim, and teardown.
- **Current behavior:** Implemented in `internal/sandbox`, `internal/network`, `internal/execution` and verified with unit/mock tests; live KVM & `CAP_NET_ADMIN`+`inetsim` tests skipped on this host.
- **Verified implementation:** `internal/sandbox/`, `internal/network/`, `internal/execution/`.
- **Missing functionality:** Host environment prerequisites (`/dev/kvm`, `firecracker`, `inetsim`, `CAP_NET_ADMIN`) and guest rootfs image containing the Stage 18/19/21 guest agent.
- **Required dependencies:** Linux KVM host, Firecracker, INetSim, guest rootfs/kernel.
- **Proposed acceptance criteria:** Benign fixture executes inside live microVM with empirically verified `nftables` drop policy and INetSim capture.

## F. Kernel Analysis
- **Expected behavior:** Dedicated kernel-analysis guest profile, kernel instrumentation (eBPF/kprobes/auditd), guest compromise monitoring (distinct from standard Linux guest and never misclassifying FreeBSD Linuxulator).
- **Current behavior:** Missing. Only `sandbox.kernel_path` exists.
- **Verified implementation:** None.
- **Missing functionality:** Dedicated kernel-instrumented guest kernel/rootfs profile, syscall/kprobe collector, and guest tamper/compromise heuristics.
- **Required dependencies:** Stage 4 KVM + Stage 21 guest telemetry agent.
- **Proposed acceptance criteria:** Kernel instrumentation runs strictly inside the guest microVM and tags observations `guest_untrusted`.

## G. Telemetry
- **Expected behavior:** Collect, normalize, persist, and correlate process, filesystem, network, syscall, persistence, and memory observations.
- **Current behavior:** Host-side UDS collector (`internal/telemetry`) and Stage 8 normalizer/correlator (`internal/correlation`) are implemented and verified, but no in-guest agent generates those events.
- **Verified implementation:** `internal/telemetry/`, `internal/correlation/`.
- **Missing functionality:** In-guest telemetry agent binary (process/file/net/syscall hooks) and memory/persistence collectors.
- **Required dependencies:** Stage 18 gRPC/vsock or `guest.sock` transport, Stage 22 kernel instrumentation.
- **Proposed acceptance criteria:** Guest agent streams bounded, schema-valid events over authenticated channel with explicit drop accounting.

## H. Data Analytics (Parquet / DuckDB / Polars)
- **Expected behavior:** Apache Parquet durable columnar storage, DuckDB SQL correlation, Polars transformation/feature engineering, dataset versioning, schema evolution.
- **Current behavior:** Missing. Stage 8 persists JSON files (`normalized-events.json`, `correlations.json`, `behavioral-records.json`).
- **Verified implementation:** None.
- **Missing functionality:** Parquet writer/schema, DuckDB analytical queries, Polars feature pipeline, and dataset version manifest.
- **Required dependencies:** Stage 8/21 normalized telemetry, Python/Rust/Go Parquet+DuckDB+Polars bindings.
- **Proposed acceptance criteria:** Deterministic Parquet export from normalized telemetry with DuckDB/Polars queries preserving `SourceEvidenceID` lineage.

## I. AI Readiness (Inference, Fine-Tuning, RAG, ReAct, Tool Auth)
- **Expected behavior:** Local Ollama inference, model lifecycle, SLM fine-tuning/LoRA adapters, structured outputs, RAG, ReAct orchestration, tool-call validation, AI audit logging.
- **Current behavior:** `internal/ai` implements Ollama/`llama.cpp` HTTP clients, deterministic case-scoped RAG, prompt-injection delimiting, strict JSON schema & citation validation, and provenance persistence. Live Ollama skipped; fine-tuning, ReAct, and tool-call authorization are missing.
- **Verified implementation:** `internal/ai/`.
- **Missing functionality:** SLM fine-tuning/LoRA pipeline, ReAct multi-step loop, allowlisted read-only tool registry + tool-call authorization, and live Ollama verification.
- **Required dependencies:** Local Ollama/training runtime, Stage 20 static + Stage 23 DuckDB/Polars features.
- **Proposed acceptance criteria:** ReAct agent invokes only allowlisted read-only tools, validates every citation, and logs all tool calls without shell/network authority.

## J. Reporting
- **Expected behavior:** Combine sample, static analysis, dynamic behavior, network, threat intel, ATT&CK, risk, AI hypotheses, confidence/uncertainty, and evidence references in XSD-validated XML.
- **Current behavior:** `internal/report` + `schemas/mantis-forensic-report-v1.xsd` combines sample, execution, telemetry summary, intel, ATT&CK, risk, AI summary, and evidence provenance with canonical SHA-256 verification.
- **Verified implementation:** `internal/report/`, `schemas/mantis-forensic-report-v1.xsd`.
- **Missing functionality:** XSD `v2` elements for Stage 20 static PE/ELF findings and Stage 23 Parquet/DuckDB analytical summaries.
- **Required dependencies:** Stage 20 static analysis, Stage 23 analytics.
- **Proposed acceptance criteria:** `mantis-forensic-report-v2.xsd` validates static + dynamic + analytics + AI findings with full evidence traceability.
