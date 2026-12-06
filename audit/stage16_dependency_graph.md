# MANTIS — Stage 16: Recommended Dependency Graph & Implementation Order (Stages 17–25)

## 1. Dependency Graph

```text
[Stage 0-15 Foundation (Verified)]
       │
       ├──► Stage 17: Compressed Sample Intake (Host-side validation & UI upload; NO host extraction)
       │          │
       │          ├──► Stage 20: Static Analysis (PE/ELF/Mach-O, strings, imports, entropy) [Host-safe, parallelizable after 17]
       │          │
       │          └──► Stage 18: Controlled Guest Transfer (gRPC/vsock host→guest + SHA-256 ack)
       │                     │
       │                     └──► Stage 19: Guest-Side Archive Extraction (Zip-slip/bomb/depth guards inside VM)
       │                                │
       │                                └──► Stage 21: Dynamic Analysis & In-Guest Telemetry Agent
       │                                           │
       │                                           └──► Stage 22: Kernel Analysis (Dedicated kernel profile, eBPF/kprobes)
       │                                                      │
       └──────────────────────────────────────────────────────┴──► Stage 23: Data Analytics (Parquet → DuckDB → Polars)
                                                                          │
                                                                          └──► Stage 24: AI Upgrade (SLM Fine-Tuning, ReAct, Tool Auth)
                                                                                     │
                                                                                     └──► Stage 25: Unified Reporting (XSD v2) & Full E2E Release
```

## 2. Recommended Stage Ordering (Stages 17–25)

1. **Stage 17 — Compressed Sample Intake:** Safe archive metadata/allowlist + Analyst UI upload (`POST /api/v1/samples/ingest`), reusing `internal/ingest` & `internal/sample` without host extraction.
2. **Stage 18 — Controlled Guest Transfer (gRPC over vsock):** Authenticated host→guest file transfer service + post-transfer SHA-256 verification.
3. **Stage 19 — Guest-Side Archive Extraction:** Bounded in-guest extraction with traversal, decompression-bomb, nested-depth, and timeout protections.
4. **Stage 20 — Static Analysis:** Go stdlib `debug/pe`, `debug/elf`, `debug/macho` parsers, bounded string/import/entropy extraction, and Stage 3 derived evidence.
5. **Stage 21 — Dynamic Analysis & In-Guest Telemetry Agent:** Build and verify the in-guest telemetry agent streaming process/file/network events to Stage 7 `guest.sock` inside live Firecracker + INetSim.
6. **Stage 22 — Kernel Analysis:** Dedicated kernel-analysis guest profile with eBPF/kprobe/auditd instrumentation and guest-compromise detection.
7. **Stage 23 — Data Analytics (Parquet, DuckDB, Polars):** Columnar Parquet telemetry persistence, DuckDB SQL correlation, and Polars feature engineering with `SourceEvidenceID` lineage.
8. **Stage 24 — AI Readiness (SLM Fine-Tuning, ReAct, Tool Authorization):** Local LoRA/SLM fine-tuning workflow, allowlisted read-only tool registry, ReAct reasoning loop, and AI audit logging.
9. **Stage 25 — Unified Reporting (XSD v2) & Final Release:** Extend `mantis-forensic-report` XSD to include static PE/ELF + Parquet/DuckDB analytics + ReAct findings, plus headless browser & KVM live E2E validation.
