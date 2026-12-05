# MANTIS Development Roadmap

MANTIS follows a strict 16-stage (Stages 0–15) gated development sequence. Each stage must be implemented, tested, verified, and documented before advancing.

| Stage | Name | Primary Deliverable | Gate Criteria |
| --- | --- | --- | --- |
| Stage 0 | Repository Audit & Architecture Baseline | Baseline audit, docs, dependency map, security boundaries | Existing repo inspected and baseline documented |
| Stage 1 | Project Foundation & Go Orchestrator | CLI, YAML/env config, `log/slog`, lifecycle, `/healthz`, `/readyz`, contracts | `gofmt`, `go vet`, `go test`, `go build`, CLI & shutdown verified |
| Stage 2 | Sample Ingestion & Case Management | Case IDs, SHA-256, file validation, duplicate detection, manifest | Samples safely registered without execution |
| Stage 3 | Evidence Storage & Provenance | Immutable finalized evidence store, integrity verification | Tampering detected; raw vs derived separated |
| Stage 4 | Sandbox Runtime Abstraction | Sandbox interfaces + Firecracker microVM adapter | Test microVM created, inspected, stopped, destroyed |
| Stage 5 | Network Isolation & INetSim | Analysis netns/TAP, INetSim services, default-deny egress | Guest reaches simulated services only; Internet blocked |
| Stage 6 | Execution Controller & Detonation Lifecycle | Job model, guest transfer, timeout/cancellation, cleanup | Benign validation binary runs safely inside microVM |
| Stage 7 | Telemetry & Behavioral Monitoring | Guest/host telemetry schema, vsock transport, sequencing | Structured behavioral events captured with provenance |
| Stage 8 | Telemetry Processing & Correlation | Normalization, deduplication, deterministic timeline, IOCs | Deterministic evidence-backed timeline generated |
| Stage 9 | Threat Intelligence & Local Knowledge Base | SQLite threat intel, MITRE ATT&CK ingestion, retrieval | Offline reproducible enrichment with source provenance |
| Stage 10 | Local AI Analysis & RAG | Ollama / `llama.cpp` provider, grounded RAG, prompt defense | Structured evidence-grounded interpretation |
| Stage 11 | MITRE ATT&CK Mapping & Risk Assessment | Deterministic rules, technique mapping, severity & confidence | Explainable evidence-linked mappings & scores |
| Stage 12 | XML Forensic Report Generation | XSD/schema-validated deterministic XML forensic report | Well-formed, schema-valid, hashed XML report |
| Stage 13 | Analyst Interface & Investigation Experience | Analyst investigation UI/API over backend services | Case-scoped views, provenance preserved, export valid |
| Stage 14 | Security Hardening & Adversarial Validation | Escape, egress, tampering, XXE, prompt-injection tests | Critical containment & failure modes verified |
| Stage 15 | End-to-End Integration & Release | Full workflow integration, offline deployment, release build | End-to-end benign case passes all 18 checks |
