# MANTIS — Stage 16: Stage 17 Readiness Decision

## 1. Readiness Decision
**READY TO BEGIN STAGE 17** (with strict scope boundaries documented below).

The Stage 0–15 Go foundation (`config`, `cases`, `sample`, `evidence`, `ingest`, `analyst`, `report`, `tests`) is verified and intact, providing all required primitives for Stage 17 without architectural rework.

## 2. Preconditions
1. Keep all Stage 0–15 security invariants intact (`O_NOFOLLOW`, `0400` sealed raw storage, no host-side sample execution, no host-side archive extraction).
2. Decide and enforce the permitted compressed archive allowlist (e.g., `.zip`, `.tar`, `.tar.gz`/`.tgz` via magic bytes, never trusting extensions) and maximum upload size (`ingestion.max_sample_bytes`).
3. Keep `internal/analyst` bound to `127.0.0.1` with CSRF (`requireSameOrigin`) and `http.MaxBytesReader` enforced on any new upload endpoint.

## 3. Blocking Issues (for Later Stages, Not Blocking Stage 17)
- **For Stage 18+ (Live Guest Transfer & Dynamic Execution):** Target deployment host must provide `/dev/kvm`, `firecracker`, `inetsim`, `CAP_NET_ADMIN`, and a built guest rootfs image with the guest agent.
- **For Stage 24 (Live LLM / Fine-Tuning):** Local Ollama daemon with pulled model weights is required.

## 4. Decisions Required Before Implementation
1. **Archive Formats Permitted in Stage 17:** Confirm allowlist (`zip`, `gzip`, `tar`) and whether password-protected/encrypted archives are accepted raw (for guest handling) or flagged.
2. **gRPC Transport Framing (Stage 18):** Confirm `google.golang.org/grpc` + `protobuf` over `virtio-vsock` (requires adding `google.golang.org/grpc` to `go.mod` when online/vendored).
3. **Analytics Runtime (Stage 23):** Confirm whether DuckDB/Polars runs via Go bindings or an offline Python/CLI sidecar invoked cleanly over bounded local files.

## 5. Existing Components to Reuse in Stage 17
- `internal/sample/identify.go`: Already detects `zip`, `gzip`, and `tar` magic bytes!
- `internal/sample/store.go`: `0400` content-addressed immutable storage.
- `internal/ingest/ingest.go`: Streaming SHA-256, `O_NOFOLLOW`, `allowed_base_dir`, and Stage 3 raw evidence registration.
- `internal/cases/manager.go`: Case registration and duplicate SHA-256 lookup.
- `internal/analyst/server.go`: Loopback HTTP server, `requireSameOrigin`, `hasUnsafeID`, and security headers.

## 6. Strict Scope Boundaries for Stage 17 (Compressed Sample Intake)
- **In scope:** Archive intake policy & magic-byte validation, archive metadata envelope (`is_archive`, `archive_format`), `POST /api/v1/samples/ingest` bounded upload endpoint, Analyst UI upload form, and unit/security/integration tests.
- **Out of scope:** Host-side archive extraction (strictly forbidden), guest transfer (Stage 18), guest extraction (Stage 19), and PE/ELF static parsing (Stage 20).
