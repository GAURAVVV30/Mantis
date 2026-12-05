# Stage 2 — Sample Ingestion & Case Management

## Overview

Stage 2 enables MANTIS to ingest untrusted local files safely, calculate streaming SHA-256 digests, identify probable file formats via magic bytes, detect duplicates, store sample bytes read-only in content-addressed storage, and register forensic cases with explicit lifecycle states and manifests.

## Packages

- `internal/sample`
  - `IdentifyHeader([]byte) Identification`: inspects up to the first 512 bytes for magic headers (`elf`, `pe`, `macho`, `pdf`, `zip`, `gzip`, `tar`, `script`, `text`, `unknown`).
  - `SanitizeFilename(string) string`: strips paths, traversal sequences, and control characters for display-only metadata.
  - `Store.PutStream(ctx, r)`: streams in 32 KiB chunks into `storage.temp_dir`, enforces `ingestion.max_sample_bytes` and `ingestion.allow_empty_samples`, computes SHA-256, and commits atomically to `<samples_dir>/<sha256[:2]>/<sha256>` with `0400` permissions (never overwriting existing valid digests).
- `internal/cases`
  - `NewCaseID(time.Time)`: generates `CASE-YYYYMMDD-<16-hex>` identifiers using `crypto/rand`.
  - `Manager`: persists case records (`<cases_dir>/records/<case_id>.json`) and canonical SHA-256 links (`<cases_dir>/by-hash/<sha256>.json`), implementing `interfaces.CaseManager` (`GetCase`, `UpdateState`) alongside `RegisterSample`, `GetCaseRecord`, `FindBySHA256`, and `ListCases`.
  - Case states: `registered`, `duplicate`, `queued`, `archived`, `failed`.
- `internal/ingest`
  - `Service`: implements `interfaces.SampleIngestor` and `IngestFile(ctx, path)` with path traversal rejection, component-wise symlink rejection, `O_NOFOLLOW`, optional `allowed_base_dir` confinement, regular-file checks, and structured `log/slog` audit events (`sample_ingestion_started`, `sample_ingestion_completed`, `sample_duplicate_detected`, `sample_ingestion_rejected`).

## Configuration

Added under `storage` and `ingestion` in `configs/config.example.yaml`:

- `storage.samples_dir` (`MANTIS_SAMPLES_DIR`, defaults to `<data_dir>/samples`)
- `storage.cases_dir` (`MANTIS_CASES_DIR`, defaults to `<data_dir>/cases`)
- `ingestion.max_sample_bytes` (`MANTIS_MAX_SAMPLE_BYTES`, default `104857600` = 100 MiB)
- `ingestion.allow_empty_samples` (`MANTIS_ALLOW_EMPTY_SAMPLES`, default `false`)
- `ingestion.allowed_base_dir` (`MANTIS_ALLOWED_BASE_DIR`, default `""`)

## CLI Usage

```bash
./bin/mantis sample ingest --config configs/config.example.yaml /path/to/sample.bin
./bin/mantis sample ingest --config configs/config.example.yaml --json /path/to/sample.bin
./bin/mantis case list --config configs/config.example.yaml
./bin/mantis case get --config configs/config.example.yaml CASE-20261205-xxxxxxxxxxxxxxxx
```

## Boundaries & Out-of-Scope Functionality

Stage 2 does **not** execute samples, create Stage 3 immutable evidence vaults/retention policies, boot microVMs, simulate networks, collect telemetry, run AI analysis, or generate XML reports.
