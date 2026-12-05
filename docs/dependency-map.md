# MANTIS Dependency Map

## 1. Internal Package Dependencies (Stages 1–3)

Stages 1–3 enforce a strict acyclic dependency graph with `cmd/mantis` at the top and shared primitives at the base:

```text
cmd/mantis
   └── internal/cli
          ├── internal/app
          │      ├── internal/analyst
          │      ├── internal/config
          │      ├── internal/logger
          │      ├── internal/health
          │      └── internal/interfaces
          ├── internal/ingest
          │      ├── internal/config
          │      ├── internal/logger
          │      ├── internal/cases
          │      │      ├── internal/interfaces
          │      │      └── internal/sample
          │      ├── internal/evidence
          │      │      ├── internal/interfaces
          │      │      └── internal/sample
          │      ├── internal/sample
          │      └── internal/interfaces
          ├── internal/evidence
          ├── internal/cases
          ├── internal/sandbox
          │      ├── internal/config
          │      ├── internal/logger
          │      └── internal/interfaces
          ├── internal/network
          │      ├── internal/config
          │      ├── internal/logger
          │      └── internal/interfaces
          ├── internal/execution
          │      ├── internal/cases
          │      ├── internal/config
          │      ├── internal/evidence
          │      ├── internal/interfaces
          │      ├── internal/logger
          │      ├── internal/network
          │      ├── internal/sandbox
          │      └── internal/telemetry
          │             ├── internal/config
          │             ├── internal/evidence
          │             ├── internal/interfaces
          │             └── internal/logger
          ├── internal/telemetry
          │      ├── internal/config
          │      ├── internal/evidence
          │      ├── internal/interfaces
          │      └── internal/logger
          ├── internal/correlation
          │      ├── internal/config
          │      ├── internal/evidence
          │      ├── internal/execution
          │      ├── internal/interfaces
          │      ├── internal/logger
          │      └── internal/telemetry
          ├── internal/intel
          │      ├── internal/config
          │      ├── internal/correlation
          │      ├── internal/evidence
          │      └── internal/interfaces
          ├── internal/ai
          │      ├── internal/config
          │      ├── internal/correlation
          │      ├── internal/evidence
          │      ├── internal/execution
          │      ├── internal/intel
          │      └── internal/interfaces
          ├── internal/attack
          │      ├── internal/config
          │      ├── internal/correlation
          │      ├── internal/evidence
          │      └── internal/interfaces
          ├── internal/risk
          │      ├── internal/attack
          │      ├── internal/config
          │      ├── internal/correlation
          │      ├── internal/evidence
          │      ├── internal/execution
          │      ├── internal/intel
          │      └── internal/interfaces
          ├── internal/report
          │      ├── internal/ai
          │      ├── internal/attack
          │      ├── internal/cases
          │      ├── internal/config
          │      ├── internal/correlation
          │      ├── internal/evidence
          │      ├── internal/execution
          │      ├── internal/intel
          │      ├── internal/interfaces
          │      └── internal/risk
          ├── internal/config
          ├── internal/logger
          └── internal/platform
```

### Dependency Rules

1. `internal/config` depends only on the Go standard library and `gopkg.in/yaml.v3`.
2. `internal/logger` depends only on the Go standard library (`log/slog`).
3. `internal/platform` depends only on the Go standard library (`os`, `os/signal`, `syscall`, `context`).
4. `internal/health` depends only on the Go standard library (`net/http`, `encoding/json`, `context`, `sync`, `time`).
5. `internal/interfaces` depends only on the Go standard library (`context`, `io`, `time`) and defines contract boundaries for future stages.
6. `internal/sample` depends only on the Go standard library (`crypto/sha256`, `io`, `os`, `path/filepath`, `syscall`, `sync`).
7. `internal/cases` depends only on `internal/interfaces`, `internal/sample`, and the Go standard library.
8. `internal/evidence` depends only on `internal/interfaces`, `internal/sample`, and the Go standard library (validating `CaseID` references via the minimal `CaseLookup` interface).
9. `internal/sandbox` depends only on `internal/config`, `internal/logger`, `internal/interfaces`, and the Go standard library (`net`, `net/http`, `os/exec`, `syscall`, `sync`, `time`).
10. `internal/network` depends only on `internal/config`, `internal/logger`, `internal/interfaces`, and the Go standard library (`net`, `os/exec`, `syscall`, `sync`, `time`).
11. `internal/telemetry` depends only on `config`, `evidence`, `logger`, `interfaces`, and the Go standard library (`crypto/rand`, `crypto/subtle`, `net`, `os`, `sync`, `time`).
12. `internal/execution` coordinates `cases`, `evidence`, `sandbox`, `network`, `telemetry`, `config`, `logger`, and `interfaces`.
13. `internal/correlation` coordinates `config`, `evidence`, `execution`, `telemetry`, `logger`, and `interfaces`.
14. `internal/intel` coordinates `config`, `correlation`, `evidence`, `interfaces`, and the Go standard library (`crypto/sha256`, `encoding/json`, `net`, `net/url`, `os`, `regexp`, `syscall`, `sync`, `time`) with atomic file-backed local persistence.
15. `internal/ai` coordinates `config`, `correlation`, `evidence`, `execution`, `intel`, `interfaces`, and the Go standard library (`net/http`, `encoding/json`, `crypto/sha256`, `os`, `sync`, `time`) for loopback-only local inference and bounded RAG.
16. `internal/attack` coordinates `config`, `correlation`, `evidence`, `interfaces`, and the Go standard library (`crypto/sha256`, `encoding/json`, `os`, `regexp`, `syscall`, `sync`, `time`).
17. `internal/risk` coordinates `attack`, `config`, `correlation`, `evidence`, `execution`, `intel`, `interfaces`, and the Go standard library.
18. `internal/report` coordinates `ai`, `attack`, `cases`, `config`, `correlation`, `evidence`, `execution`, `intel`, `interfaces`, `risk`, and the Go standard library (`encoding/xml`, `embed`, `crypto/sha256`, `os`, `syscall`, `sync`, `time`).
19. `internal/analyst` coordinates `ai`, `attack`, `cases`, `config`, `correlation`, `evidence`, `execution`, `health`, `intel`, `interfaces`, `report`, `risk`, and embeds `static/` (`index.html`, `styles.css`, `api.js`, `app.js`) via `embed.FS`.
20. `internal/ingest` coordinates `config`, `logger`, `sample`, `cases`, `evidence`, and `interfaces`.
21. `internal/app` coordinates `analyst`, `config`, `logger`, `health`, and lifecycle management.
21. `internal/cli` wires flags, config loading, logging, signal handling, `app`, `ingest`, `cases`, `evidence`, `sandbox`, `network`, `execution`, `telemetry`, `correlation`, `intel`, `ai`, `attack`, `risk`, and `report` commands.
22. `cmd/mantis` contains minimal bootstrap code delegating to `internal/cli`.

## 2. External Go Dependencies

| Module | Purpose | Justification | Stage Introduced |
| --- | --- | --- | --- |
| `gopkg.in/yaml.v3` | YAML configuration parsing | Go stdlib lacks YAML decoding; required for `configs/config.example.yaml` with `KnownFields(true)` strict parsing | Stage 1 |

No external Go dependencies were added in Stages 2–12. Stage 12 embeds `mantis-forensic-report-v1.xsd` and performs structural/type XSD validation in pure Go without CGo (`libxml2`) or network access.

## 3. Planned Future External / System Dependencies (Not Active in Stage 1)

- **Stage 4:** Firecracker microVM binary, Linux KVM (`/dev/kvm`)
- **Stage 5:** INetSim, Linux network namespaces / TAP interfaces / host firewall (`nftables`/`iptables`)
- **Stage 7:** `virtio-vsock` transport, guest eBPF/telemetry agent
- **Stage 10:** Local Ollama or `llama.cpp` inference server
