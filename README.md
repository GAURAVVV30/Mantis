MANTIS
Local-First Malware Analysis Orchestration
MANTIS is a Go-based, local-first malware analysis orchestration platform designed to coordinate static triage, controlled dynamic analysis, evidence handling, threat-intelligence retrieval, and analyst-assisted reporting in an auditable workflow.
Status: Active development · Runtime validation: In progress
Primary language: Go
Dynamic-analysis target: Firecracker + Jailer + KVM
AI/RAG: Local Ollama model; advisory only
Overview
Malware analysis is not a single-tool operation. Analysts must preserve samples, collect artifacts, run controlled experiments, correlate findings, and produce defensible reports—without exposing the analysis host to untrusted code.
MANTIS aims to orchestrate this workflow through deterministic Go services, explicit policy and approval gates, isolated execution, evidence provenance, and optional local AI assistance.
Automation coordinates analysis; it must not silently become authority to execute untrusted code.
MANTIS is an evolving research and engineering project. Implementation, offline tests, and live host validation are separate milestones. A passing mock or unit test does not prove operational containment.
Design Principles
Local-first: Keep analysis, retrieval, and model inference on the analyst-controlled system.
Fail closed: Missing isolation, runtime, policy, or verification prerequisites block execution.
Explicit approval: Sensitive host provisioning and execution require operator authorization.
Evidence before conclusions: Findings are tied to observable artifacts and provenance.
Deterministic authority: Go policy/state-machine logic controls transitions; an LLM cannot approve or execute actions.
Least privilege: Use narrow, typed guest tasks rather than arbitrary host or guest shell execution.
No public egress by default: Dynamic-analysis networking is intended to be isolated and routed to controlled simulation services.
Honest validation: Distinguish implemented, tested, and live-validated capabilities.
Architecture
Analyst / CLI
     |
Go Orchestrator
     |
 +---+-------------+----------------+
 |                 |                |
Case & Evidence  Policy/Approval  Static Analysis
 |                 |                |
 +-----------------+----------------+
                   |
          Dynamic Analysis Gate
                   |
       Preflight -> Provision -> Verify
                   |
           Firecracker + Jailer
                   |
            Isolated Guest VM
                   |
       Typed Guest Task / Telemetry
                   |
      Controlled Network + INetSim
                   |
    Evidence Normalization / Correlation
                   |
       Local RAG / Knowledge Retrieval
                   |
       Local SLM (advisory interpretation)
                   |
          XML / JSON / Reports
                   |
             Cleanup & Audit
Authority Boundaries
Component
Responsibility
Authority
Go orchestrator
Workflow and state transitions
Coordinates approved actions
Policy and approval layer
Evaluate prerequisites and authorization
May block; cannot bypass safeguards
Firecracker/Jailer
Isolated guest execution boundary
Runs only after approval and preflight
Guest task controller
Executes constrained allowlisted tasks
No arbitrary model-generated shell
RAG
Retrieves knowledge and references
Context only; not proof or authorization
Local SLM
Summarizes and explains grounded evidence
Advisory only
Evidence subsystem
Records artifacts and provenance
Supports observed facts and source lineage
Intended Analysis Workflow
Intake: Create a case and record sample metadata.
Preservation: Hash and stage the sample; guard against mutation between verification and use.
Static triage: Inspect metadata and run configured static-analysis integrations.
Policy evaluation: Determine whether dynamic analysis is warranted and prerequisites are satisfied.
Approval: Obtain explicit authorization for gated host provisioning or execution.
Preflight: Verify required binaries, KVM access, guest assets, configuration, and isolation prerequisites.
Isolation provisioning: Create a per-run network boundary and verify routes, firewall policy, and egress restrictions.
Dynamic analysis: Launch a Firecracker microVM through Jailer and execute only a constrained guest task.
Network simulation: Route guest traffic to a dedicated isolated INetSim instance; do not treat a host-global service as isolated.
Collection: Gather guest and network telemetry with provenance and integrity checks.
Correlation: Create deterministic evidence relationships from observed data.
Knowledge-assisted analysis: Retrieve relevant CTI and documentation; optionally use the local model to interpret grounded evidence.
Reporting: Produce structured reports and analyst-readable summaries.
Teardown: Remove only run-owned resources, verify cleanup, and preserve an audit trail.
AI and Retrieval
MANTIS uses local retrieval and generation rather than requiring model training as a prerequisite.
Runtime: Ollama
Configured model: granite4.1:3b (digest pinned in project configuration)
Retrieval: LocalHashEmbedder and Reciprocal Rank Fusion (RRF), as reported in project implementation
Role: Evidence-grounded summarization, explanation, and analyst assistance
The model is not a policy engine. It must not authorize execution or host changes, issue arbitrary shell commands, alter isolation settings, invent telemetry, create unsupported factual graph edges, or silently switch to cloud inference or another model.
Treat CTI, sample strings, reports, and retrieved content as untrusted input.
Isolation and Safety Model
Dynamic analysis is designed around Firecracker, Jailer, and KVM. The intended security posture includes:
No Docker, gVisor, QEMU, or host-process fallback for the required microVM path.
Per-run network isolation and default-deny public egress.
Explicit IPv4 and IPv6 policy verification.
Dedicated isolated INetSim lifecycle and configuration.
Approval-bound, replay-resistant provisioning.
Ownership-checked rollback and cleanup.
Immutable staging or same-byte/hash verification at consumption.
No host-global network or service modifications as a shortcut.
No containment claim until live validation has succeeded.
Do not submit real malware to an unvalidated environment. Use benign fixtures and controlled acceptance tests while runtime containment remains unverified.
Evidence and Reporting
The evidence pipeline is intended to preserve source and collection method, hashes, timestamps, case/run identifiers, integrity and custody transitions, deterministic correlation rationale, and the distinction between observed facts, analyst interpretation, and model-generated suggestions.
Structured XML output is intended to be schema-validated. Reports should distinguish suspicious, dynamic analysis recommended, and confirmed malicious rather than conflating these labels.
Development Status
The snapshot below reflects previously reported development progress and is not an independent audit of the current repository.
Reported implemented / tested
Go orchestration and case/evidence foundations.
Local RAG retrieval and advisory model integration.
Deterministic evidence correlation.
Firecracker/Jailer runtime and network-isolation groundwork.
Approval-bound provisioning and fail-closed acceptance paths.
Focused tests, formatting, build, and race-test checks reported passing for selected stages.
Not yet demonstrated as end-to-end live validated
Per-run network namespace provisioning and enforcement on the target host.
Dedicated INetSim running inside the intended isolated topology.
Firecracker launched under required Jailer controls with a benign guest boot.
Guest task execution and telemetry collection through the complete path.
End-to-end cleanup and containment verification after a live run.
Known validation issue
A previously reported verification run failed two Parquet trust-preservation round-trip tests (gzip and uncompressed). Treat this as unresolved until a regression test passes.
Use explicit runtime states such as IMPLEMENTED, TESTED_OFFLINE, LIVE_VALIDATED, BLOCKED, and FAILED. Do not infer LIVE_VALIDATED from mocks, fixtures, or unit tests.
Repository Layout
The tree evolves; the current checkout is authoritative. Reported package areas include:
cmd/
internal/
  cases/
  evidence/
  staticanalysis/
  detonation/
  kernelprofile/
  sandbox/
  network/
  intel/
  ai/
  report/
  datalake/
  analytics/
  analyst/
  cli/
  yara/
scripts/
docs/
Do not assume every directory or integration is production-ready. Confirm enabled integrations in the current repository.
Prerequisites
The intended dynamic-analysis environment requires:
Go toolchain matching go.mod
Firecracker and Jailer
Linux with KVM and authorized /dev/kvm access
Verified guest kernel and root filesystem assets
Namespace and firewall tooling used by the isolation implementation
INetSim deployed as a dedicated per-run or isolated service
Ollama and the configured local model for AI-assisted features (optional for deterministic analysis)
Dynamic analysis must fail closed if mandatory isolation prerequisites are missing.
Build and Test
From the repository root:
gofmt -w .
go vet ./...
go build ./...
go test -race -count=1 ./...
./scripts/verify.sh
Run the documented verification command and inspect failures. A partial or mocked test suite is not live sandbox validation. Review host-side effects before running commands that provision namespaces, routes, firewall rules, or virtual machines.
Configuration
Use the project's example configuration and documentation as authoritative for supported options. Before enabling dynamic analysis, review:
Whether Jailer is mandatory and enforced.
Guest asset hashes and compatibility.
Approval and replay-protection settings.
IPv4 and IPv6 egress controls.
INetSim binding and isolation.
Cleanup ownership and rollback.
Local model name and digest.
Evidence retention and redaction.
Do not expose Ollama or analysis services on 0.0.0.0 merely to bridge a development sandbox. Prefer documented, narrowly scoped, explicitly approved connectivity.
Roadmap
[ ]
Resolve Parquet trust-preservation regression.
[ ]
Live-validate per-run namespace provisioning and egress enforcement.
[ ]
Validate dedicated INetSim confinement and guest DNS routing.
[ ]
Perform benign Firecracker/Jailer boot acceptance.
[ ]
Validate typed guest task execution and telemetry integrity.
[ ]
Complete benign end-to-end run, report generation, and teardown.
[ ]
Publish reproducible validation evidence and supported-host matrix.
Security Disclosure
Do not publish malware samples, credentials, host-sensitive configuration, or unredacted forensic artifacts in public issues.
For vulnerabilities affecting MANTIS, contact maintainers privately where a security contact is available. Until a dedicated contact is published, avoid posting exploit details or sensitive host data in public trackers.
Disclaimer
MANTIS is an evolving research and engineering project. It does not guarantee malware containment, detection accuracy, or forensic admissibility. Use only on systems and samples you are authorized to analyze. Validate isolation on a dedicated, appropriately controlled host before handling malicious specimens.
License
No license has been specified here. Add a license file and update this section before distribution. Without an explicit license, standard copyright restrictions apply.
MANTIS
Controlled execution. Traceable evidence. Analyst-led conclusions. 
