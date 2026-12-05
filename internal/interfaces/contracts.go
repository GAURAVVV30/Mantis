// Package interfaces defines minimal future module contracts for MANTIS.
//
// In Stage 1, these interfaces establish architectural boundaries without
// concrete runtime, ingestion, storage, network, telemetry, AI, or reporting
// implementations.
package interfaces

import (
	"context"
	"io"
	"time"
)

// Identifier types shared across future pipeline stages.
type (
	CaseID      string
	SampleHash  string
	EvidenceID  string
	ExecutionID string
)

// SampleMetadata summarizes an ingested sample prior to dynamic analysis (Stage 2).
type SampleMetadata struct {
	CaseID    CaseID
	SHA256    SampleHash
	Filename  string
	SizeBytes int64
	MIMEType  string
	CreatedAt time.Time
}

// SampleIngestor registers untrusted artifacts safely without executing them (Stage 2).
type SampleIngestor interface {
	Ingest(ctx context.Context, filename string, r io.Reader) (SampleMetadata, error)
}

// CaseManager manages forensic case records and lifecycle states (Stage 2).
type CaseManager interface {
	GetCase(ctx context.Context, id CaseID) (SampleMetadata, error)
	UpdateState(ctx context.Context, id CaseID, state string) error
}

// EvidenceRecord describes an immutable forensic artifact with provenance (Stage 3).
type EvidenceRecord struct {
	ID         EvidenceID
	CaseID     CaseID
	SHA256     string
	Kind       string
	AcquiredAt time.Time
}

// EvidenceStore persists and verifies forensic evidence integrity (Stage 3).
type EvidenceStore interface {
	Put(ctx context.Context, record EvidenceRecord, r io.Reader) error
	Verify(ctx context.Context, id EvidenceID) error
}

// SandboxConfig defines resource and image bounds for a microVM instance (Stage 4).
type SandboxConfig struct {
	ExecutionID ExecutionID
	VCPUs       int
	MemoryMB    int
	Timeout     time.Duration
}

// SandboxRuntime abstracts microVM lifecycle management (Stage 4: Firecracker primary).
type SandboxRuntime interface {
	Create(ctx context.Context, cfg SandboxConfig) error
	Start(ctx context.Context, id ExecutionID) error
	Stop(ctx context.Context, id ExecutionID) error
	Destroy(ctx context.Context, id ExecutionID) error
}

// NetworkController manages isolated analysis networking and INetSim containment (Stage 5).
type NetworkController interface {
	Provision(ctx context.Context, id ExecutionID) error
	VerifyIsolation(ctx context.Context, id ExecutionID) error
	Teardown(ctx context.Context, id ExecutionID) error
}

// ExecutionController orchestrates controlled detonation inside a sandbox (Stage 6).
type ExecutionController interface {
	Execute(ctx context.Context, caseID CaseID, cfg SandboxConfig) (ExecutionID, error)
	Cancel(ctx context.Context, id ExecutionID) error
}

// TelemetryEvent represents a sequenced behavioral observation (Stage 7).
type TelemetryEvent struct {
	Sequence  uint64
	Source    string
	Category  string
	Timestamp time.Time
	Payload   []byte
}

// TelemetryCollector receives and tracks behavioral telemetry streams (Stage 7).
type TelemetryCollector interface {
	Collect(ctx context.Context, id ExecutionID) (<-chan TelemetryEvent, error)
}

// ThreatIntelProvider queries local versioned threat intelligence and MITRE data (Stage 9).
type ThreatIntelProvider interface {
	LookupIOC(ctx context.Context, indicator string) (string, error)
}

// AIAnalyzer produces evidence-grounded behavioral interpretations locally (Stage 10).
type AIAnalyzer interface {
	AnalyzeCase(ctx context.Context, caseID CaseID) (string, error)
}

// ReportGenerator produces schema-validated XML forensic autopsy reports (Stage 12).
type ReportGenerator interface {
	GenerateXML(ctx context.Context, caseID CaseID, w io.Writer) error
}
