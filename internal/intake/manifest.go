package intake

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"

	"github.com/GAURAVVV30/Mantis/internal/evidence"
	"github.com/GAURAVVV30/Mantis/internal/guestextract"
	"github.com/GAURAVVV30/Mantis/internal/interfaces"
)

// RegisterExtractionManifest persists a guest-produced Stage 18 ExtractionManifest
// as a Stage 3 ClassDerived evidence record linked to the original Stage 17 archive.
func (s *Service) RegisterExtractionManifest(ctx context.Context, manifest *guestextract.ExtractionManifest) (string, error) {
	if manifest == nil {
		return "", fmt.Errorf("manifest must not be nil")
	}
	art, err := s.GetArtifact(ctx, manifest.RootArtifactID)
	if err != nil {
		return "", fmt.Errorf("resolve parent artifact %q: %w", manifest.RootArtifactID, err)
	}
	if art.CaseID != manifest.CaseID {
		return "", fmt.Errorf("manifest case_id %q does not match artifact case_id %q", manifest.CaseID, art.CaseID)
	}

	payload, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return "", err
	}
	acq, err := s.evStore.Acquire(ctx, evidence.AcquireRequest{
		CaseID:           interfaces.CaseID(art.CaseID),
		Class:            evidence.ClassDerived,
		Type:             "guest_extraction_manifest",
		OriginalFilename: manifest.ManifestID + ".json",
		AcquiredAt:       s.now(),
		Provenance: evidence.Provenance{
			Source:    "guest_archive_processor",
			Method:    "stage18_guest_extraction",
			Actor:     "mantis",
			OriginRef: manifest.JobID,
		},
		ParentEvidenceID: interfaces.EvidenceID(art.EvidenceID),
	}, bytes.NewReader(payload))
	if err != nil {
		return "", fmt.Errorf("register derived extraction manifest: %w", err)
	}

	s.recordAudit(AuditEvent{
		EventID:     newStage17ID("IAUD", s.now()),
		EventType:   "extraction_manifest_registered",
		CaseID:      art.CaseID,
		ArtifactID:  art.ArtifactID,
		ExecutionID: manifest.JobID,
		Actor:       "mantis",
		Status:      string(manifest.State),
		Detail:      "manifest_id=" + manifest.ManifestID + " evidence_id=" + string(acq.Record.ID),
		Timestamp:   s.now(),
	})
	return string(acq.Record.ID), nil
}
