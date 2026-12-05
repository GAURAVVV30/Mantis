package cases

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/interfaces"
	"github.com/GAURAVVV30/Mantis/internal/sample"
)

func TestNewCaseIDUniqueness(t *testing.T) {
	seen := make(map[interfaces.CaseID]struct{}, 500)
	now := time.Now().UTC()
	for range 500 {
		id, err := NewCaseID(now)
		if err != nil {
			t.Fatalf("NewCaseID() failed: %v", err)
		}
		if !strings.HasPrefix(string(id), "CASE-") {
			t.Fatalf("unexpected CaseID format: %q", id)
		}
		if _, exists := seen[id]; exists {
			t.Fatalf("duplicate CaseID generated: %q", id)
		}
		seen[id] = struct{}{}
	}
}

func TestManagerRegistrationDuplicatesAndLifecycle(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "cases")
	mgr, err := NewManager(dir)
	if err != nil {
		t.Fatalf("NewManager() failed: %v", err)
	}

	sha := strings.Repeat("a", 64)
	stored := sample.StoredSample{
		SHA256:      sha,
		SizeBytes:   128,
		StoragePath: "/tmp/fake/aa/" + sha,
		Identification: sample.Identification{
			DetectedType: "text",
			DetectedMIME: "text/plain",
		},
	}

	rec1, err := mgr.RegisterSample(context.Background(), RegisterRequest{
		OriginalFilename: "benign.txt",
		StoredSample:     stored,
		IngestionSource:  "test",
	})
	if err != nil {
		t.Fatalf("RegisterSample(1) failed: %v", err)
	}
	if rec1.Duplicate || rec1.State != StateRegistered {
		t.Fatalf("unexpected rec1 state: duplicate=%v state=%s", rec1.Duplicate, rec1.State)
	}

	// Registering same SHA-256 again creates a linked duplicate case.
	rec2, err := mgr.RegisterSample(context.Background(), RegisterRequest{
		OriginalFilename: "renamed.bin",
		StoredSample:     stored,
		IngestionSource:  "test",
	})
	if err != nil {
		t.Fatalf("RegisterSample(2) failed: %v", err)
	}
	if rec2.ID == rec1.ID {
		t.Fatal("duplicate ingestion must still generate a unique CaseID")
	}
	if !rec2.Duplicate || rec2.State != StateDuplicate || rec2.DuplicateOfCaseID != rec1.ID {
		t.Fatalf("unexpected duplicate record: %+v", rec2)
	}

	// Lookup via interfaces.CaseManager.
	meta, err := mgr.GetCase(context.Background(), rec1.ID)
	if err != nil {
		t.Fatalf("GetCase() failed: %v", err)
	}
	if meta.CaseID != rec1.ID || string(meta.SHA256) != sha {
		t.Errorf("unexpected SampleMetadata: %+v", meta)
	}

	// Valid transitions: registered -> queued -> archived.
	if err := mgr.UpdateState(context.Background(), rec1.ID, string(StateQueued)); err != nil {
		t.Fatalf("UpdateState(queued) failed: %v", err)
	}
	if err := mgr.UpdateState(context.Background(), rec1.ID, string(StateArchived)); err != nil {
		t.Fatalf("UpdateState(archived) failed: %v", err)
	}
	// Terminal state archived cannot transition back to queued.
	if err := mgr.UpdateState(context.Background(), rec1.ID, string(StateQueued)); !errors.Is(err, ErrInvalidTransition) {
		t.Errorf("expected ErrInvalidTransition, got %v", err)
	}

	// Path traversal in CaseID is rejected.
	if _, err := mgr.GetCaseRecord(context.Background(), "../escape"); !errors.Is(err, ErrInvalidCaseID) {
		t.Errorf("expected ErrInvalidCaseID, got %v", err)
	}

	list, err := mgr.ListCases(context.Background())
	if err != nil {
		t.Fatalf("ListCases() failed: %v", err)
	}
	if len(list) != 2 {
		t.Errorf("ListCases() len = %d, want 2", len(list))
	}
}
