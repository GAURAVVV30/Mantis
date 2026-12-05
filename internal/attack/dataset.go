package attack

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/GAURAVVV30/Mantis/internal/config"
)

const (
	// DatasetSchemaVersion identifies MANTIS-native local ATT&CK dataset files.
	DatasetSchemaVersion = "mantis.stage11.attack-dataset/v1"
	// MappingSchemaVersion identifies Stage 11 ATT&CK mapping output sets.
	MappingSchemaVersion = "mantis.stage11.mapping/v1"
)

// ErrDatasetNotLoaded indicates no verified local ATT&CK dataset has been imported yet.
var ErrDatasetNotLoaded = errors.New("no local MITRE ATT&CK dataset imported")

// TechniqueStatus tracks lifecycle status preserved from the ATT&CK dataset.
type TechniqueStatus string

const (
	TechniqueActive     TechniqueStatus = "active"
	TechniqueDeprecated TechniqueStatus = "deprecated"
	TechniqueRevoked    TechniqueStatus = "revoked"
	TechniqueSuperseded TechniqueStatus = "superseded"
)

// Technique represents a validated MITRE ATT&CK technique or sub-technique from a local dataset.
type Technique struct {
	ID             string          `json:"id"`
	Name           string          `json:"name"`
	IsSubTechnique bool            `json:"is_sub_technique"`
	ParentID       string          `json:"parent_id,omitempty"`
	Tactics        []string        `json:"tactics,omitempty"`
	Platforms      []string        `json:"platforms,omitempty"`
	Status         TechniqueStatus `json:"status"`
	SupersededBy   string          `json:"superseded_by,omitempty"`
	Description    string          `json:"description,omitempty"`
}

// Dataset represents a versioned, integrity-hashed local MITRE ATT&CK dataset.
type Dataset struct {
	SchemaVersion   string               `json:"schema_version"`
	Domain          string               `json:"domain"`
	DatasetVersion  string               `json:"dataset_version"`
	Source          string               `json:"source"`
	ContentSHA256   string               `json:"content_sha256"`
	ImportedAt      time.Time            `json:"imported_at"`
	TechniqueCount  int                  `json:"technique_count"`
	SubTechCount    int                  `json:"sub_technique_count"`
	ActiveCount     int                  `json:"active_count"`
	DeprecatedCount int                  `json:"deprecated_count"`
	RevokedCount    int                  `json:"revoked_count"`
	Techniques      map[string]Technique `json:"techniques"`
}

// DatasetStatus summarizes the local ATT&CK dataset availability and counts.
type DatasetStatus struct {
	SchemaVersion   string     `json:"schema_version"`
	Loaded          bool       `json:"loaded"`
	Domain          string     `json:"domain,omitempty"`
	DatasetVersion  string     `json:"dataset_version,omitempty"`
	Source          string     `json:"source,omitempty"`
	ContentSHA256   string     `json:"content_sha256,omitempty"`
	ImportedAt      *time.Time `json:"imported_at,omitempty"`
	TechniqueCount  int        `json:"technique_count"`
	SubTechCount    int        `json:"sub_technique_count"`
	ActiveCount     int        `json:"active_count"`
	DeprecatedCount int        `json:"deprecated_count"`
	RevokedCount    int        `json:"revoked_count"`
	MappingsCount   int        `json:"mappings_count"`
	Message         string     `json:"message"`
}

var (
	techniqueIDRe    = regexp.MustCompile(`^T\d{4}$`)
	subTechniqueIDRe = regexp.MustCompile(`^T\d{4}\.\d{3}$`)
)

// DatasetStore manages versioned local ATT&CK datasets under storage.attack_dir.
type DatasetStore struct {
	mu        sync.RWMutex
	attackDir string
	cfg       config.AttackConfig
	now       func() time.Time
}

// NewDatasetStore initializes a local ATT&CK dataset store.
func NewDatasetStore(cfg config.Config) (*DatasetStore, error) {
	attackDir := filepath.Clean(strings.TrimSpace(cfg.Storage.AttackDir))
	if attackDir == "" {
		return nil, errors.New("storage.attack_dir must not be empty")
	}
	for _, d := range []string{
		attackDir,
		filepath.Join(attackDir, "datasets"),
		filepath.Join(attackDir, "mappings"),
	} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			return nil, fmt.Errorf("create attack directory %q: %w", d, err)
		}
	}
	return &DatasetStore{
		attackDir: attackDir,
		cfg:       cfg.Attack,
		now:       func() time.Time { return time.Now().UTC() },
	}, nil
}

// ValidateDatasetFile parses and validates a local ATT&CK dataset file without persisting it.
func (s *DatasetStore) ValidateDatasetFile(path string) (*Dataset, error) {
	raw, sha, err := readBoundedDatasetFile(path, s.cfg.MaxDatasetBytes)
	if err != nil {
		return nil, err
	}
	return parseAndValidateDataset(raw, sha, s.cfg.MaxTechniques, s.now())
}

// ImportDatasetFile validates and persists a versioned local ATT&CK dataset, setting it as active.
func (s *DatasetStore) ImportDatasetFile(ctx context.Context, path string) (*Dataset, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ds, err := s.ValidateDatasetFile(path)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if err := ctx.Err(); err != nil {
		return nil, err
	}
	versionFile := sanitizeSlug(ds.DatasetVersion) + "_" + ds.ContentSHA256[:12] + ".json"
	target := filepath.Join(s.attackDir, "datasets", versionFile)
	if err := writeJSONAtomic(target, ds); err != nil {
		return nil, fmt.Errorf("persist dataset: %w", err)
	}
	activeRef := map[string]string{
		"dataset_file":    versionFile,
		"dataset_version": ds.DatasetVersion,
		"content_sha256":  ds.ContentSHA256,
		"domain":          ds.Domain,
	}
	if err := writeJSONAtomic(filepath.Join(s.attackDir, "active.json"), activeRef); err != nil {
		return nil, fmt.Errorf("update active dataset pointer: %w", err)
	}
	return ds, nil
}

// ActiveDataset loads the currently active local ATT&CK dataset or returns ErrDatasetNotLoaded.
func (s *DatasetStore) ActiveDataset() (*Dataset, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	activePath := filepath.Join(s.attackDir, "active.json")
	rawPtr, err := os.ReadFile(activePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrDatasetNotLoaded
		}
		return nil, fmt.Errorf("read active.json: %w", err)
	}
	var ptr struct {
		DatasetFile string `json:"dataset_file"`
	}
	if err := json.Unmarshal(rawPtr, &ptr); err != nil {
		return nil, fmt.Errorf("decode active.json: %w", err)
	}
	if ptr.DatasetFile == "" || strings.ContainsAny(ptr.DatasetFile, "/\\") || strings.Contains(ptr.DatasetFile, "..") {
		return nil, errors.New("invalid active dataset pointer")
	}
	rawDS, err := os.ReadFile(filepath.Join(s.attackDir, "datasets", ptr.DatasetFile))
	if err != nil {
		return nil, fmt.Errorf("read active dataset %q: %w", ptr.DatasetFile, err)
	}
	var ds Dataset
	if err := json.Unmarshal(rawDS, &ds); err != nil {
		return nil, fmt.Errorf("decode active dataset: %w", err)
	}
	return &ds, nil
}

// Status reports whether a local ATT&CK dataset is loaded and summarizes counts.
func (s *DatasetStore) Status() (*DatasetStatus, error) {
	mappingFiles, _ := filepath.Glob(filepath.Join(s.attackDir, "mappings", "*.json"))
	ds, err := s.ActiveDataset()
	if err != nil {
		if errors.Is(err, ErrDatasetNotLoaded) {
			return &DatasetStatus{
				SchemaVersion: DatasetSchemaVersion,
				Loaded:        false,
				MappingsCount: len(mappingFiles),
				Message:       "no local MITRE ATT&CK dataset imported; import a dataset before mapping",
			}, nil
		}
		return nil, err
	}
	ts := ds.ImportedAt
	return &DatasetStatus{
		SchemaVersion:   DatasetSchemaVersion,
		Loaded:          true,
		Domain:          ds.Domain,
		DatasetVersion:  ds.DatasetVersion,
		Source:          ds.Source,
		ContentSHA256:   ds.ContentSHA256,
		ImportedAt:      &ts,
		TechniqueCount:  ds.TechniqueCount,
		SubTechCount:    ds.SubTechCount,
		ActiveCount:     ds.ActiveCount,
		DeprecatedCount: ds.DeprecatedCount,
		RevokedCount:    ds.RevokedCount,
		MappingsCount:   len(mappingFiles),
		Message:         fmt.Sprintf("dataset %s (%s) loaded with %d techniques", ds.DatasetVersion, ds.Domain, ds.TechniqueCount),
	}, nil
}

func parseAndValidateDataset(raw []byte, sha string, maxTechniques int, now time.Time) (*Dataset, error) {
	var probe struct {
		SchemaVersion string `json:"schema_version"`
		Type          string `json:"type"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		return nil, fmt.Errorf("decode dataset JSON: %w", err)
	}

	var ds *Dataset
	var err error
	switch {
	case probe.SchemaVersion == DatasetSchemaVersion:
		ds, err = parseMantisAttackDataset(raw, maxTechniques)
	case strings.EqualFold(probe.Type, "bundle"):
		ds, err = parseSTIXAttackDataset(raw, maxTechniques)
	default:
		return nil, fmt.Errorf("unsupported ATT&CK dataset format (expected schema_version %q or STIX bundle)", DatasetSchemaVersion)
	}
	if err != nil {
		return nil, err
	}

	// Validate sub-technique parent relationships and compute counts
	for id, tech := range ds.Techniques {
		if tech.IsSubTechnique {
			if _, ok := ds.Techniques[tech.ParentID]; !ok {
				return nil, fmt.Errorf("sub-technique %q references missing parent technique %q", id, tech.ParentID)
			}
			ds.SubTechCount++
		}
		switch tech.Status {
		case TechniqueActive:
			ds.ActiveCount++
		case TechniqueDeprecated:
			ds.DeprecatedCount++
		case TechniqueRevoked:
			ds.RevokedCount++
		}
	}
	ds.SchemaVersion = DatasetSchemaVersion
	ds.ContentSHA256 = sha
	ds.ImportedAt = now.UTC()
	ds.TechniqueCount = len(ds.Techniques)
	return ds, nil
}

func parseMantisAttackDataset(raw []byte, maxTechniques int) (*Dataset, error) {
	var env struct {
		SchemaVersion  string      `json:"schema_version"`
		Domain         string      `json:"domain"`
		DatasetVersion string      `json:"dataset_version"`
		Source         string      `json:"source"`
		Techniques     []Technique `json:"techniques"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("decode mantis attack dataset: %w", err)
	}
	if strings.TrimSpace(env.Domain) == "" {
		return nil, errors.New("dataset domain must not be empty")
	}
	if strings.TrimSpace(env.DatasetVersion) == "" {
		return nil, errors.New("dataset_version must not be empty")
	}
	if len(env.Techniques) == 0 {
		return nil, errors.New("dataset contains zero techniques")
	}
	if len(env.Techniques) > maxTechniques {
		return nil, fmt.Errorf("dataset technique count %d exceeds attack.max_techniques %d", len(env.Techniques), maxTechniques)
	}

	techMap := make(map[string]Technique, len(env.Techniques))
	for i, t := range env.Techniques {
		norm, err := normalizeAndValidateTechnique(t)
		if err != nil {
			return nil, fmt.Errorf("techniques[%d]: %w", i, err)
		}
		if _, dup := techMap[norm.ID]; dup {
			return nil, fmt.Errorf("duplicate technique id %q", norm.ID)
		}
		techMap[norm.ID] = norm
	}

	return &Dataset{
		Domain:         strings.TrimSpace(env.Domain),
		DatasetVersion: strings.TrimSpace(env.DatasetVersion),
		Source:         strings.TrimSpace(env.Source),
		Techniques:     techMap,
	}, nil
}

func parseSTIXAttackDataset(raw []byte, maxTechniques int) (*Dataset, error) {
	var bundle struct {
		Type    string            `json:"type"`
		ID      string            `json:"id"`
		Objects []json.RawMessage `json:"objects"`
	}
	if err := json.Unmarshal(raw, &bundle); err != nil {
		return nil, fmt.Errorf("decode STIX attack bundle: %w", err)
	}

	techMap := make(map[string]Technique)
	datasetVersion := "stix-imported"
	domain := "enterprise-attack"

	for _, rawObj := range bundle.Objects {
		var hdr struct {
			Type string `json:"type"`
		}
		if json.Unmarshal(rawObj, &hdr) != nil {
			continue
		}
		if hdr.Type == "x-mitre-collection" {
			var col struct {
				Version string `json:"x_mitre_version"`
				Name    string `json:"name"`
			}
			if json.Unmarshal(rawObj, &col) == nil && col.Version != "" {
				datasetVersion = col.Version
				if strings.Contains(strings.ToLower(col.Name), "mobile") {
					domain = "mobile-attack"
				} else if strings.Contains(strings.ToLower(col.Name), "ics") {
					domain = "ics-attack"
				}
			}
			continue
		}
		if hdr.Type != "attack-pattern" {
			continue
		}

		var ap struct {
			Name         string   `json:"name"`
			Description  string   `json:"description"`
			Revoked      bool     `json:"revoked"`
			Deprecated   bool     `json:"x_mitre_deprecated"`
			IsSub        bool     `json:"x_mitre_is_subtechnique"`
			Platforms    []string `json:"x_mitre_platforms"`
			ExternalRefs []struct {
				SourceName string `json:"source_name"`
				ExternalID string `json:"external_id"`
			} `json:"external_references"`
			KillChainPhases []struct {
				KillChainName string `json:"kill_chain_name"`
				PhaseName     string `json:"phase_name"`
			} `json:"kill_chain_phases"`
		}
		if err := json.Unmarshal(rawObj, &ap); err != nil {
			continue
		}

		var extID string
		for _, er := range ap.ExternalRefs {
			if strings.Contains(strings.ToLower(er.SourceName), "mitre") && er.ExternalID != "" {
				extID = strings.TrimSpace(er.ExternalID)
				break
			}
		}
		if extID == "" {
			continue
		}

		var tactics []string
		for _, kc := range ap.KillChainPhases {
			if kc.PhaseName != "" {
				tactics = append(tactics, kc.PhaseName)
			}
		}
		status := TechniqueActive
		if ap.Revoked {
			status = TechniqueRevoked
		} else if ap.Deprecated {
			status = TechniqueDeprecated
		}

		norm, err := normalizeAndValidateTechnique(Technique{
			ID:             extID,
			Name:           ap.Name,
			IsSubTechnique: ap.IsSub,
			Tactics:        tactics,
			Platforms:      ap.Platforms,
			Status:         status,
			Description:    ap.Description,
		})
		if err != nil {
			return nil, fmt.Errorf("STIX attack-pattern %q: %w", extID, err)
		}
		if _, dup := techMap[norm.ID]; dup {
			return nil, fmt.Errorf("duplicate STIX technique id %q", norm.ID)
		}
		techMap[norm.ID] = norm
		if len(techMap) > maxTechniques {
			return nil, fmt.Errorf("STIX dataset exceeds attack.max_techniques %d", maxTechniques)
		}
	}

	if len(techMap) == 0 {
		return nil, errors.New("STIX bundle contains zero MITRE ATT&CK attack-pattern objects")
	}

	return &Dataset{
		Domain:         domain,
		DatasetVersion: datasetVersion,
		Source:         bundle.ID,
		Techniques:     techMap,
	}, nil
}

func normalizeAndValidateTechnique(t Technique) (Technique, error) {
	id := strings.ToUpper(strings.TrimSpace(t.ID))
	name := strings.TrimSpace(t.Name)
	if name == "" {
		return Technique{}, fmt.Errorf("technique %q must have a non-empty name", id)
	}

	isSub := false
	parentID := ""
	switch {
	case techniqueIDRe.MatchString(id):
		if t.IsSubTechnique {
			return Technique{}, fmt.Errorf("technique %q is marked is_sub_technique=true but has no sub-technique suffix", id)
		}
	case subTechniqueIDRe.MatchString(id):
		isSub = true
		parentID = id[:5]
	default:
		return Technique{}, fmt.Errorf("invalid MITRE ATT&CK technique ID %q (expected T#### or T####.###)", t.ID)
	}

	status := TechniqueStatus(strings.ToLower(strings.TrimSpace(string(t.Status))))
	if status == "" {
		status = TechniqueActive
	}
	switch status {
	case TechniqueActive, TechniqueDeprecated, TechniqueRevoked, TechniqueSuperseded:
	default:
		return Technique{}, fmt.Errorf("unsupported technique status %q for %q", t.Status, id)
	}

	sort.Strings(t.Tactics)
	sort.Strings(t.Platforms)

	return Technique{
		ID:             id,
		Name:           name,
		IsSubTechnique: isSub,
		ParentID:       parentID,
		Tactics:        t.Tactics,
		Platforms:      t.Platforms,
		Status:         status,
		SupersededBy:   strings.ToUpper(strings.TrimSpace(t.SupersededBy)),
		Description:    strings.TrimSpace(t.Description),
	}, nil
}

func readBoundedDatasetFile(path string, maxBytes int64) ([]byte, string, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return nil, "", errors.New("dataset path must not be empty")
	}
	if strings.ContainsRune(trimmed, 0) {
		return nil, "", errors.New("dataset path contains NUL byte")
	}
	for _, seg := range strings.Split(filepath.ToSlash(trimmed), "/") {
		if seg == ".." {
			return nil, "", fmt.Errorf("dataset path %q must not contain '..' traversal segments", path)
		}
	}
	info, err := os.Lstat(trimmed)
	if err != nil {
		return nil, "", fmt.Errorf("stat dataset %q: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, "", fmt.Errorf("dataset %q must not be a symlink", path)
	}
	if !info.Mode().IsRegular() {
		return nil, "", fmt.Errorf("dataset %q must be a regular file", path)
	}
	if info.Size() > maxBytes {
		return nil, "", fmt.Errorf("dataset %q size %d exceeds attack.max_dataset_bytes %d", path, info.Size(), maxBytes)
	}
	f, err := os.OpenFile(trimmed, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, "", fmt.Errorf("open dataset %q: %w", path, err)
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, "", fmt.Errorf("read dataset %q: %w", path, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, "", fmt.Errorf("dataset %q exceeds attack.max_dataset_bytes %d", path, maxBytes)
	}
	sum := sha256.Sum256(data)
	return data, hex.EncodeToString(sum[:]), nil
}

func sanitizeSlug(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-.")
	if out == "" {
		return "dataset"
	}
	return out
}

func writeJSONAtomic(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Chmod(0o640); err != nil {
		tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}
