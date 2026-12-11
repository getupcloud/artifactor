package scanner

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/getupcloud/artifactor/internal/k8s"
)

// StateFileName is the name of the persisted store state inside --state-dir.
const StateFileName = "state.json"

// stateVersion is the current state format. A state file with a different
// version is ignored with a warning (never a crash).
const stateVersion = 1

// StateVexDoc is one VEX document uploaded via the UI, persisted with the
// state so a restart keeps the same suppression set in the VEX dialog.
type StateVexDoc struct {
	Name    string `json:"name"`
	Content string `json:"content"`
}

// stateResult is the persisted projection of a Result. The SBOM bytes and
// the raw grype matches are not persisted: the installed deployment never
// serves SBOM exports (KEEP_SBOM=false) and the matches are only needed
// for VEX reprocessing, which falls back to rescanning after a restart.
type stateResult struct {
	Image       string               `json:"image"`
	Status      string               `json:"status"`
	Error       string               `json:"error,omitempty"`
	StartedAt   *time.Time           `json:"startedAt,omitempty"`
	ScannedAt   *time.Time           `json:"scannedAt,omitempty"`
	Distro      string               `json:"distro,omitempty"`
	Instances   []k8s.Instance       `json:"instances,omitempty"`
	Artifacts   []Artifact           `json:"artifacts,omitempty"`
	Cves        []CVE                `json:"cves,omitempty"`
	Severities  map[string]int       `json:"severities,omitempty"`
	Unevaluated []UnevaluatedPackage `json:"unevaluated,omitempty"`
	Bytes       int64                `json:"bytes,omitempty"`
}

// stateData is the versioned payload of the state file.
type stateData struct {
	Version            int           `json:"version"`
	SavedAt            time.Time     `json:"savedAt"`
	ScanStartedAt      *time.Time    `json:"scanStartedAt,omitempty"`
	LastScanDone       *time.Time    `json:"lastScanDone,omitempty"`
	LastSuccessfulScan *time.Time    `json:"lastSuccessfulScan,omitempty"`
	Stats              ScanStats     `json:"stats"`
	Results            []stateResult `json:"results"`
	Vex                []StateVexDoc `json:"vex,omitempty"`
}

// LoadedState reports what LoadState restored.
type LoadedState struct {
	// SavedAt is when the state file was written (shown as "restored").
	SavedAt time.Time
	// Vex are the VEX documents uploaded via the UI at save time; the
	// caller restores them into the VEX manager.
	Vex []StateVexDoc
}

// copyTime returns a copy of t (nil-safe).
func copyTime(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	v := *t
	return &v
}

// SaveState writes the current store state to <dir>/state.json atomically
// (temp file + rename on the same filesystem). It is a no-op when dir is
// empty.
func (s *Store) SaveState(dir string) error {
	if dir == "" {
		return nil
	}
	data := s.stateData()
	payload, err := json.Marshal(data)
	if err != nil {
		return fmt.Errorf("encode state: %w", err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create state dir %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, "state-*.tmp")
	if err != nil {
		return fmt.Errorf("create state temp file: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op after a successful rename
	if _, err := tmp.Write(payload); err != nil {
		tmp.Close()
		return fmt.Errorf("write state: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close state: %w", err)
	}
	if err := os.Rename(tmpName, filepath.Join(dir, StateFileName)); err != nil {
		return fmt.Errorf("activate state: %w", err)
	}
	return nil
}

// stateData snapshots the store state for persistence.
func (s *Store) stateData() stateData {
	s.mu.RLock()
	defer s.mu.RUnlock()
	data := stateData{
		Version:            stateVersion,
		SavedAt:            time.Now().UTC(),
		ScanStartedAt:      copyTime(s.scanStartedAt),
		LastScanDone:       copyTime(s.lastScanDone),
		LastSuccessfulScan: copyTime(s.lastSuccessfulScan),
		Stats:              s.stats,
	}
	for _, img := range s.images {
		r, ok := s.results[img]
		if !ok {
			continue
		}
		data.Results = append(data.Results, stateResult{
			Image:       r.Image,
			Status:      r.Status,
			Error:       r.Error,
			StartedAt:   copyTime(r.StartedAt),
			ScannedAt:   copyTime(r.ScannedAt),
			Distro:      r.Distro,
			Instances:   append([]k8s.Instance(nil), r.Instances...),
			Artifacts:   append([]Artifact(nil), r.Artifacts...),
			Cves:        append([]CVE(nil), r.Cves...),
			Severities:  r.Severities,
			Unevaluated: append([]UnevaluatedPackage(nil), r.Unevaluated...),
			Bytes:       r.Bytes,
		})
	}
	return data
}

// LoadState reads <dir>/state.json and replaces the store contents with
// the saved state (results, scan stats and timestamps). A state file with
// an unsupported version or unparseable content returns an error and
// leaves the store unchanged; callers warn and continue empty.
func (s *Store) LoadState(dir string) (LoadedState, error) {
	var loaded LoadedState
	if dir == "" {
		return loaded, errors.New("state dir is empty")
	}
	payload, err := os.ReadFile(filepath.Join(dir, StateFileName))
	if err != nil {
		return loaded, err
	}
	var data stateData
	if err := json.Unmarshal(payload, &data); err != nil {
		return loaded, fmt.Errorf("parse state: %w", err)
	}
	if data.Version != stateVersion {
		return loaded, fmt.Errorf("unsupported state version %d (want %d)", data.Version, stateVersion)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	images := make([]string, 0, len(data.Results))
	results := make(map[string]*Result, len(data.Results))
	for _, sr := range data.Results {
		images = append(images, sr.Image)
		results[sr.Image] = &Result{
			Image:       sr.Image,
			Status:      sr.Status,
			Error:       sr.Error,
			StartedAt:   copyTime(sr.StartedAt),
			ScannedAt:   copyTime(sr.ScannedAt),
			Distro:      sr.Distro,
			Instances:   append([]k8s.Instance(nil), sr.Instances...),
			Artifacts:   append([]Artifact(nil), sr.Artifacts...),
			Cves:        append([]CVE(nil), sr.Cves...),
			Severities:  sr.Severities,
			Unevaluated: append([]UnevaluatedPackage(nil), sr.Unevaluated...),
			Bytes:       sr.Bytes,
		}
		if results[sr.Image].Severities == nil {
			results[sr.Image].Severities = map[string]int{}
		}
	}
	s.images = images
	s.results = results
	s.stats = data.Stats
	s.scanStartedAt = copyTime(data.ScanStartedAt)
	s.lastScanDone = copyTime(data.LastScanDone)
	s.lastSuccessfulScan = copyTime(data.LastSuccessfulScan)
	loaded.SavedAt = data.SavedAt
	loaded.Vex = append([]StateVexDoc(nil), data.Vex...)
	return loaded, nil
}
