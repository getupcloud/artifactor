package scanner

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/getupcloud/artifactor/internal/k8s"
)

func stateTestStore() *Store {
	s := NewStore()
	s.SetImages([]string{"a:1", "b:1"})
	now := time.Now().UTC().Truncate(time.Second)
	s.Put(Result{
		Image: "a:1", Status: StatusScanned, ScannedAt: &now, Distro: "debian 12",
		Instances: []k8s.Instance{{Namespace: "web", Controller: "deployment/app"}},
		Artifacts: []Artifact{{Name: "libssl3", Version: "3.0.11", Type: "deb"}},
		Cves: []CVE{
			{ID: "CVE-2024-0001", Severity: "critical", PackageName: "libssl3", VexStatus: "not_affected", VexFile: "upload.vex.json"},
		},
		Severities:  map[string]int{"critical": 1},
		Unevaluated: []UnevaluatedPackage{{Name: "main", Version: "(devel)", Reason: "test"}},
		Bytes:       12345,
	})
	s.Put(Result{Image: "b:1", Status: StatusError, Error: "syft: unreachable", Severities: map[string]int{}})
	s.SetStats(ScanStats{Images: 1, DurationSec: 4.2, Bytes: 12345, Registries: []RegistryStats{
		{Registry: "docker.io", Total: 1, Errors: 1, ErrorRate: 1},
	}})
	if !s.TryStartScan(func() {}) {
		panic("TryStartScan failed in fixture")
	}
	s.FinishScan("success")
	return s
}

func TestStateRoundTrip(t *testing.T) {
	dir := t.TempDir()
	src := stateTestStore()
	if err := src.SaveState(dir); err != nil {
		t.Fatalf("SaveState: %v", err)
	}

	dst := NewStore()
	loaded, err := dst.LoadState(dir)
	if err != nil {
		t.Fatalf("LoadState: %v", err)
	}
	if loaded.SavedAt.IsZero() {
		t.Error("LoadedState.SavedAt is zero")
	}

	if got, want := dst.Images(), []string{"a:1", "b:1"}; len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("restored images = %v, want %v", got, want)
	}
	for _, img := range []string{"a:1", "b:1"} {
		srcSnap := src.Snapshot(img)[0]
		dstSnap := dst.Snapshot(img)[0]
		if srcSnap.Status != dstSnap.Status || srcSnap.Error != dstSnap.Error || srcSnap.Distro != dstSnap.Distro {
			t.Fatalf("%s: status/error/distro mismatch: %+v vs %+v", img, srcSnap, dstSnap)
		}
		if len(dstSnap.Cves) != len(srcSnap.Cves) {
			t.Fatalf("%s: cves not restored: %+v", img, dstSnap.Cves)
		}
		if len(dstSnap.Cves) > 0 && (dstSnap.Cves[0].VexStatus != "not_affected" || dstSnap.Cves[0].VexFile != "upload.vex.json") {
			t.Fatalf("%s: vex fields not restored: %+v", img, dstSnap.Cves[0])
		}
		if img == "a:1" {
			if len(dstSnap.Instances) != 1 || dstSnap.Instances[0] != (k8s.Instance{Namespace: "web", Controller: "deployment/app"}) {
				t.Fatalf("%s: instances not restored: %+v", img, dstSnap.Instances)
			}
			if len(dstSnap.Unevaluated) != 1 || len(dstSnap.Artifacts) != 1 {
				t.Fatalf("%s: artifacts/unevaluated not restored: %+v", img, dstSnap)
			}
		}
	}
	if got := dst.Stats(); got.Images != 1 || got.Bytes != 12345 || len(got.Registries) != 1 || got.Registries[0].Registry != "docker.io" {
		t.Fatalf("stats not restored: %+v", got)
	}
	if dst.LastScanDone() == nil || dst.LastSuccessfulScan() == nil {
		t.Fatal("scan timestamps not restored")
	}
}

func TestStateAtomicWrite(t *testing.T) {
	dir := t.TempDir()
	if err := stateTestStore().SaveState(dir); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != StateFileName {
		t.Fatalf("state dir = %v, want only %s (no temp leftovers)", entries, StateFileName)
	}
}

func TestStateUnsupportedVersion(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, StateFileName), []byte(`{"version":99,"savedAt":"2026-01-01T00:00:00Z"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	s := NewStore()
	s.SetImages([]string{"keep:1"})
	if _, err := s.LoadState(dir); err == nil || !strings.Contains(err.Error(), "unsupported state version") {
		t.Fatalf("LoadState = %v, want unsupported-version error", err)
	}
	if imgs := s.Images(); len(imgs) != 1 || imgs[0] != "keep:1" {
		t.Fatalf("store changed on failed load: %v", imgs)
	}
}

func TestStateMalformed(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, StateFileName), []byte(`{not json`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewStore().LoadState(dir); err == nil {
		t.Fatal("LoadState: want parse error for malformed state")
	}
}

func TestSaveStateNoopWhenDisabled(t *testing.T) {
	if err := stateTestStore().SaveState(""); err != nil {
		t.Fatalf("SaveState with empty dir: %v", err)
	}
}
