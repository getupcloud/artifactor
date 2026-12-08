package scanner

import (
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestStoreDiscovering(t *testing.T) {
	s := NewStore()
	if s.IsDiscovering() {
		t.Fatal("new store reports discovering")
	}
	s.SetDiscovering(true)
	if !s.IsDiscovering() {
		t.Fatal("SetDiscovering(true) not visible")
	}
	s.SetDiscovering(false)
	if s.IsDiscovering() {
		t.Fatal("SetDiscovering(false) not visible")
	}
}

func TestStoreTryStartScan(t *testing.T) {
	s := NewStore()
	if s.ScanStartedAt() != nil {
		t.Fatal("ScanStartedAt set before any scan")
	}
	canceled := false
	if !s.TryStartScan(func() { canceled = true }) {
		t.Fatal("first TryStartScan rejected")
	}
	started := s.ScanStartedAt()
	if started == nil {
		t.Fatal("ScanStartedAt not recorded by TryStartScan")
	}
	if time.Since(*started) > time.Minute {
		t.Errorf("ScanStartedAt not recent: %s", started)
	}
	if s.TryStartScan(func() { t.Error("second cancel must not be registered") }) {
		t.Fatal("second TryStartScan accepted while scanning")
	}
	s.FinishScan("success")
	if s.ScanStartedAt() == nil {
		t.Fatal("ScanStartedAt cleared by FinishScan (the save runs after the run)")
	}
	if !s.TryStartScan(func() { canceled = true }) {
		t.Fatal("TryStartScan rejected after FinishScan")
	}
	s.FinishScan("success")
	if canceled {
		t.Error("cancel called without CancelScan")
	}
}

func TestStoreCancelScan(t *testing.T) {
	s := NewStore()
	if s.CancelScan() {
		t.Fatal("CancelScan returned true while idle")
	}
	s.SetImages([]string{"done:1", "running:1", "waiting:1"})
	now := time.Now().UTC()
	s.MarkScanning("running:1", now)
	s.Put(Result{Image: "done:1", Status: StatusScanned, Severities: map[string]int{}})

	canceled := false
	if !s.TryStartScan(func() { canceled = true }) {
		t.Fatal("TryStartScan rejected")
	}
	if !s.CancelScan() {
		t.Fatal("CancelScan returned false while scanning")
	}
	if !canceled {
		t.Error("cancel function not invoked")
	}

	for _, res := range s.Snapshot("") {
		switch res.Image {
		case "done:1":
			if res.Status != StatusScanned {
				t.Errorf("done:1 status = %s, want scanned", res.Status)
			}
		case "running:1":
			if res.Status != StatusCanceled {
				t.Errorf("running:1 status = %s, want canceled", res.Status)
			}
			if res.StartedAt != nil {
				t.Errorf("running:1 StartedAt = %v, want nil", res.StartedAt)
			}
		case "waiting:1":
			if res.Status != StatusCanceled {
				t.Errorf("waiting:1 status = %s, want canceled", res.Status)
			}
		}
	}

	// cancelling stays true until the run finishes; a new scan re-queues
	// the canceled images
	if !s.IsCancelling() {
		t.Error("IsCancelling = false after CancelScan")
	}
	s.FinishScan("success")
	if s.IsCancelling() {
		t.Error("IsCancelling = true after FinishScan")
	}
	if !s.TryStartScan(func() {}) {
		t.Fatal("TryStartScan rejected after cancel")
	}
	for _, res := range s.Snapshot("") {
		if res.Status == StatusCanceled {
			t.Errorf("%s still canceled after a new scan started", res.Image)
		}
	}
}

func TestStoreFinishScanClearsCancel(t *testing.T) {
	s := NewStore()
	canceled := false
	if !s.TryStartScan(func() { canceled = true }) {
		t.Fatal("TryStartScan rejected")
	}
	s.FinishScan("success")
	if s.CancelScan() {
		t.Fatal("CancelScan returned true after FinishScan")
	}
	if canceled {
		t.Error("cancel function invoked after FinishScan")
	}
}

// TestScanLifecycleMetrics checks the self-health instruments driven by the
// scan lifecycle: TryStartScan/FinishScan record one artifactor_scan_runs_total
// increment with the right result label, observe the run duration in
// artifactor_scan_duration_seconds and set the last successful scan time
// only for successful runs; CancelScan + FinishScan("canceled") covers the
// cancel path.
func TestScanLifecycleMetrics(t *testing.T) {
	s := NewStore()
	counter := func(result string) float64 {
		return testutil.ToFloat64(s.scanRunsTotal.WithLabelValues(result))
	}
	if got := counter("success"); got != 0 {
		t.Fatalf("scan_runs_total{result=\"success\"} = %v, want 0", got)
	}
	if got := counter("error"); got != 0 {
		t.Fatalf("scan_runs_total{result=\"error\"} = %v, want 0", got)
	}
	if got := counter("canceled"); got != 0 {
		t.Fatalf("scan_runs_total{result=\"canceled\"} = %v, want 0", got)
	}
	if s.LastSuccessfulScan() != nil {
		t.Fatal("LastSuccessfulScan set before any scan")
	}
	reg := prometheus.NewRegistry()
	reg.MustRegister(s.MetricsCollectors()...)
	durationCount := func() uint64 {
		mfs, err := reg.Gather()
		if err != nil {
			t.Fatalf("gather: %v", err)
		}
		for _, mf := range mfs {
			if mf.GetName() == "artifactor_scan_duration_seconds" {
				return mf.GetMetric()[0].GetHistogram().GetSampleCount()
			}
		}
		return 0
	}
	if got := durationCount(); got != 0 {
		t.Fatalf("scan_duration_seconds count = %d, want 0", got)
	}

	// success path
	if !s.TryStartScan(func() {}) {
		t.Fatal("TryStartScan rejected")
	}
	s.FinishScan("success")
	if got := counter("success"); got != 1 {
		t.Errorf("scan_runs_total{result=\"success\"} = %v, want 1", got)
	}
	if got := durationCount(); got != 1 {
		t.Errorf("scan_duration_seconds count = %d, want 1", got)
	}
	if s.LastSuccessfulScan() == nil {
		t.Error("LastSuccessfulScan not set after a successful run")
	}

	// error path: no new successful timestamp, error counter incremented
	before := s.LastSuccessfulScan()
	if !s.TryStartScan(func() {}) {
		t.Fatal("TryStartScan rejected")
	}
	s.FinishScan("error")
	if got := counter("error"); got != 1 {
		t.Errorf("scan_runs_total{result=\"error\"} = %v, want 1", got)
	}
	if got := counter("success"); got != 1 {
		t.Errorf("scan_runs_total{result=\"success\"} = %v, want 1 (unchanged by the error run)", got)
	}
	if s.LastSuccessfulScan() == nil || !s.LastSuccessfulScan().Equal(*before) {
		t.Errorf("LastSuccessfulScan changed by an error run: %v -> %v", before, s.LastSuccessfulScan())
	}

	// cancel path: CancelScan cancels the run; FinishScan("canceled") records it
	if !s.TryStartScan(func() {}) {
		t.Fatal("TryStartScan rejected")
	}
	if !s.CancelScan() {
		t.Fatal("CancelScan returned false while scanning")
	}
	s.FinishScan("canceled")
	if got := counter("canceled"); got != 1 {
		t.Errorf("scan_runs_total{result=\"canceled\"} = %v, want 1", got)
	}
	if got := counter("success"); got != 1 {
		t.Errorf("scan_runs_total{result=\"success\"} = %v, want 1 (unchanged by the canceled run)", got)
	}
}

// TestRegistryErrorAccumulation checks that SetStats accumulates the
// per-registry access failures into artifactor_image_scan_errors_total.
func TestRegistryErrorAccumulation(t *testing.T) {
	s := NewStore()
	s.SetStats(ScanStats{
		Registries: []RegistryStats{
			{Registry: "registry-a", Total: 4, Errors: 1, ErrorRate: 0.25},
			{Registry: "registry-b", Total: 2, Errors: 0},
		},
	})
	s.SetStats(ScanStats{
		Registries: []RegistryStats{
			{Registry: "registry-a", Total: 2, Errors: 2, ErrorRate: 1},
		},
	})
	if got := testutil.ToFloat64(s.imageScanErrors.WithLabelValues("registry-a")); got != 3 {
		t.Errorf("image_scan_errors_total{registry=\"registry-a\"} = %v, want 3", got)
	}
	if got := testutil.ToFloat64(s.imageScanErrors.WithLabelValues("registry-b")); got != 0 {
		t.Errorf("image_scan_errors_total{registry=\"registry-b\"} = %v, want 0", got)
	}
}

// TestDBMetrics checks the grype DB self-health state: the built timestamp
// and the update failure counter.
func TestDBMetrics(t *testing.T) {
	s := NewStore()
	if s.GrypeDBBuilt() != nil {
		t.Fatal("GrypeDBBuilt set on a new store")
	}
	built := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	s.SetGrypeDBBuilt(&built)
	if got := s.GrypeDBBuilt(); got == nil || !got.Equal(built) {
		t.Errorf("GrypeDBBuilt = %v, want %v", got, built)
	}
	s.IncDBUpdateFailures()
	s.IncDBUpdateFailures()
	if got := testutil.ToFloat64(s.dbUpdateFailures); got != 2 {
		t.Errorf("grype_db_update_failures_total = %v, want 2", got)
	}
	s.SetGrypeDBBuilt(nil)
	if s.GrypeDBBuilt() != nil {
		t.Error("SetGrypeDBBuilt(nil) did not clear the timestamp")
	}
}
