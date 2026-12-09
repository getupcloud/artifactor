package metrics

import (
	"fmt"
	"net/http/httptest"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/getupcloud/artifactor/internal/k8s"
	"github.com/getupcloud/artifactor/internal/scanner"
)

func TestParseListen(t *testing.T) {
	tests := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"", "0.0.0.0:9090", false},
		{"0.0.0.0:9090", "0.0.0.0:9090", false},
		{"127.0.0.1", "127.0.0.1:9090", false},
		{":9091", "0.0.0.0:9091", false},
		{"9091", "0.0.0.0:9091", false},
		{"127.0.0.1:9092", "127.0.0.1:9092", false},
		{"localhost:9093", "localhost:9093", false},
		{"[::1]:9091", "[::1]:9091", false},
		{"[::1]", "[::1]:9090", false},
		{"::1", "[::1]:9090", false},
		{"0.0.0.0:0", "0.0.0.0:0", false},
		{" 127.0.0.1:9094 ", "127.0.0.1:9094", false},
		{"0.0.0.0:abc", "", true},
		{"0.0.0.0:65536", "", true},
		{"0.0.0.0:-1", "", true},
		{"[::1", "", true},
		{"[::1]x", "", true},
		{"[::1]extra:9091", "", true},
	}
	for _, tt := range tests {
		got, err := ParseListen(tt.in)
		if tt.wantErr {
			if err == nil {
				t.Errorf("ParseListen(%q): expected error, got %q", tt.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseListen(%q): unexpected error: %v", tt.in, err)
			continue
		}
		if got != tt.want {
			t.Errorf("ParseListen(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestSplitImageRef(t *testing.T) {
	tests := []struct {
		ref  string
		name string
		tag  string
	}{
		{"nginx", "nginx", ""},
		{"nginx:1.2", "nginx", "1.2"},
		{"registry.exemplo.com:5000/app/api:v1.2.3", "registry.exemplo.com:5000/app/api", "v1.2.3"},
		{"registry.exemplo.com:5000/app/api", "registry.exemplo.com:5000/app/api", ""},
		{"img@sha256:deadbeef", "img", ""},
		{"nginx:1.2@sha256:deadbeef", "nginx", "1.2"},
		{"localhost:5000/nginx", "localhost:5000/nginx", ""},
	}
	for _, tt := range tests {
		name, tag := splitImageRef(tt.ref)
		if name != tt.name || tag != tt.tag {
			t.Errorf("splitImageRef(%q) = (%q, %q), want (%q, %q)", tt.ref, name, tag, tt.name, tt.tag)
		}
	}
}

// render returns the exposition of a fresh handler over store.
func render(t *testing.T, store *scanner.Store, cveDetail bool) string {
	t.Helper()
	h := New(store, cveDetail, "test")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest("GET", "/metrics", nil))
	return rr.Body.String()
}

// unix formats an Unix timestamp the way the exposition renders float
// values (strconv.FormatFloat 'g').
func unix(t *testing.T, at time.Time) string {
	t.Helper()
	return strconv.FormatFloat(float64(at.Unix()), 'g', -1, 64)
}

func TestRender(t *testing.T) {
	store := scanner.NewStore()
	store.SetImages([]string{
		"registry.exemplo.com:5000/app/api:v1.2.3",
		"nginx:latest",
		"img@sha256:deadbeef",
	})
	scannedAt := time.Date(2026, 11, 18, 10, 0, 0, 0, time.UTC)
	store.Put(scanner.Result{
		Image:     "registry.exemplo.com:5000/app/api:v1.2.3",
		Status:    scanner.StatusScanned,
		ScannedAt: &scannedAt,
		Instances: []k8s.Instance{
			{Namespace: "prod", Controller: "deployment/api"},
			{Namespace: "staging", Controller: "statefulset/api"},
		},
		Cves: []scanner.CVE{
			{ID: "CVE-2026-1111", Severity: "critical"},
			{ID: "CVE-2026-2222", Severity: "high"},
		},
	})
	store.Put(scanner.Result{
		Image:     "nginx:latest",
		Status:    scanner.StatusScanned,
		ScannedAt: &scannedAt,
	})

	h := New(store, true, "test")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest("GET", "/metrics", nil))

	if got, want := rr.Header().Get("Content-Type"), "text/plain; version=0.0.4; charset=utf-8; escaping=underscores"; got != want {
		t.Errorf("Content-Type = %q, want %q", got, want)
	}

	body := rr.Body.String()
	ts := unix(t, scannedAt)
	for _, want := range []string{
		`# HELP artifactor_image_status Scan status of each container image known to artifactor, per workload instance (1 = the image is in this state; namespace/kind/object identify the workload running it, empty when there is none).`,
		`# TYPE artifactor_image_status gauge`,
		`artifactor_image_status{image="img",kind="",namespace="",object="",status="queued",tag=""} 1`,
		`artifactor_image_status{image="nginx",kind="",namespace="",object="",status="scanned",tag="latest"} 1`,
		`artifactor_image_status{image="registry.exemplo.com:5000/app/api",kind="deployment",namespace="prod",object="api",status="scanned",tag="v1.2.3"} 1`,
		`artifactor_image_status{image="registry.exemplo.com:5000/app/api",kind="statefulset",namespace="staging",object="api",status="scanned",tag="v1.2.3"} 1`,
		`# TYPE artifactor_image_vulnerabilities gauge`,
		`artifactor_image_vulnerabilities{fixed="false",image="registry.exemplo.com:5000/app/api",kev="false",kind="deployment",namespace="prod",object="api",severity="critical",tag="v1.2.3"} 1`,
		`artifactor_image_vulnerabilities{fixed="false",image="registry.exemplo.com:5000/app/api",kev="false",kind="deployment",namespace="prod",object="api",severity="high",tag="v1.2.3"} 1`,
		`artifactor_image_vulnerabilities{fixed="false",image="registry.exemplo.com:5000/app/api",kev="false",kind="statefulset",namespace="staging",object="api",severity="critical",tag="v1.2.3"} 1`,
		`artifactor_image_vulnerabilities{fixed="false",image="registry.exemplo.com:5000/app/api",kev="false",kind="statefulset",namespace="staging",object="api",severity="high",tag="v1.2.3"} 1`,
		`artifactor_image_cve{cve="CVE-2026-1111",image="registry.exemplo.com:5000/app/api",kind="deployment",namespace="prod",object="api",severity="critical",tag="v1.2.3"} 1`,
		`artifactor_image_cve{cve="CVE-2026-1111",image="registry.exemplo.com:5000/app/api",kind="statefulset",namespace="staging",object="api",severity="critical",tag="v1.2.3"} 1`,
		`artifactor_image_cve{cve="CVE-2026-2222",image="registry.exemplo.com:5000/app/api",kind="deployment",namespace="prod",object="api",severity="high",tag="v1.2.3"} 1`,
		`artifactor_image_cve{cve="CVE-2026-2222",image="registry.exemplo.com:5000/app/api",kind="statefulset",namespace="staging",object="api",severity="high",tag="v1.2.3"} 1`,
		`artifactor_image_last_scan_timestamp_seconds{image="nginx",tag="latest"} ` + ts,
		`artifactor_image_last_scan_timestamp_seconds{image="registry.exemplo.com:5000/app/api",tag="v1.2.3"} ` + ts,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing series %q in:\n%s", want, body)
		}
	}
	if strings.Contains(body, "last_scan=") {
		t.Errorf("exposition must not carry a last_scan label, got:\n%s", body)
	}
}

func TestRenderDeduplicatesCVEs(t *testing.T) {
	scannedAt := time.Date(2026, 11, 18, 10, 0, 0, 0, time.UTC)
	instances := []k8s.Instance{
		{Namespace: "prod", Controller: "deployment/api"},
		{Namespace: "staging", Controller: "deployment/api"},
	}
	line := func(namespace, id, severity string) string {
		return fmt.Sprintf(`artifactor_image_cve{cve=%q,image="registry.exemplo.com:5000/app/api",kind="deployment",namespace=%q,object="api",severity=%q,tag="v1.2.3"} 1`, id, namespace, severity)
	}
	tests := []struct {
		name string
		cves []scanner.CVE
		want []string
	}{
		{
			name: "same CVE in two packages renders one line per instance",
			cves: []scanner.CVE{
				{ID: "CVE-2026-1111", Severity: "high", PackageName: "openssl", PackageVersion: "3.0.1"},
				{ID: "CVE-2026-1111", Severity: "high", PackageName: "openssl-libs", PackageVersion: "3.0.1"},
			},
			want: []string{
				line("prod", "CVE-2026-1111", "high"),
				line("staging", "CVE-2026-1111", "high"),
			},
		},
		{
			name: "highest severity wins when the matches disagree",
			cves: []scanner.CVE{
				{ID: "CVE-2026-2222", Severity: "low", PackageName: "a"},
				{ID: "CVE-2026-2222", Severity: "critical", PackageName: "b"},
				{ID: "CVE-2026-2222", Severity: "medium", PackageName: "c"},
			},
			want: []string{
				line("prod", "CVE-2026-2222", "critical"),
				line("staging", "CVE-2026-2222", "critical"),
			},
		},
		{
			name: "unknown severity ranks below a known one",
			cves: []scanner.CVE{
				{ID: "CVE-2026-3333", Severity: "unknown", PackageName: "a"},
				{ID: "CVE-2026-3333", Severity: "negligible", PackageName: "b"},
			},
			want: []string{
				line("prod", "CVE-2026-3333", "negligible"),
				line("staging", "CVE-2026-3333", "negligible"),
			},
		},
		{
			name: "distinct CVEs keep one line each",
			cves: []scanner.CVE{
				{ID: "CVE-2026-1111", Severity: "high", PackageName: "a"},
				{ID: "CVE-2026-1111", Severity: "high", PackageName: "b"},
				{ID: "CVE-2026-2222", Severity: "critical", PackageName: "a"},
				{ID: "CVE-2026-3333", Severity: "medium", PackageName: "b"},
			},
			want: []string{
				line("prod", "CVE-2026-1111", "high"),
				line("prod", "CVE-2026-2222", "critical"),
				line("prod", "CVE-2026-3333", "medium"),
				line("staging", "CVE-2026-1111", "high"),
				line("staging", "CVE-2026-2222", "critical"),
				line("staging", "CVE-2026-3333", "medium"),
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := scanner.NewStore()
			store.SetImages([]string{"registry.exemplo.com:5000/app/api:v1.2.3"})
			store.Put(scanner.Result{
				Image:     "registry.exemplo.com:5000/app/api:v1.2.3",
				Status:    scanner.StatusScanned,
				ScannedAt: &scannedAt,
				Instances: instances,
				Cves:      tt.cves,
			})
			body := render(t, store, true)

			var got []string
			seen := map[string]bool{}
			for _, l := range strings.Split(body, "\n") {
				if !strings.HasPrefix(l, "artifactor_image_cve{") {
					continue
				}
				if seen[l] {
					t.Errorf("duplicate series: %s", l)
				}
				seen[l] = true
				got = append(got, l)
			}
			want := append([]string(nil), tt.want...)
			sort.Strings(want)
			if !slices.Equal(got, want) {
				t.Errorf("artifactor_image_cve lines mismatch:\n--- got ---\n%s\n--- want ---\n%s",
					strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
		})
	}
}

// TestRenderVexSuppressed checks that CVEs suppressed by a VEX document
// leave artifactor_image_cve (so they do not fire alerts) and appear in
// the separate artifactor_image_cve_vex_suppressed gauge instead.
func TestRenderVexSuppressed(t *testing.T) {
	store := scanner.NewStore()
	store.SetImages([]string{"registry.exemplo.com:5000/app/api:v1.2.3"})
	scannedAt := time.Date(2026, 11, 18, 10, 0, 0, 0, time.UTC)
	store.Put(scanner.Result{
		Image:     "registry.exemplo.com:5000/app/api:v1.2.3",
		Status:    scanner.StatusScanned,
		ScannedAt: &scannedAt,
		Instances: []k8s.Instance{{Namespace: "prod", Controller: "deployment/api"}},
		Cves: []scanner.CVE{
			{ID: "CVE-2026-1111", Severity: "critical"},
			{ID: "CVE-2026-2222", Severity: "high", VexStatus: "not_affected"},
			{ID: "CVE-2026-3333", Severity: "low", VexStatus: "fixed"},
		},
	})

	body := render(t, store, true)

	for _, line := range strings.Split(body, "\n") {
		if !strings.HasPrefix(line, "artifactor_image_cve{") {
			continue
		}
		if strings.Contains(line, "CVE-2026-2222") || strings.Contains(line, "CVE-2026-3333") {
			t.Errorf("VEX-suppressed CVE leaked into artifactor_image_cve: %s", line)
		}
	}
	if !strings.Contains(body, `artifactor_image_cve{cve="CVE-2026-1111"`) {
		t.Errorf("ordinary CVE missing from artifactor_image_cve:\n%s", body)
	}
	for _, want := range []string{
		`artifactor_image_cve_vex_suppressed{cve="CVE-2026-2222",image="registry.exemplo.com:5000/app/api",tag="v1.2.3",vex_status="not_affected"} 1`,
		`artifactor_image_cve_vex_suppressed{cve="CVE-2026-3333",image="registry.exemplo.com:5000/app/api",tag="v1.2.3",vex_status="fixed"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing suppressed series %s:\n%s", want, body)
		}
	}
}

// TestRenderVexSuppressedReflectsReprocess checks that the VEX
// reprocessing path (Store.ReplaceCVEs, as called by Scanner.ReprocessVex)
// changes the metrics exposition on the next scrape without a rescan.
func TestRenderVexSuppressedReflectsReprocess(t *testing.T) {
	store := scanner.NewStore()
	store.SetImages([]string{"registry.exemplo.com:5000/app/api:v1.2.3"})
	scannedAt := time.Date(2026, 11, 18, 10, 0, 0, 0, time.UTC)
	store.Put(scanner.Result{
		Image:     "registry.exemplo.com:5000/app/api:v1.2.3",
		Status:    scanner.StatusScanned,
		ScannedAt: &scannedAt,
		Instances: []k8s.Instance{{Namespace: "prod", Controller: "deployment/api"}},
		Cves: []scanner.CVE{
			{ID: "CVE-2026-1111", Severity: "critical"},
		},
	})

	if before := render(t, store, true); !strings.Contains(before, `artifactor_image_cve{cve="CVE-2026-1111"`) {
		t.Fatalf("CVE missing before suppression:\n%s", before)
	}

	// the same store operation Scanner.ReprocessVex performs after a VEX
	// document is added via the UI
	store.ReplaceCVEs("registry.exemplo.com:5000/app/api:v1.2.3", []scanner.CVE{
		{ID: "CVE-2026-1111", Severity: "critical", VexStatus: "not_affected"},
	})

	after := render(t, store, true)
	if strings.Contains(after, `artifactor_image_cve{cve="CVE-2026-1111"`) {
		t.Errorf("suppressed CVE still in artifactor_image_cve after reprocess:\n%s", after)
	}
	if !strings.Contains(after, `artifactor_image_cve_vex_suppressed{cve="CVE-2026-1111",image="registry.exemplo.com:5000/app/api",tag="v1.2.3",vex_status="not_affected"} 1`) {
		t.Errorf("suppressed CVE missing from the vex_suppressed gauge:\n%s", after)
	}
}

// TestRenderStableAcrossRescans checks that two consecutive scans with
// unchanged results render identical artifactor series: only the value of
// artifactor_image_last_scan_timestamp_seconds may change (the removed
// last_scan label used to recreate every series on each rescan). The
// go_*/process_* families vary between scrapes by design and are excluded
// from the comparison.
func TestRenderStableAcrossRescans(t *testing.T) {
	store := scanner.NewStore()
	store.SetImages([]string{"registry.exemplo.com:5000/app/api:v1.2.3"})
	scannedAt := time.Date(2026, 11, 18, 10, 0, 0, 0, time.UTC)
	scannedAt2 := scannedAt.Add(time.Hour)
	put := func(at time.Time) {
		store.Put(scanner.Result{
			Image:     "registry.exemplo.com:5000/app/api:v1.2.3",
			Status:    scanner.StatusScanned,
			ScannedAt: &at,
			Instances: []k8s.Instance{{Namespace: "prod", Controller: "deployment/api"}},
			Cves: []scanner.CVE{
				{ID: "CVE-2026-1111", Severity: "critical"},
			},
		})
	}
	artifactorLines := func(body string) string {
		lines := []string{}
		for _, l := range strings.Split(body, "\n") {
			if strings.HasPrefix(l, "artifactor_") {
				lines = append(lines, l)
			}
		}
		return strings.Join(lines, "\n")
	}

	put(scannedAt)
	first := artifactorLines(render(t, store, true))
	put(scannedAt2)
	second := artifactorLines(render(t, store, true))

	wantChanged := "artifactor_image_last_scan_timestamp_seconds{image=\"registry.exemplo.com:5000/app/api\",tag=\"v1.2.3\"} " +
		unix(t, scannedAt2)
	first = strings.Replace(first,
		"artifactor_image_last_scan_timestamp_seconds{image=\"registry.exemplo.com:5000/app/api\",tag=\"v1.2.3\"} "+
			unix(t, scannedAt), wantChanged, 1)
	if first != second {
		t.Errorf("series changed between scans with unchanged results:\n--- first ---\n%s\n--- second ---\n%s", first, second)
	}
}

// TestVulnerabilityCounts checks the aggregation rules of the
// artifactor_image_vulnerabilities metric: per CVE ID the highest severity
// wins, fixed is true when ANY match has a known fix, kev is true when ANY
// match is in the KEV catalog, and VEX-suppressed matches are excluded.
func TestVulnerabilityCounts(t *testing.T) {
	got := vulnerabilityCounts([]scanner.CVE{
		// two matches of the same CVE: one with a fix + KEV, one without ->
		// fixed and kev must be true; severity critical wins over medium
		{ID: "CVE-2026-1111", Severity: "medium", FixedIn: []string{"1.2.4"}, KEV: true},
		{ID: "CVE-2026-1111", Severity: "critical"},
		{ID: "CVE-2026-2222", Severity: "high"},
		{ID: "CVE-2026-2222", Severity: "high", VexStatus: "not_affected"},
		{ID: "CVE-2026-3333", Severity: "low", FixedIn: []string{"2.0"}},
		{ID: "CVE-2026-4444", Severity: "critical", VexStatus: "fixed"},
	})
	want := []vulnCount{
		{severity: "critical", fixed: "true", kev: "true", count: 1}, // CVE-1111 (severity from the critical match, fixed + kev OR'd from the medium one)
		{severity: "high", fixed: "false", kev: "false", count: 1},   // CVE-2222 (VEX match excluded)
		{severity: "low", fixed: "true", kev: "false", count: 1},     // CVE-3333
		// CVE-4444 excluded entirely (VEX-suppressed)
	}
	if len(got) != len(want) {
		t.Fatalf("vulnerabilityCounts() = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("vulnerabilityCounts()[%d] = %v, want %v", i, got[i], want[i])
		}
	}
}

// TestRenderNoCVEDetail checks that with cveDetail disabled the per-CVE
// series disappear while the aggregated counts remain.
func TestRenderNoCVEDetail(t *testing.T) {
	store := scanner.NewStore()
	store.SetImages([]string{"registry.exemplo.com:5000/app/api:v1.2.3"})
	scannedAt := time.Date(2026, 11, 18, 10, 0, 0, 0, time.UTC)
	store.Put(scanner.Result{
		Image:     "registry.exemplo.com:5000/app/api:v1.2.3",
		Status:    scanner.StatusScanned,
		ScannedAt: &scannedAt,
		Instances: []k8s.Instance{{Namespace: "prod", Controller: "deployment/api"}},
		Cves: []scanner.CVE{
			{ID: "CVE-2026-1111", Severity: "critical", FixedIn: []string{"1.2.4"}},
			{ID: "CVE-2026-2222", Severity: "high", VexStatus: "not_affected"},
		},
	})

	body := render(t, store, false)

	for _, forbidden := range []string{"artifactor_image_cve{", "artifactor_image_cve_vex_suppressed{", "# TYPE artifactor_image_cve"} {
		if strings.Contains(body, forbidden) {
			t.Errorf("cveDetail=false still renders %q:\n%s", forbidden, body)
		}
	}
	for _, want := range []string{
		"# TYPE artifactor_image_vulnerabilities gauge",
		`artifactor_image_vulnerabilities{fixed="true",image="registry.exemplo.com:5000/app/api",kev="false",kind="deployment",namespace="prod",object="api",severity="critical",tag="v1.2.3"} 1`,
		`artifactor_image_last_scan_timestamp_seconds{image="registry.exemplo.com:5000/app/api",tag="v1.2.3"} `,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("cveDetail=false missing %q:\n%s", want, body)
		}
	}
}

// TestSelfHealthSeries checks the self-health exposition: build info, the
// standard Go runtime/process families, the scan lifecycle instruments and
// the scrape-time gauges (scan in progress, last successful scan, registry
// error ratio, grype DB built timestamp).
func TestSelfHealthSeries(t *testing.T) {
	store := scanner.NewStore()
	store.SetImages([]string{"registry.exemplo.com:5000/app/api:v1.2.3"})
	store.Put(scanner.Result{
		Image:     "registry.exemplo.com:5000/app/api:v1.2.3",
		Status:    scanner.StatusError,
		Instances: []k8s.Instance{{Namespace: "prod", Controller: "deployment/api"}},
	})
	store.SetStats(scanner.ScanStats{
		Registries: []scanner.RegistryStats{
			{Registry: "registry-a", Total: 4, Errors: 1, ErrorRate: 0.25},
		},
	})
	built := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	store.SetGrypeDBBuilt(&built)
	store.IncDBUpdateFailures()

	if !store.TryStartScan(func() {}) {
		t.Fatal("TryStartScan rejected")
	}
	store.FinishScan("success")

	body := render(t, store, true)
	for _, want := range []string{
		`artifactor_build_info{goversion="`,
		`# TYPE artifactor_scan_runs_total counter`,
		`artifactor_scan_runs_total{result="success"} 1`,
		`# TYPE artifactor_scan_duration_seconds histogram`,
		`artifactor_scan_duration_seconds_count 1`,
		`artifactor_scan_duration_seconds_bucket{le="+Inf"} 1`,
		`artifactor_scan_in_progress 0`,
		`artifactor_last_successful_scan_timestamp_seconds `,
		`artifactor_image_scan_errors_total{registry="registry-a"} 1`,
		`artifactor_registry_scan_error_ratio{registry="registry-a"} 0.25`,
		`artifactor_grype_db_built_timestamp_seconds ` + unix(t, built),
		`artifactor_grype_db_update_failures_total 1`,
		// standard Go runtime/process collectors
		`go_goroutines `,
		`process_cpu_seconds_total `,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing self-health series %q in:\n%s", want, body)
		}
	}

	// while a scan runs the in-progress gauge reads 1
	if !store.TryStartScan(func() {}) {
		t.Fatal("second TryStartScan rejected")
	}
	if body := render(t, store, true); !strings.Contains(body, `artifactor_scan_in_progress 1`) {
		t.Errorf("scan_in_progress not 1 while scanning:\n%s", body)
	}
	store.FinishScan("success")
}

func TestSplitController(t *testing.T) {
	tests := []struct {
		in     string
		kind   string
		object string
	}{
		{"deployment/api", "deployment", "api"},
		{"pod/nginx-abc123", "pod", "nginx-abc123"},
		{"", "", ""},
		{"no-slash", "", ""},
	}
	for _, tt := range tests {
		kind, object := splitController(tt.in)
		if kind != tt.kind || object != tt.object {
			t.Errorf("splitController(%q) = (%q, %q), want (%q, %q)", tt.in, kind, object, tt.kind, tt.object)
		}
	}
}

func TestNotFound(t *testing.T) {
	h := New(scanner.NewStore(), true, "test")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest("GET", "/", nil))
	if rr.Code != 404 {
		t.Errorf("GET / = %d, want 404", rr.Code)
	}
}

// TestRenderEmptyStore checks that an empty store still renders the
// self-health families (empty per-image families are absent, as in any
// Prometheus exposition; the runs counter has no series before the first
// scan finishes).
func TestRenderEmptyStore(t *testing.T) {
	body := render(t, scanner.NewStore(), true)
	if strings.Contains(body, "artifactor_image_status{") {
		t.Errorf("empty store should have no image samples, got:\n%s", body)
	}
	for _, want := range []string{
		`artifactor_scan_in_progress 0`,
		`artifactor_build_info{goversion="`,
		`# TYPE artifactor_scan_duration_seconds histogram`,
		`artifactor_grype_db_update_failures_total 0`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("empty store missing %q in:\n%s", want, body)
		}
	}
	if strings.Contains(body, "artifactor_scan_runs_total{") {
		t.Errorf("empty store must not have scan run series, got:\n%s", body)
	}
}
