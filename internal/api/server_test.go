package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/getupcloud/artifactor/internal/clusters"
	"github.com/getupcloud/artifactor/internal/k8s"
	"github.com/getupcloud/artifactor/internal/scanner"
	"github.com/getupcloud/artifactor/internal/vex"
)

func testServer(t *testing.T) (*Server, *scanner.Store) {
	t.Helper()
	store := scanner.NewStore()
	store.SetImages([]string{"busybox:1.36", "ghcr.io/org/app:v1", "nginx:1.25"})

	now := time.Now().UTC()
	store.Put(scanner.Result{
		Image: "nginx:1.25", Status: scanner.StatusScanned, ScannedAt: &now, Distro: "debian 12",
		Instances: []k8s.Instance{
			{Namespace: "web", Controller: "deployment/nginx"},
			{Namespace: "ingress", Controller: "daemonset/edge-nginx"},
		},
		Artifacts: []scanner.Artifact{
			{Name: "libssl3", Version: "3.0.11", Type: "deb"},
			{Name: "nginx", Version: "1.25.3", Type: "deb"},
		},
		Cves: []scanner.CVE{
			{ID: "CVE-2024-0001", Severity: "critical", PackageName: "libssl3", PackageVersion: "3.0.11", PackageType: "deb", FixedIn: []string{"3.0.13"}, Description: "openssl bug",
				PURL: "pkg:deb/debian/libssl3@3.0.11?arch=amd64",
				Locations: []scanner.CVEArtifactLocation{
					{Path: "/usr/lib/x86_64-linux-gnu/libssl.so.3", Kind: "package"},
					{Path: "/usr/lib/x86_64-linux-gnu/libcrypto.so.3", Kind: "package"},
				},
				KEV: true, EPSS: 0.9, EPSSPercentile: 0.95,
				Cvss: []scanner.CvssEntry{
					{Source: "nvd@nist.gov", Version: "3.1", Vector: "CVSS:3.1/AV:N/AC:L", BaseScore: 9.8},
				},
				SeveritySource: &scanner.SeveritySource{Namespace: "nvd:cpe", FromCVSS: true}},
			{ID: "CVE-2024-0002", Severity: "medium", PackageName: "nginx", PackageVersion: "1.25.3", PackageType: "deb",
				EPSS: 0.1},
		},
		SBOM: []byte(`{"artifacts":[{"name":"nginx"}]}`),
	})
	store.Put(scanner.Result{
		Image: "ghcr.io/org/app:v1", Status: scanner.StatusError, Error: "registry unreachable",
	})
	store.Put(scanner.Result{
		Image: "busybox:1.36", Status: scanner.StatusScanned, ScannedAt: &now,
		Instances: []k8s.Instance{{Namespace: "default", Controller: "statefulset/busybox"}},
		Artifacts: []scanner.Artifact{{Name: "busybox", Version: "1.36.1", Type: "apk"}},
		Cves: []scanner.CVE{
			{ID: "CVE-2023-9999", Severity: "high", PackageName: "busybox", PackageVersion: "1.36.1", PackageType: "apk",
				EPSS: 0.4},
			// same CVE also present in nginx:1.25 to exercise the image list
			{ID: "CVE-2024-0002", Severity: "medium", PackageName: "busybox", PackageVersion: "1.36.1", PackageType: "apk"},
		},
	})

	namesJSON, err := os.ReadFile("../../web/names.json")
	if err != nil {
		t.Fatalf("read web/names.json: %v", err)
	}
	srv := New(Options{
		Store:     store,
		SPA:       []byte("<!-- EXPORT_DATA -->"),
		NamesJSON: namesJSON,
		Mode:      "test",
		DB:        func() scanner.DBStatus { return scanner.DBStatus{Dir: "/tmp/db", SchemaVersion: "6.1.10"} },
	})
	return srv, store
}

func getJSON(t *testing.T, h http.Handler, path string) []map[string]any {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s -> %d: %s", path, rec.Code, rec.Body.String())
	}
	var out []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("GET %s: bad JSON: %v (%s)", path, err, rec.Body.String())
	}
	return out
}

func getJSONStrings(t *testing.T, h http.Handler, path string) []string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s -> %d: %s", path, rec.Code, rec.Body.String())
	}
	var out []string
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("GET %s: bad JSON: %v (%s)", path, err, rec.Body.String())
	}
	return out
}

func TestImagesSummary(t *testing.T) {
	srv, _ := testServer(t)
	images := getJSON(t, srv.Handler(), "/api/images")
	if len(images) != 3 {
		t.Fatalf("got %d images, want 3", len(images))
	}
	if images[0]["image"] != "busybox:1.36" { // sorted
		t.Errorf("first image = %v, want busybox:1.36", images[0]["image"])
	}
}

// TestImagesUnevaluatedPackages checks that the Go main modules skipped by
// the golang matcher surface in /api/images as unevaluatedPackages.
func TestImagesUnevaluatedPackages(t *testing.T) {
	store := scanner.NewStore()
	store.SetImages([]string{"ghcr.io/org/app:v1"})
	store.Put(scanner.Result{
		Image: "ghcr.io/org/app:v1", Status: scanner.StatusScanned,
		Severities: map[string]int{},
		Unevaluated: []scanner.UnevaluatedPackage{
			{Name: "github.com/coredns/coredns", Version: "v0.0.0-20260710050435-424d125775cd", Reason: "main module with pseudo-version"},
		},
	})
	srv := New(Options{Store: store, SPA: []byte("<!-- EXPORT_DATA -->"), Mode: "test"})

	images := getJSON(t, srv.Handler(), "/api/images")
	if len(images) != 1 {
		t.Fatalf("got %d images, want 1", len(images))
	}
	uneval, ok := images[0]["unevaluatedPackages"].([]any)
	if !ok || len(uneval) != 1 {
		t.Fatalf("unevaluatedPackages = %v, want 1 entry", images[0]["unevaluatedPackages"])
	}
	entry := uneval[0].(map[string]any)
	if entry["name"] != "github.com/coredns/coredns" || entry["reason"] != "main module with pseudo-version" {
		t.Errorf("unevaluatedPackages[0] = %v", entry)
	}
}

func TestCVEArtifactFilter(t *testing.T) {
	srv, _ := testServer(t)
	// filter by artifact (syft package) name: only libssl3 matches "ssl"
	rows := getJSON(t, srv.Handler(), "/api/cves?artifact=ssl")
	if len(rows) != 1 || rows[0]["id"] != "CVE-2024-0001" {
		t.Fatalf("artifact=ssl rows = %v", rows)
	}
	// case-insensitive
	rows = getJSON(t, srv.Handler(), "/api/cves?artifact=NGINX")
	if len(rows) != 1 || rows[0]["id"] != "CVE-2024-0002" {
		t.Fatalf("artifact=NGINX rows = %v", rows)
	}
}

func TestCVESeverityExclude(t *testing.T) {
	srv, _ := testServer(t)
	// chips start all "on": excluding critical removes only critical rows
	rows := getJSON(t, srv.Handler(), "/api/cves?exclude=critical")
	if len(rows) != 3 { // 4 total minus CVE-2024-0001
		t.Fatalf("exclude=critical rows = %d, want 3", len(rows))
	}
	for _, r := range rows {
		if r["severity"] == "critical" {
			t.Errorf("critical row leaked: %v", r)
		}
	}
	// excluding several severities drops all matching rows
	rows = getJSON(t, srv.Handler(), "/api/cves?exclude=critical,high,medium")
	if len(rows) != 0 {
		t.Fatalf("exclude=critical,high,medium rows = %d, want 0", len(rows))
	}
	// include list still works alongside
	rows = getJSON(t, srv.Handler(), "/api/cves?severity=medium&exclude=medium")
	if len(rows) != 0 {
		t.Fatalf("severity=medium&exclude=medium rows = %d, want 0", len(rows))
	}
}

func TestCVESeverityAndImageFilter(t *testing.T) {
	srv, _ := testServer(t)
	rows := getJSON(t, srv.Handler(), "/api/cves?severity=critical,high")
	if len(rows) != 2 {
		t.Fatalf("severity filter rows = %v", rows)
	}
	// severity ordering: critical before high
	if rows[0]["severity"] != "critical" {
		t.Errorf("first row severity = %v, want critical", rows[0]["severity"])
	}
	rows = getJSON(t, srv.Handler(), "/api/cves?image=nginx:1.25")
	if len(rows) != 2 {
		t.Fatalf("image filter rows = %v", rows)
	}
	for _, r := range rows {
		if r["image"] != "nginx:1.25" {
			t.Errorf("row image = %v", r["image"])
		}
	}
	// error-status images contribute no CVEs
	rows = getJSON(t, srv.Handler(), "/api/cves?image=ghcr.io/org/app:v1")
	if len(rows) != 0 {
		t.Fatalf("error image rows = %v", rows)
	}
}

func TestCVEFixedFilter(t *testing.T) {
	srv, _ := testServer(t)
	// fixture: only CVE-2024-0001 (libssl3) has FixedIn set
	rows := getJSON(t, srv.Handler(), "/api/cves?fixed=1")
	if len(rows) != 1 || rows[0]["id"] != "CVE-2024-0001" {
		t.Fatalf("fixed=1 rows = %v, want only CVE-2024-0001", rows)
	}
	for _, r := range rows {
		if len(r["fixedIn"].([]any)) == 0 {
			t.Errorf("row without fix leaked: %v", r)
		}
	}
	// without the flag all 4 rows come back
	if rows := getJSON(t, srv.Handler(), "/api/cves"); len(rows) != 4 {
		t.Fatalf("unfiltered rows = %d, want 4", len(rows))
	}
}

// TestCVEsCvssAndSeveritySource checks that the CVSS entries and the
// severity source of a CVE surface in the API JSON (issue #41).
func TestCVEsCvssAndSeveritySource(t *testing.T) {
	srv, _ := testServer(t)
	rows := getJSON(t, srv.Handler(), "/api/cves")
	for _, r := range rows {
		if r["id"] != "CVE-2024-0001" {
			continue
		}
		cvss, ok := r["cvss"].([]any)
		if !ok || len(cvss) != 1 {
			t.Fatalf("cvss = %v, want one entry", r["cvss"])
		}
		entry := cvss[0].(map[string]any)
		if entry["source"] != "nvd@nist.gov" || entry["version"] != "3.1" || entry["baseScore"] != 9.8 {
			t.Errorf("cvss entry = %v", entry)
		}
		src, ok := r["severitySource"].(map[string]any)
		if !ok {
			t.Fatalf("severitySource = %v", r["severitySource"])
		}
		if src["namespace"] != "nvd:cpe" || src["fromCvss"] != true {
			t.Errorf("severitySource = %v, want nvd:cpe fromCvss", src)
		}
		return
	}
	t.Error("CVE-2024-0001 missing from /api/cves")
}

func TestCVEExcludeVexFilter(t *testing.T) {
	store := scanner.NewStore()
	store.SetImages([]string{"app:v1"})
	store.Put(scanner.Result{
		Image: "app:v1", Status: scanner.StatusScanned,
		Cves: []scanner.CVE{
			{ID: "CVE-2026-0001", Severity: "critical", VexStatus: "not_affected", VexFile: "vex/app.vex.json"},
			{ID: "CVE-2026-0002", Severity: "high"},
		},
	})
	srv := New(Options{Store: store, SPA: []byte("<!-- EXPORT_DATA -->")})

	// without the filter the VEX-ignored CVE is still listed, with its fields
	rows := getJSON(t, srv.Handler(), "/api/cves")
	if len(rows) != 2 {
		t.Fatalf("rows = %v, want 2", rows)
	}
	var vexed map[string]any
	for _, r := range rows {
		if r["id"] == "CVE-2026-0001" {
			vexed = r
		}
	}
	if vexed == nil {
		t.Fatal("vex-marked CVE missing from /api/cves")
	}
	if vexed["vexStatus"] != "not_affected" || vexed["vexFile"] != "vex/app.vex.json" {
		t.Errorf("vex fields = %v/%v, want not_affected + vex/app.vex.json", vexed["vexStatus"], vexed["vexFile"])
	}

	// exclude-vex=1 drops the VEX-ignored CVE (server-side, CSV included)
	rows = getJSON(t, srv.Handler(), "/api/cves?exclude-vex=1")
	if len(rows) != 1 || rows[0]["id"] != "CVE-2026-0002" {
		t.Fatalf("exclude-vex=1 rows = %v, want only CVE-2026-0002", rows)
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/cves.csv?exclude-vex=1", nil))
	if strings.Contains(rec.Body.String(), "CVE-2026-0001") {
		t.Errorf("csv with exclude-vex=1 still contains the vex-ignored CVE:\n%s", rec.Body.String())
	}
}

func TestCVEKevEpssFilters(t *testing.T) {
	srv, _ := testServer(t)
	h := srv.Handler()

	// kev=1 keeps only the CVE flagged in CISA's KEV catalog
	rows := getJSON(t, h, "/api/cves?kev=1")
	if len(rows) != 1 || rows[0]["id"] != "CVE-2024-0001" {
		t.Fatalf("kev=1 rows = %v, want only CVE-2024-0001", rows)
	}
	if rows[0]["kev"] != true {
		t.Errorf("kev field = %v, want true", rows[0]["kev"])
	}

	// epssMin keeps rows whose EPSS is at least the threshold (0 = unknown
	// is excluded by any positive threshold)
	rows = getJSON(t, h, "/api/cves?epssMin=0.5")
	if len(rows) != 1 || rows[0]["id"] != "CVE-2024-0001" {
		t.Fatalf("epssMin=0.5 rows = %v, want only CVE-2024-0001", rows)
	}
	if rows[0]["epss"] != 0.9 {
		t.Errorf("epss field = %v, want 0.9", rows[0]["epss"])
	}
	rows = getJSON(t, h, "/api/cves?epssMin=0.05")
	if len(rows) != 3 {
		t.Fatalf("epssMin=0.05 rows = %d, want 3 (drops the unknown-EPSS row)", len(rows))
	}

	// combined: kev + epssMin
	rows = getJSON(t, h, "/api/cves?kev=1&epssMin=0.5")
	if len(rows) != 1 || rows[0]["id"] != "CVE-2024-0001" {
		t.Fatalf("kev=1&epssMin=0.5 rows = %v", rows)
	}

	// invalid epssMin is rejected with 400
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/cves?epssMin=abc", nil))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("epssMin=abc status = %d, want 400", rec.Code)
	}
}

func TestCVEsPageEpssSort(t *testing.T) {
	srv, _ := testServer(t)
	h := srv.Handler()
	page := func(path string) map[string]any {
		t.Helper()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s -> %d: %s", path, rec.Code, rec.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("GET %s: bad JSON: %v", path, err)
		}
		return out
	}

	// desc: highest EPSS first (CVE-2024-0001 = 0.9)
	resp := page("/api/cves-page?sort=epss&dir=desc")
	rows := resp["rows"].([]any)
	if len(rows) == 0 || rows[0].(map[string]any)["id"] != "CVE-2024-0001" {
		t.Fatalf("sort=epss desc rows = %v", rows)
	}
	// asc: lowest first (busybox CVE-2024-0002 = 0)
	resp = page("/api/cves-page?sort=epss&dir=asc")
	rows = resp["rows"].([]any)
	if len(rows) == 0 || rows[0].(map[string]any)["id"] != "CVE-2024-0002" {
		t.Fatalf("sort=epss asc rows = %v", rows)
	}

	// the CSV honors the filters and carries the KEV/EPSS columns
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/cves.csv?kev=1", nil))
	body := rec.Body.String()
	if !strings.Contains(body, ",KEV,EPSS") {
		t.Errorf("csv header missing KEV/EPSS columns:\n%s", body)
	}
	if !strings.Contains(body, "true,0.900") {
		t.Errorf("csv missing the KEV row values:\n%s", body)
	}
	if strings.Contains(body, "CVE-2024-0002") {
		t.Errorf("csv with kev=1 contains a non-KEV row:\n%s", body)
	}
}

func TestCVEsPageCvssSort(t *testing.T) {
	srv, _ := testServer(t)
	h := srv.Handler()
	page := func(path string) map[string]any {
		t.Helper()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s -> %d: %s", path, rec.Code, rec.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("GET %s: bad JSON: %v", path, err)
		}
		return out
	}

	// desc: highest CVSS base score first (CVE-2024-0001 = 9.8)
	resp := page("/api/cves-page?sort=cvss&dir=desc")
	rows := resp["rows"].([]any)
	if len(rows) == 0 || rows[0].(map[string]any)["id"] != "CVE-2024-0001" {
		t.Fatalf("sort=cvss desc rows = %v", rows)
	}
	// asc: the CVSS-less rows (score 0) come first, ordered by the default
	// severity/package/id tie-break (CVE-2023-9999 is high)
	resp = page("/api/cves-page?sort=cvss&dir=asc")
	rows = resp["rows"].([]any)
	if len(rows) == 0 || rows[0].(map[string]any)["id"] != "CVE-2023-9999" {
		t.Fatalf("sort=cvss asc rows = %v", rows)
	}
}

func TestCVEsPageEndpoint(t *testing.T) {
	srv, _ := testServer(t)
	h := srv.Handler()

	pageResp := func(path string) map[string]any {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s -> %d: %s", path, rec.Code, rec.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("GET %s: bad JSON: %v", path, err)
		}
		return out
	}

	// default page/pageSize: everything on one page
	out := pageResp("/api/cves-page")
	if out["total"] != float64(4) || out["page"] != float64(1) || out["pageSize"] != float64(100) {
		t.Fatalf("default page = %v", out)
	}

	// paging: 2 pages of 2, deterministic order (severity, package, id)
	out = pageResp("/api/cves-page?page=1&pageSize=2")
	rows := out["rows"].([]any)
	if len(rows) != 2 || out["total"] != float64(4) || out["page"] != float64(1) {
		t.Fatalf("page 1 = %v", out)
	}
	first := rows[0].(map[string]any)
	if first["id"] != "CVE-2024-0001" || first["severity"] != "critical" {
		t.Errorf("first row = %v/%v, want CVE-2024-0001/critical", first["id"], first["severity"])
	}
	out = pageResp("/api/cves-page?page=2&pageSize=2")
	rows = out["rows"].([]any)
	if len(rows) != 2 || out["page"] != float64(2) {
		t.Fatalf("page 2 = %v", out)
	}
	last := rows[0].(map[string]any)
	if last["id"] != "CVE-2024-0002" || last["package"] != "busybox" {
		t.Errorf("last page first row = %v/%v, want CVE-2024-0002/busybox", last["id"], last["package"])
	}

	// page beyond the end clamps to the last page
	out = pageResp("/api/cves-page?page=999&pageSize=3")
	if out["page"] != float64(2) || len(out["rows"].([]any)) != 1 {
		t.Fatalf("clamped page = %v", out)
	}

	// filters combine with pagination
	out = pageResp("/api/cves-page?severity=critical&pageSize=1")
	if out["total"] != float64(1) {
		t.Fatalf("severity filter total = %v, want 1", out["total"])
	}

	// pageSize is capped at 500
	out = pageResp("/api/cves-page?pageSize=5000")
	if out["pageSize"] != float64(500) {
		t.Fatalf("capped pageSize = %v, want 500", out["pageSize"])
	}

	// invalid page/pageSize -> 400
	for _, path := range []string{"/api/cves-page?page=0", "/api/cves-page?page=abc", "/api/cves-page?pageSize=0", "/api/cves-page?pageSize=x"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("GET %s -> %d, want 400", path, rec.Code)
		}
	}

	// the order is stable across calls
	a := pageResp("/api/cves-page?pageSize=10")
	b := pageResp("/api/cves-page?pageSize=10")
	if !reflect.DeepEqual(a["rows"], b["rows"]) {
		t.Error("row order is not stable across calls")
	}

	// explicit sort: asc/desc on the CVE id column
	out = pageResp("/api/cves-page?sort=cve&dir=asc&pageSize=10")
	rows = out["rows"].([]any)
	if rows[0].(map[string]any)["id"] != "CVE-2023-9999" {
		t.Errorf("sort=cve asc first row = %v, want CVE-2023-9999", rows[0])
	}
	out = pageResp("/api/cves-page?sort=cve&dir=desc&pageSize=10")
	rows = out["rows"].([]any)
	if rows[0].(map[string]any)["id"] != "CVE-2024-0002" {
		t.Errorf("sort=cve desc first row = %v, want CVE-2024-0002", rows[0])
	}

	// severity desc: least severe first (medium in the fixture)
	out = pageResp("/api/cves-page?sort=severity&dir=desc&pageSize=10")
	rows = out["rows"].([]any)
	if rows[0].(map[string]any)["severity"] != "medium" {
		t.Errorf("sort=severity desc first row = %v, want medium", rows[0])
	}

	// invalid sort/dir -> 400
	for _, path := range []string{"/api/cves-page?sort=banana", "/api/cves-page?sort=cve&dir=up"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("GET %s -> %d, want 400", path, rec.Code)
		}
	}
}

func TestNamespaceEndpointAndFilter(t *testing.T) {
	srv, _ := testServer(t)
	names := getJSONStrings(t, srv.Handler(), "/api/namespaces")
	want := []string{"default", "ingress", "web"}
	if len(names) != 3 || names[0] != want[0] || names[1] != want[1] || names[2] != want[2] {
		t.Fatalf("namespaces = %v, want %v", names, want)
	}

	// web: CVE-2024-0001 (nginx web+ingress) and CVE-2024-0002 (nginx web + busybox default)
	if rows := getJSON(t, srv.Handler(), "/api/cves?namespace=web"); len(rows) != 2 {
		t.Fatalf("namespace=web rows = %d, want 2", len(rows))
	}
	// default: the two busybox CVEs (busybox runs in default; nginx does not)
	rows := getJSON(t, srv.Handler(), "/api/cves?namespace=default")
	if len(rows) != 2 {
		t.Fatalf("namespace=default rows = %d, want 2", len(rows))
	}
	for _, r := range rows {
		if r["image"] != "busybox:1.36" {
			t.Errorf("unexpected row for namespace=default: %v", r)
		}
	}
	// unknown namespace: nothing
	if rows := getJSON(t, srv.Handler(), "/api/cves?namespace=nope"); len(rows) != 0 {
		t.Fatalf("namespace=nope rows = %d, want 0", len(rows))
	}
}

func TestFetchNamedVulns(t *testing.T) {
	srv, _ := testServer(t)

	// failure at startup: the embedded copy stays in place
	srv.opts.NamesURL = "http://127.0.0.1:1/nope"
	if err := srv.FetchNamedVulns(context.Background()); err == nil {
		t.Fatal("expected fetch error for unreachable URL")
	}
	groups := getJSON(t, srv.Handler(), "/api/named-vulns")
	if len(groups) != 6 || groups[0]["name"] != "PHP2Shell" {
		t.Fatalf("groups after failed fetch = %v", groups)
	}

	// success: the fetched list replaces the embedded one
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[{"name":"NewShell","cves":["CVE-1"]}]`))
	}))
	defer remote.Close()
	srv.opts.NamesURL = remote.URL
	if err := srv.FetchNamedVulns(context.Background()); err != nil {
		t.Fatalf("fetch: %v", err)
	}
	groups = getJSON(t, srv.Handler(), "/api/named-vulns")
	if len(groups) != 1 || groups[0]["name"] != "NewShell" {
		t.Fatalf("groups after fetch = %v", groups)
	}

	// failure after a successful fetch: the last known-good list stays
	srv.opts.NamesURL = "http://127.0.0.1:1/nope"
	if err := srv.FetchNamedVulns(context.Background()); err == nil {
		t.Fatal("expected fetch error for unreachable URL")
	}
	groups = getJSON(t, srv.Handler(), "/api/named-vulns")
	if len(groups) != 1 || groups[0]["name"] != "NewShell" {
		t.Fatalf("groups after later failed fetch = %v", groups)
	}

	// TLS with a self-signed cert: fails by default, works with --insecure
	tlsRemote := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[{"name":"TLSShell","cves":["CVE-2"]}]`))
	}))
	defer tlsRemote.Close()
	srv.opts.Insecure = false
	srv.opts.NamesURL = tlsRemote.URL
	if err := srv.FetchNamedVulns(context.Background()); err == nil {
		t.Fatal("expected TLS verification error without --insecure")
	}
	srv.opts.Insecure = true
	if err := srv.FetchNamedVulns(context.Background()); err != nil {
		t.Fatalf("fetch over TLS with --insecure: %v", err)
	}
	groups = getJSON(t, srv.Handler(), "/api/named-vulns")
	if len(groups) != 1 || groups[0]["name"] != "TLSShell" {
		t.Fatalf("groups after TLS fetch = %v", groups)
	}
	srv.opts.Insecure = false
}

func TestNamedVulnsEndpoint(t *testing.T) {
	srv, _ := testServer(t)
	groups := getJSON(t, srv.Handler(), "/api/named-vulns")
	if len(groups) != 6 {
		t.Fatalf("named vulns = %d entries, want 6", len(groups))
	}
	if groups[0]["name"] != "PHP2Shell" {
		t.Errorf("first group = %v", groups[0])
	}
	php := groups[0]["cves"].([]any)
	if len(php) != 4 {
		t.Errorf("php2shell cves = %v, want 4", php)
	}
	nginx := groups[3]["cves"].([]any)
	if groups[3]["name"] != "Nginx2root" || len(nginx) != 5 {
		t.Errorf("nginx2root group = %v", groups[3])
	}
	if groups[4]["name"] != "Java4Shell" {
		t.Errorf("java4shell group = %v", groups[4])
	}
	if groups[5]["name"] != "Log4Shell" {
		t.Errorf("last group = %v", groups[5])
	}
}

func TestCVEMultipleIDFilter(t *testing.T) {
	srv, _ := testServer(t)
	// two IDs separated by spaces (URL-encoded as +): OR semantics
	rows := getJSON(t, srv.Handler(), "/api/cves?id=CVE-2024-0001+CVE-2023-9999")
	if len(rows) != 2 {
		t.Fatalf("multi-id rows = %d, want 2", len(rows))
	}
	seen := map[string]bool{}
	for _, r := range rows {
		seen[r["id"].(string)] = true
	}
	if !seen["CVE-2024-0001"] || !seen["CVE-2023-9999"] {
		t.Fatalf("multi-id rows = %v", rows)
	}
	// substring matching still works per token
	rows = getJSON(t, srv.Handler(), "/api/cves?id=CVE-2024-0001+CVE-2024-9999")
	if len(rows) != 1 || rows[0]["id"] != "CVE-2024-0001" {
		t.Fatalf("partial-token rows = %v", rows)
	}
	// whitespace-only input behaves like no filter
	if rows := getJSON(t, srv.Handler(), "/api/cves?id=+++"); len(rows) != 4 {
		t.Fatalf("blank id rows = %d, want 4", len(rows))
	}
}

func TestCVEImagesList(t *testing.T) {
	srv, _ := testServer(t)
	rows := getJSON(t, srv.Handler(), "/api/cves")
	byID := map[string]map[string]any{}
	for _, r := range rows {
		byID[r["id"].(string)] = r
	}
	// CVE-2024-0002 lives in both nginx and busybox; nginx has 2 instances
	imgs, _ := byID["CVE-2024-0002"]["images"].([]any)
	if len(imgs) != 3 {
		t.Fatalf("CVE-2024-0002 images = %v, want 3 entries (2 nginx instances + busybox)", imgs)
	}
	found := map[string]bool{}
	for _, img := range imgs {
		entry := img.(map[string]any)
		found[entry["image"].(string)] = true
		if entry["image"] == "busybox:1.36" {
			if entry["namespace"] != "default" || entry["controller"] != "statefulset/busybox" {
				t.Errorf("busybox entry = %v", entry)
			}
		}
		if entry["image"] == "nginx:1.25" && entry["namespace"] == "web" {
			if entry["controller"] != "deployment/nginx" {
				t.Errorf("nginx web entry = %v", entry)
			}
		}
	}
	if !found["nginx:1.25"] || !found["busybox:1.36"] {
		t.Fatalf("images = %v", imgs)
	}
	// CVE-2024-0001 only in nginx (2 instances)
	imgs, _ = byID["CVE-2024-0001"]["images"].([]any)
	if len(imgs) != 2 {
		t.Fatalf("CVE-2024-0001 images = %v", imgs)
	}
}

func TestArtifactsEndpoint(t *testing.T) {
	srv, _ := testServer(t)
	names := getJSONStrings(t, srv.Handler(), "/api/artifacts")
	if len(names) != 3 { // libssl3, nginx, busybox
		t.Fatalf("artifact names = %v", names)
	}
	names = getJSONStrings(t, srv.Handler(), "/api/artifacts?image=busybox:1.36")
	if len(names) != 1 || names[0] != "busybox" {
		t.Fatalf("per-image artifacts = %v", names)
	}
	names = getJSONStrings(t, srv.Handler(), "/api/artifacts?q=ssl")
	if len(names) != 1 || names[0] != "libssl3" {
		t.Fatalf("q=ssl artifacts = %v", names)
	}
}

func TestCVEsCSV(t *testing.T) {
	srv, _ := testServer(t)
	req := httptest.NewRequest(http.MethodGet, "/api/cves.csv", nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("csv -> %d: %s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/csv") {
		t.Errorf("content type = %q", ct)
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, "attachment") {
		t.Errorf("content disposition = %q", cd)
	}
	lines := strings.Split(strings.TrimSpace(rec.Body.String()), "\n")
	if len(lines) != 5 { // header + 4 CVE rows
		t.Fatalf("csv lines = %d, want 5:\n%s", len(lines), rec.Body.String())
	}
	if !strings.Contains(lines[0], "CVE") || !strings.Contains(lines[0], "Fixed In") {
		t.Errorf("header = %q", lines[0])
	}
	if !strings.Contains(lines[0], "PURL") || !strings.Contains(lines[0], "Location") {
		t.Errorf("header = %q", lines[0])
	}
	if !strings.Contains(lines[0], "CVSS") || !strings.Contains(lines[0], "Severity Source") || !strings.Contains(lines[0], "Severity From CVSS") {
		t.Errorf("header missing CVSS/severity source columns = %q", lines[0])
	}
	found := false
	for _, l := range lines[1:] {
		if strings.Contains(l, "CVE-2024-0001") {
			found = true
			if !strings.Contains(l, "3.0.13") || !strings.Contains(l, "critical") {
				t.Errorf("row = %q", l)
			}
			if !strings.Contains(l, "pkg:deb/debian/libssl3") || !strings.Contains(l, "libssl.so.3") {
				t.Errorf("row = %q", l)
			}
			if !strings.Contains(l, "nvd@nist.gov v3.1 CVSS:3.1/AV:N/AC:L=9.8") {
				t.Errorf("row missing CVSS cell = %q", l)
			}
			if !strings.Contains(l, "nvd:cpe") || !strings.Contains(l, "true") {
				t.Errorf("row missing severity source cells = %q", l)
			}
		}
	}
	if !found {
		t.Error("CVE-2024-0001 missing from CSV")
	}

	// filters apply: only nginx rows
	req = httptest.NewRequest(http.MethodGet, "/api/cves.csv?image=nginx:1.25", nil)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	lines = strings.Split(strings.TrimSpace(rec.Body.String()), "\n")
	if len(lines) != 3 { // header + 2 rows
		t.Fatalf("filtered csv lines = %d, want 3", len(lines))
	}
	for _, l := range lines[1:] {
		if !strings.Contains(l, "nginx:1.25") {
			t.Errorf("filtered row = %q", l)
		}
	}
}

func TestExportCVEsCSVFile(t *testing.T) {
	srv, _ := testServer(t)
	path := filepath.Join(t.TempDir(), "scan.csv")
	if err := srv.ExportCVEsCSV(path); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 5 {
		t.Fatalf("exported csv lines = %d, want 5", len(lines))
	}
}

func TestExportEndpoint(t *testing.T) {
	srv, _ := testServer(t)
	req := httptest.NewRequest(http.MethodGet, "/api/export", nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("export -> %d: %s", rec.Code, rec.Body.String())
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, "attachment") {
		t.Errorf("Content-Disposition = %q", cd)
	}
	body := rec.Body.String()
	if strings.Contains(body, "<!-- EXPORT_DATA -->") {
		t.Error("export marker was not replaced")
	}
	const prefix = `<script id="__artifactor_data" type="application/json">`
	i := strings.Index(body, prefix)
	if i < 0 {
		t.Fatal("exported HTML missing embedded snapshot script")
	}
	j := strings.Index(body[i:], "</script>")
	if j < 0 {
		t.Fatal("snapshot script not closed")
	}
	var snap struct {
		GeneratedAt string           `json:"generatedAt"`
		Images      []map[string]any `json:"images"`
		Cves        []map[string]any `json:"cves"`
		Namespaces  []string         `json:"namespaces"`
		NamedVulns  []map[string]any `json:"namedVulns"`
	}
	if err := json.Unmarshal([]byte(body[i+len(prefix):i+j]), &snap); err != nil {
		t.Fatalf("snapshot JSON invalid: %v", err)
	}
	if len(snap.Images) != 3 {
		t.Errorf("snapshot images = %d, want 3", len(snap.Images))
	}
	if len(snap.Cves) != 4 { // 2 in nginx + 2 in busybox
		t.Errorf("snapshot cves = %d, want 4", len(snap.Cves))
	}
	if len(snap.Namespaces) != 3 {
		t.Errorf("snapshot namespaces = %v, want 3", snap.Namespaces)
	}
	if len(snap.NamedVulns) != 6 {
		t.Errorf("snapshot namedVulns = %v, want 6", snap.NamedVulns)
	}
	if snap.GeneratedAt == "" {
		t.Error("snapshot missing generatedAt")
	}
}

func TestExportSBOMsAndGrype(t *testing.T) {
	srv, _ := testServer(t)

	dir := t.TempDir()
	n, err := srv.ExportSBOMs(dir)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 { // only nginx carries SBOM bytes in the fixture
		t.Fatalf("sbom files = %d, want 1", n)
	}
	data, err := os.ReadFile(filepath.Join(dir, "nginx_1.25.sbom.json"))
	if err != nil {
		t.Fatalf("read sbom file: %v (dir contents: %v)", err, mustGlob(t, dir))
	}
	if !json.Valid(data) {
		t.Fatalf("sbom content is not valid JSON: %s", data)
	}
	want := "{\n  \"artifacts\": [\n    {\n      \"name\": \"nginx\"\n    }\n  ]\n}"
	if string(data) != want {
		t.Errorf("sbom content = %q, want %q", data, want)
	}

	gdir := t.TempDir()
	n, err = srv.ExportGrype(gdir)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 { // nginx + busybox are scanned
		t.Fatalf("grype files = %d, want 2", n)
	}
	data, err = os.ReadFile(filepath.Join(gdir, "nginx_1.25.grype.json"))
	if err != nil {
		t.Fatal(err)
	}
	var report struct {
		Matches []struct {
			Vulnerability struct {
				ID       string `json:"id"`
				Severity string `json:"severity"`
				Fix      struct {
					Versions []string `json:"versions"`
					State    string   `json:"state"`
				} `json:"fix"`
			} `json:"vulnerability"`
			Artifact struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"artifact"`
		} `json:"matches"`
		Distro struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"distro"`
		Source struct {
			Type   string `json:"type"`
			Target string `json:"target"`
		} `json:"source"`
	}
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatalf("grype report JSON: %v", err)
	}
	if len(report.Matches) != 2 {
		t.Fatalf("grype matches = %d, want 2", len(report.Matches))
	}
	first := report.Matches[0]
	if first.Vulnerability.ID != "CVE-2024-0001" || first.Vulnerability.Fix.State != "fixed" ||
		len(first.Vulnerability.Fix.Versions) != 1 || first.Vulnerability.Fix.Versions[0] != "3.0.13" {
		t.Errorf("first match = %+v", first)
	}
	if report.Source.Type != "image" || report.Source.Target != "nginx:1.25" {
		t.Errorf("source = %+v", report.Source)
	}
	if report.Distro.Name != "debian" {
		t.Errorf("distro = %+v", report.Distro)
	}
}

func TestExportSBOMsRejectsInvalidJSON(t *testing.T) {
	srv, store := testServer(t)
	now := time.Now().UTC()
	store.SetImages(append(store.Images(), "broken:1.0"))
	store.Put(scanner.Result{
		Image: "broken:1.0", Status: scanner.StatusScanned, ScannedAt: &now,
		SBOM: []byte(`{"artifacts":[{"name":`), // truncated, not valid JSON
	})

	dir := t.TempDir()
	_, err := srv.ExportSBOMs(dir)
	if err == nil {
		t.Fatal("ExportSBOMs succeeded with malformed SBOM, want error")
	}
	if _, statErr := os.Stat(filepath.Join(dir, "broken_1.0.sbom.json")); !os.IsNotExist(statErr) {
		t.Errorf("malformed SBOM file was written to disk (stat err = %v)", statErr)
	}
}

func mustGlob(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func TestExportAll(t *testing.T) {
	srv, _ := testServer(t)
	dir := t.TempDir()
	htmlPath, csvPath, sbomCount, grypeCount, err := srv.ExportAll(dir)
	if err != nil {
		t.Fatal(err)
	}
	if htmlPath != filepath.Join(dir, "scan.html") {
		t.Errorf("html path = %s", htmlPath)
	}
	if csvPath != filepath.Join(dir, "scan.csv") {
		t.Errorf("csv path = %s", csvPath)
	}
	if sbomCount != 1 || grypeCount != 2 {
		t.Errorf("counts = sbom %d grype %d, want 1/2", sbomCount, grypeCount)
	}
	for _, rel := range []string{"scan.html", "scan-data-0.js", "scan.csv", "sbom", "grype"} {
		if _, err := os.Stat(filepath.Join(dir, rel)); err != nil {
			t.Errorf("missing %s in export dir: %v", rel, err)
		}
	}
	htmlData, err := os.ReadFile(htmlPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(htmlData), `<script src="scan-data-0.js"></script>`) {
		t.Errorf("scan.html does not reference the data chunk: %s", htmlData)
	}
	if strings.Contains(string(htmlData), `id="__artifactor_data"`) {
		t.Error("scan.html embeds the snapshot inline, want external data chunks")
	}
	jsData, err := os.ReadFile(filepath.Join(dir, "scan-data-0.js"))
	if err != nil {
		t.Fatal(err)
	}
	const jsPrefix = "window.__artifactor_data_parts=window.__artifactor_data_parts||[];window.__artifactor_data_parts.push("
	if !strings.HasPrefix(string(jsData), jsPrefix) || !strings.HasSuffix(string(jsData), ");\n") {
		t.Fatalf("scan-data-0.js is not a parts.push assignment: %.80q", jsData)
	}
	jsonData := bytes.TrimSuffix(bytes.TrimPrefix(jsData, []byte(jsPrefix)), []byte(");\n"))
	if !json.Valid(jsonData) {
		t.Fatalf("scan-data-0.js payload is not valid JSON: %.80q", jsonData)
	}
	var snap struct {
		Images []map[string]any `json:"images"`
		Cves   []map[string]any `json:"cves"`
	}
	if err := json.Unmarshal(jsonData, &snap); err != nil {
		t.Fatalf("scan-data-0.js payload: %v", err)
	}
	if len(snap.Images) != 3 || len(snap.Cves) != 4 {
		t.Errorf("scan-data-0.js snapshot = %d images, %d cves; want 3/4", len(snap.Images), len(snap.Cves))
	}
	csvData, err := os.ReadFile(csvPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(csvData)), "\n")
	if len(lines) != 5 { // header + 4 rows
		t.Errorf("exported scan.csv lines = %d, want 5", len(lines))
	}
}

func TestExportDataFilesChunking(t *testing.T) {
	srv, _ := testServer(t)
	old := dataChunkSize
	dataChunkSize = 400 // force several chunks with the 4-row fixture
	defer func() { dataChunkSize = old }()

	files := srv.ExportDataFiles()
	if len(files) < 2 {
		t.Fatalf("chunk files = %d, want > 1 with a tiny chunk size", len(files))
	}

	// the exported HTML must reference every chunk
	html := string(srv.ExportHTMLExternal(len(files)))
	for _, f := range files {
		if !strings.Contains(html, fmt.Sprintf(`<script src="%s"></script>`, f.name)) {
			t.Errorf("exported HTML does not reference %s: %s", f.name, html)
		}
	}

	const jsPrefix = "window.__artifactor_data_parts=window.__artifactor_data_parts||[];window.__artifactor_data_parts.push("
	totalCves := 0
	baseSeen := false
	for i, f := range files {
		if f.name != fmt.Sprintf("scan-data-%d.js", i) {
			t.Errorf("chunk %d name = %q", i, f.name)
		}
		if !bytes.HasPrefix(f.data, []byte(jsPrefix)) || !bytes.HasSuffix(f.data, []byte(");\n")) {
			t.Fatalf("chunk %d wrapper wrong: %.80q", i, f.data)
		}
		payload := bytes.TrimSuffix(bytes.TrimPrefix(f.data, []byte(jsPrefix)), []byte(");\n"))
		if !json.Valid(payload) {
			t.Fatalf("chunk %d payload is not valid JSON: %.80q", i, payload)
		}
		var chunk struct {
			Images []map[string]any `json:"images"`
			Cves   []map[string]any `json:"cves"`
		}
		if err := json.Unmarshal(payload, &chunk); err != nil {
			t.Fatalf("chunk %d payload: %v", i, err)
		}
		totalCves += len(chunk.Cves)
		if len(chunk.Images) > 0 {
			baseSeen = true
			if i != 0 {
				t.Errorf("chunk %d carries base fields, want them only in chunk 0", i)
			}
		}
		// cves-only chunks must respect the size bound (chunk 0 may exceed
		// it when the base fields plus the first row already do)
		if i > 0 && len(payload) > dataChunkSize {
			t.Errorf("chunk %d payload = %d bytes, want <= %d", i, len(payload), dataChunkSize)
		}
	}
	if totalCves != 4 {
		t.Errorf("total cves across chunks = %d, want 4", totalCves)
	}
	if !baseSeen {
		t.Error("no chunk carries the base fields")
	}
}

// testKubeconfig is a minimal valid kubeconfig with two contexts, shared by
// the cluster endpoint tests.
const testKubeconfig = `apiVersion: v1
kind: Config
clusters:
- name: cluster-one
  cluster:
    server: https://127.0.0.1:6443
contexts:
- name: ctx-beta
  context:
    cluster: cluster-one
    user: user-one
- name: ctx-alpha
  context:
    cluster: cluster-one
    user: user-one
current-context: ctx-beta
users:
- name: user-one
  user:
    token: abc123
`

func doJSON(t *testing.T, h http.Handler, method, path string, body any) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	var reader *bytes.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		reader = bytes.NewReader(data)
	} else {
		reader = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, reader)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	out := map[string]any{}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("%s %s: bad JSON response: %v (%s)", method, path, err, rec.Body.String())
	}
	return rec, out
}

func TestClusterNamespaces(t *testing.T) {
	srv, store := testServer(t)
	mgr := clusters.New()
	if err := mgr.AddStartup("default", "kubeconfig", nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	srv.opts.Clusters = mgr
	srv.opts.Namespaces = []string{"a", "b"} // CLI --namespace a,b
	h := srv.Handler()

	// GET lists exactly the CLI namespaces (no cluster access needed)
	rec, out := doJSON(t, h, http.MethodGet, "/api/clusters/namespaces", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET namespaces -> %d: %s", rec.Code, rec.Body.String())
	}
	names, _ := out["namespaces"].([]any)
	if len(names) != 2 || names[0] != "a" || names[1] != "b" {
		t.Fatalf("namespaces = %v, want [a b]", names)
	}

	// POST selects a subset (deduped, order kept) and clears the store
	rec, _ = doJSON(t, h, http.MethodPost, "/api/clusters/namespace", map[string]any{"names": []string{"b", "a", "b"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("POST namespace -> %d: %s", rec.Code, rec.Body.String())
	}
	if got := mgr.SelectedNamespaces(); len(got) != 2 || got[0] != "b" || got[1] != "a" {
		t.Errorf("SelectedNamespaces = %v, want [b a]", got)
	}
	if len(store.Summaries()) != 0 {
		t.Error("namespace select did not clear the store")
	}

	// GET reflects the selection
	rec, out = doJSON(t, h, http.MethodGet, "/api/clusters/namespaces", nil)
	sel, _ := out["selected"].([]any)
	if len(sel) != 2 || sel[0] != "b" || sel[1] != "a" {
		t.Errorf("selected = %v", sel)
	}

	// a namespace outside the flag is rejected
	rec, _ = doJSON(t, h, http.MethodPost, "/api/clusters/namespace", map[string]any{"names": []string{"zzz"}})
	if rec.Code != http.StatusBadRequest {
		t.Errorf("out-of-flag namespace -> %d, want 400", rec.Code)
	}

	// empty selection = all namespaces
	rec, _ = doJSON(t, h, http.MethodPost, "/api/clusters/namespace", map[string]any{"names": []string{}})
	if rec.Code != http.StatusOK {
		t.Fatalf("POST empty namespace -> %d: %s", rec.Code, rec.Body.String())
	}
	if got := mgr.SelectedNamespaces(); len(got) != 0 {
		t.Errorf("SelectedNamespaces = %v, want empty", got)
	}

	// without the CLI list and without a cluster client, the listing is 503
	srv.opts.Namespaces = nil
	rec, _ = doJSON(t, h, http.MethodGet, "/api/clusters/namespaces", nil)
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("GET namespaces without client -> %d, want 503", rec.Code)
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/clusters/namespace", map[string]any{"names": []string{"a"}})
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("POST namespace without client -> %d, want 503", rec.Code)
	}
}

func TestClusterNamespacesListsCluster(t *testing.T) {
	srv, _ := testServer(t)
	mgr := clusters.New()
	if err := mgr.AddStartup("default", "kubeconfig", nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	srv.opts.Clusters = mgr
	// no --namespace flag: the listing must come from the cluster (injected)
	srv.opts.ListClusterNamespaces = func(ctx context.Context) ([]string, error) {
		return []string{"kube-system", "prod", "staging"}, nil
	}
	h := srv.Handler()

	rec, out := doJSON(t, h, http.MethodGet, "/api/clusters/namespaces", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET namespaces -> %d: %s", rec.Code, rec.Body.String())
	}
	names, _ := out["namespaces"].([]any)
	if len(names) != 3 || names[0] != "kube-system" || names[1] != "prod" || names[2] != "staging" {
		t.Fatalf("namespaces = %v, want the cluster list", names)
	}

	// selecting one of them works without the CLI flag
	rec, _ = doJSON(t, h, http.MethodPost, "/api/clusters/namespace", map[string]any{"names": []string{"prod"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("POST namespace -> %d: %s", rec.Code, rec.Body.String())
	}
	if got := mgr.SelectedNamespaces(); len(got) != 1 || got[0] != "prod" {
		t.Errorf("SelectedNamespaces = %v, want [prod]", got)
	}
}

func TestClusterNamespacesViaKubeconfig(t *testing.T) {
	// End-to-end: a kubeconfig pointing at a fake Kubernetes API server that
	// serves /api/v1/namespaces — the exact path of a user whose kubeconfig
	// can list namespaces (no --namespace flag involved).
	apiMux := http.NewServeMux()
	apiMux.HandleFunc("/api/v1/namespaces", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"kind":"NamespaceList","apiVersion":"v1","metadata":{"resourceVersion":"1"},"items":[`+
			`{"metadata":{"name":"kube-system"}},`+
			`{"metadata":{"name":"prod"}},`+
			`{"metadata":{"name":"staging"}}]}`)
	})
	fakeAPI := httptest.NewServer(apiMux)
	defer fakeAPI.Close()

	kubeconfig := fmt.Sprintf(`apiVersion: v1
kind: Config
clusters:
- name: test-cluster
  cluster:
    server: %s
contexts:
- name: test-context
  context:
    cluster: test-cluster
    user: test-user
current-context: test-context
users:
- name: test-user
  user:
    token: abc123
`, fakeAPI.URL)

	srv, _ := testServer(t)
	mgr := clusters.New()
	if err := mgr.Add("prod-cluster", kubeconfig); err != nil {
		t.Fatal(err)
	}
	srv.opts.Clusters = mgr
	h := srv.Handler()

	rec, out := doJSON(t, h, http.MethodGet, "/api/clusters/namespaces", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET namespaces -> %d: %s", rec.Code, rec.Body.String())
	}
	names, _ := out["namespaces"].([]any)
	if len(names) != 3 || names[0] != "kube-system" || names[1] != "prod" || names[2] != "staging" {
		t.Fatalf("namespaces = %v, want the kubeconfig cluster list", names)
	}
}

func TestClustersListAndAdd(t *testing.T) {
	srv, _ := testServer(t)
	mgr := clusters.New()
	if err := mgr.AddStartup("default", "kubeconfig", nil, nil, errors.New("no access")); err != nil {
		t.Fatal(err)
	}
	srv.opts.Clusters = mgr
	h := srv.Handler()

	// GET: startup entry listed with its error, never the kubeconfig
	rec, out := doJSON(t, h, http.MethodGet, "/api/clusters", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/clusters -> %d", rec.Code)
	}
	list, _ := out["clusters"].([]any)
	if len(list) != 1 {
		t.Fatalf("clusters = %v, want 1 entry", list)
	}
	first := list[0].(map[string]any)
	if first["name"] != "default" || first["error"] != "no access" {
		t.Errorf("startup entry = %v", first)
	}
	if _, leaked := first["kubeconfig"]; leaked {
		t.Error("kubeconfig contents leaked in the API response")
	}
	if out["selected"] != "default" {
		t.Errorf("selected = %v", out["selected"])
	}

	// POST valid kubeconfig -> 201; the new cluster is listed with contexts
	rec, out = doJSON(t, h, http.MethodPost, "/api/clusters", map[string]any{"name": "prod", "kubeconfig": testKubeconfig})
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /api/clusters -> %d: %s", rec.Code, rec.Body.String())
	}
	rec, out = doJSON(t, h, http.MethodGet, "/api/clusters", nil)
	list, _ = out["clusters"].([]any)
	if len(list) != 2 {
		t.Fatalf("clusters after add = %v", list)
	}
	prod := list[1].(map[string]any)
	ctxs, _ := prod["contexts"].([]any)
	if len(ctxs) != 2 || prod["currentContext"] != "ctx-beta" {
		t.Errorf("prod entry = %v", prod)
	}
	if prod["error"] != nil {
		t.Errorf("prod error = %v", prod["error"])
	}

	// invalid kubeconfig -> 400
	rec, _ = doJSON(t, h, http.MethodPost, "/api/clusters", map[string]any{"name": "bad", "kubeconfig": "garbage"})
	if rec.Code != http.StatusBadRequest {
		t.Errorf("invalid kubeconfig -> %d, want 400", rec.Code)
	}

	// duplicate name -> 409
	rec, _ = doJSON(t, h, http.MethodPost, "/api/clusters", map[string]any{"name": "prod", "kubeconfig": testKubeconfig})
	if rec.Code != http.StatusConflict {
		t.Errorf("duplicate name -> %d, want 409", rec.Code)
	}
}

func TestClusterSelectClearsStore(t *testing.T) {
	srv, store := testServer(t)
	mgr := clusters.New()
	if err := mgr.AddStartup("default", "kubeconfig", nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Add("prod", testKubeconfig); err != nil {
		t.Fatal(err)
	}
	srv.opts.Clusters = mgr
	h := srv.Handler()

	if len(store.Summaries()) == 0 {
		t.Fatal("fixture store should start with results")
	}
	rec, _ := doJSON(t, h, http.MethodPost, "/api/clusters/select", map[string]any{"name": "prod"})
	if rec.Code != http.StatusOK {
		t.Fatalf("select -> %d: %s", rec.Code, rec.Body.String())
	}
	if len(store.Summaries()) != 0 {
		t.Error("select did not clear the store")
	}
	if mgr.SelectedName() != "prod" {
		t.Errorf("selected = %q, want prod", mgr.SelectedName())
	}

	// unknown cluster -> 404
	rec, _ = doJSON(t, h, http.MethodPost, "/api/clusters/select", map[string]any{"name": "nope"})
	if rec.Code != http.StatusNotFound {
		t.Errorf("select unknown -> %d, want 404", rec.Code)
	}
}

func TestClusterRemove(t *testing.T) {
	srv, store := testServer(t)
	mgr := clusters.New()
	if err := mgr.AddStartup("default", "kubeconfig", nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Add("prod", testKubeconfig); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Select("prod"); err != nil {
		t.Fatal(err)
	}
	srv.opts.Clusters = mgr
	h := srv.Handler()

	// removing the selected cluster clears the store and reselects
	rec, _ := doJSON(t, h, http.MethodDelete, "/api/clusters/prod", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("remove -> %d: %s", rec.Code, rec.Body.String())
	}
	if len(store.Summaries()) != 0 {
		t.Error("removing the selected cluster did not clear the store")
	}
	if mgr.SelectedName() != "default" {
		t.Errorf("selected after remove = %q, want default", mgr.SelectedName())
	}

	// the last cluster cannot be removed
	rec, _ = doJSON(t, h, http.MethodDelete, "/api/clusters/default", nil)
	if rec.Code != http.StatusConflict {
		t.Errorf("remove last -> %d, want 409", rec.Code)
	}

	// unknown -> 404
	rec, _ = doJSON(t, h, http.MethodDelete, "/api/clusters/nope", nil)
	if rec.Code != http.StatusNotFound {
		t.Errorf("remove unknown -> %d, want 404", rec.Code)
	}
}

func TestClusterSetContext(t *testing.T) {
	srv, store := testServer(t)
	mgr := clusters.New()
	if err := mgr.AddStartup("default", "kubeconfig", nil, []byte(testKubeconfig), nil); err != nil {
		t.Fatal(err)
	}
	srv.opts.Clusters = mgr
	h := srv.Handler()

	rec, _ := doJSON(t, h, http.MethodPost, "/api/clusters/default/context", map[string]any{"context": "ctx-alpha"})
	if rec.Code != http.StatusOK {
		t.Fatalf("set context -> %d: %s", rec.Code, rec.Body.String())
	}
	if len(store.Summaries()) != 0 {
		t.Error("context switch did not clear the store")
	}
	rec, out := doJSON(t, h, http.MethodGet, "/api/clusters", nil)
	_ = rec
	list := out["clusters"].([]any)
	if list[0].(map[string]any)["currentContext"] != "ctx-alpha" {
		t.Errorf("current context = %v, want ctx-alpha", list[0].(map[string]any)["currentContext"])
	}

	// unknown context -> 400
	rec, _ = doJSON(t, h, http.MethodPost, "/api/clusters/default/context", map[string]any{"context": "ctx-nope"})
	if rec.Code != http.StatusBadRequest {
		t.Errorf("unknown context -> %d, want 400", rec.Code)
	}
}

func TestStatusSelectedCluster(t *testing.T) {
	srv, _ := testServer(t)
	mgr := clusters.New()
	if err := mgr.AddStartup("default", "kubeconfig", nil, nil, errors.New("boom")); err != nil {
		t.Fatal(err)
	}
	srv.opts.Clusters = mgr
	srv.opts.Mode = "in-cluster" // overridden by the selected cluster's mode

	rec, out := doJSON(t, srv.Handler(), http.MethodGet, "/api/status", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status -> %d", rec.Code)
	}
	if out["selectedCluster"] != "default" {
		t.Errorf("selectedCluster = %v", out["selectedCluster"])
	}
	if out["clusterError"] != "boom" {
		t.Errorf("clusterError = %v", out["clusterError"])
	}
	if out["mode"] != "kubeconfig" {
		t.Errorf("mode = %v, want the selected cluster mode", out["mode"])
	}
}

func TestScanCancelEndpoint(t *testing.T) {
	srv, store := testServer(t)
	h := srv.Handler()

	// no scan running -> 409
	rec, out := doJSON(t, h, http.MethodPost, "/api/scan/cancel", nil)
	if rec.Code != http.StatusConflict {
		t.Fatalf("cancel without scan -> %d, want 409: %s", rec.Code, rec.Body.String())
	}
	if out["error"] != "no scan is running" {
		t.Errorf("cancel error = %v", out["error"])
	}

	// scan running -> 200 and the cancel function is invoked
	canceled := false
	if !store.TryStartScan(func() { canceled = true }) {
		t.Fatal("TryStartScan rejected")
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/scan/cancel", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("cancel with scan -> %d: %s", rec.Code, rec.Body.String())
	}
	if !canceled {
		t.Error("cancel function not invoked")
	}

	// the cancel is confirmed by the backend: the status payload reports
	// cancelling until the run finishes
	rec, out = doJSON(t, h, http.MethodGet, "/api/status", nil)
	if out["cancelling"] != true {
		t.Errorf("cancelling = %v, want true", out["cancelling"])
	}
	store.FinishScan("canceled")
	rec, out = doJSON(t, h, http.MethodGet, "/api/status", nil)
	if out["cancelling"] != false {
		t.Errorf("cancelling after finish = %v, want false", out["cancelling"])
	}
}

func TestDBUpdateEndpoint(t *testing.T) {
	srv, _ := testServer(t)
	h := srv.Handler()

	// no callback -> 503
	rec, _ := doJSON(t, h, http.MethodPost, "/api/db/update", nil)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("update without callback -> %d, want 503: %s", rec.Code, rec.Body.String())
	}

	// callback ok -> 202
	called := false
	srv.opts.RefreshDB = func() error { called = true; return nil }
	rec, out := doJSON(t, h, http.MethodPost, "/api/db/update", nil)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("update -> %d, want 202: %s", rec.Code, rec.Body.String())
	}
	if !called || out["status"] != "started" {
		t.Errorf("update callback called=%v status=%v", called, out["status"])
	}

	// update already in progress -> 409 with the callback error
	srv.opts.RefreshDB = func() error { return errors.New("vulnerability DB update already in progress") }
	rec, out = doJSON(t, h, http.MethodPost, "/api/db/update", nil)
	if rec.Code != http.StatusConflict {
		t.Fatalf("update in progress -> %d, want 409: %s", rec.Code, rec.Body.String())
	}
	if out["error"] != "vulnerability DB update already in progress" {
		t.Errorf("update error = %v", out["error"])
	}
}

func TestScanWithoutUsableCluster(t *testing.T) {
	srv, _ := testServer(t)
	mgr := clusters.New()
	if err := mgr.AddStartup("default", "kubeconfig", nil, nil, errors.New("no access")); err != nil {
		t.Fatal(err)
	}
	srv.opts.Clusters = mgr
	srv.opts.Mode = "kubeconfig"
	srv.opts.Scanner = scanner.New(scanner.Options{Store: srv.opts.Store})

	rec, _ := doJSON(t, srv.Handler(), http.MethodPost, "/api/scan", nil)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("scan without usable cluster -> %d, want 503: %s", rec.Code, rec.Body.String())
	}
}

func TestStatusEndpoint(t *testing.T) {
	srv, store := testServer(t)
	srv.opts.CustomerName = "Acme"
	srv.opts.ClusterName = "prod-eks"
	srv.opts.Version = "1.2.3"
	req := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	var status map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	if status["mode"] != "test" {
		t.Errorf("mode = %v", status["mode"])
	}
	if status["customer"] != "Acme" || status["cluster"] != "prod-eks" {
		t.Errorf("customer/cluster = %v/%v", status["customer"], status["cluster"])
	}
	if status["version"] != "1.2.3" {
		t.Errorf("version = %v, want 1.2.3", status["version"])
	}
	store.SetStats(scanner.ScanStats{Images: 3, DurationSec: 60, AvgSecPerImg: 20, Bytes: 1500, BytesPerSec: 25})
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	_ = json.Unmarshal(rec.Body.Bytes(), &status)
	ls, ok := status["lastScan"].(map[string]any)
	if !ok || ls["images"] != float64(3) || ls["bytesReceived"] != float64(1500) {
		t.Errorf("lastScan = %v, want the stored scan stats", status["lastScan"])
	}
	store.SetDBError("boom")
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	_ = json.Unmarshal(rec.Body.Bytes(), &status)
	db := status["db"].(map[string]any)
	if db["error"] != "boom" {
		t.Errorf("db error = %v", db["error"])
	}

	// the updating state flows through to the status payload
	srv.opts.DB = func() scanner.DBStatus { return scanner.DBStatus{Dir: "/tmp/db", Updating: true} }
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	_ = json.Unmarshal(rec.Body.Bytes(), &status)
	db = status["db"].(map[string]any)
	if db["updating"] != true {
		t.Errorf("db updating = %v, want true", db["updating"])
	}

	// the discovery phase flows through to the status payload
	if status["discovering"] != false {
		t.Errorf("discovering = %v, want false", status["discovering"])
	}
	store.SetDiscovering(true)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	_ = json.Unmarshal(rec.Body.Bytes(), &status)
	if status["discovering"] != true {
		t.Errorf("discovering = %v, want true", status["discovering"])
	}
	store.SetDiscovering(false)
}

func TestAccessLog(t *testing.T) {
	h := AccessLog(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ok" {
			_, _ = w.Write([]byte("hello"))
			return
		}
		http.NotFound(w, r)
	}))
	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(old)

	// a normal response logs method, path, status 200 and the bytes written
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/ok", nil))
	// a 404 is logged with its status
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/api/missing", nil))
	// healthz (Kubernetes probes) is skipped
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/healthz", nil))

	out := buf.String()
	for _, want := range []string{
		"http: GET /ok 200",
		"5B ",
		"http: POST /api/missing 404",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("access log missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "/healthz") {
		t.Errorf("healthz must not be logged, got:\n%s", out)
	}
	if strings.Count(out, "http: ") != 2 {
		t.Errorf("access log lines = %d, want 2:\n%s", strings.Count(out, "http: "), out)
	}

	// the response reaches the client untouched
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ok", nil))
	if rec.Body.String() != "hello" || rec.Code != http.StatusOK {
		t.Errorf("response = %d %q, want 200 \"hello\"", rec.Code, rec.Body.String())
	}
}

func TestVexEndpoints(t *testing.T) {
	store := scanner.NewStore()
	store.SetImages([]string{"app:v1"})
	srv := New(Options{
		Store:   store,
		SPA:     []byte("<!-- EXPORT_DATA -->"),
		Scanner: scanner.New(scanner.Options{Store: store}),
		Vex:     vex.New(),
	})

	// the list starts empty
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/vex", nil))
	if !strings.Contains(rec.Body.String(), `"files":[]`) {
		t.Fatalf("initial vex list = %s", rec.Body.String())
	}

	// adding a valid OpenVEX document reprocesses and lists it
	doc := `{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://example.com/vex","author":"test","timestamp":"2026-11-19T00:00:00Z","version":1,"statements":[]}`
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/vex",
		strings.NewReader(`{"name":"app.vex.json","content":`+strconv.Quote(doc)+`}`)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("add vex = %d: %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/vex", nil))
	if !strings.Contains(rec.Body.String(), "app.vex.json") || !strings.Contains(rec.Body.String(), `"format":"openvex"`) {
		t.Fatalf("vex list after add = %s", rec.Body.String())
	}

	// duplicate name → 409; invalid content → 400
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/vex",
		strings.NewReader(`{"name":"app.vex.json","content":`+strconv.Quote(doc)+`}`)))
	if rec.Code != http.StatusConflict {
		t.Fatalf("duplicate vex = %d, want 409", rec.Code)
	}
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/vex",
		strings.NewReader(`{"name":"bad.txt","content":"not a vex document"}`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid vex = %d, want 400", rec.Code)
	}

	// download round-trips the content; unknown name → 404
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/vex/app.vex.json", nil))
	if rec.Body.String() != doc {
		t.Fatalf("download = %q", rec.Body.String())
	}
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/vex/nope.json", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("download unknown = %d, want 404", rec.Code)
	}

	// delete removes it and reprocesses; the download then 404s
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/api/vex/app.vex.json", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("delete vex = %d: %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/vex", nil))
	if !strings.Contains(rec.Body.String(), `"files":[]`) {
		t.Fatalf("vex list after delete = %s", rec.Body.String())
	}
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/vex/app.vex.json", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("download after delete = %d, want 404", rec.Code)
	}

	// without a scanner the endpoints are unavailable
	srv.opts.Scanner = nil
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/vex", strings.NewReader(`{"name":"x","content":"y"}`)))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("add without scanner = %d, want 503", rec.Code)
	}
}

func TestVexStartupDocs(t *testing.T) {
	store := scanner.NewStore()
	store.SetImages([]string{"app:v1"})
	path := filepath.Join(t.TempDir(), "startup.vex.json")
	doc := `{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://example.com/vex","author":"test","timestamp":"2026-11-19T00:00:00Z","version":1,"statements":[]}`
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := New(Options{
		Store:   store,
		SPA:     []byte("<!-- EXPORT_DATA -->"),
		Scanner: scanner.New(scanner.Options{Store: store}),
		Vex:     vex.New(),
		VexDocs: []scanner.VexDoc{{Path: path, Name: "startup.vex.json"}},
	})

	// the startup document is listed, marked as not removable
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/vex", nil))
	if !strings.Contains(rec.Body.String(), "startup.vex.json") || !strings.Contains(rec.Body.String(), `"removable":false`) {
		t.Fatalf("vex list with startup doc = %s", rec.Body.String())
	}

	// download serves the startup file contents
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/vex/startup.vex.json", nil))
	if rec.Body.String() != doc {
		t.Fatalf("startup doc download = %q", rec.Body.String())
	}

	// startup documents cannot be removed via the API
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/api/vex/startup.vex.json", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("delete startup doc = %d, want 404", rec.Code)
	}

	// uploads cannot collide with a startup document name
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/vex",
		strings.NewReader(`{"name":"startup.vex.json","content":`+strconv.Quote(doc)+`}`)))
	if rec.Code != http.StatusConflict {
		t.Fatalf("upload colliding with startup doc = %d, want 409", rec.Code)
	}

	// uploads are listed as removable alongside the startup doc
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/vex",
		strings.NewReader(`{"name":"app.vex.json","content":`+strconv.Quote(doc)+`}`)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("add vex = %d: %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/vex", nil))
	if !strings.Contains(rec.Body.String(), `"removable":true`) {
		t.Fatalf("vex list after upload = %s", rec.Body.String())
	}
}

func affectedStore(t *testing.T) *scanner.Store {
	t.Helper()
	store := scanner.NewStore()
	store.SetImages([]string{"a:1", "b:1"})
	store.Put(scanner.Result{
		Image: "a:1", Status: scanner.StatusScanned,
		Instances: []k8s.Instance{
			{Namespace: "web", Controller: "deployment/app"},
			{Namespace: "web", Controller: "replicaset/app-bare"},
			{Namespace: "web", Controller: "pod/ignored"},
			{Namespace: "web", Controller: "malformed"},
		},
		Cves: []scanner.CVE{
			{ID: "CVE-2024-0001", Severity: "critical", PackageName: "libssl3", PackageVersion: "3.0.11",
				EPSS: 0.9, EPSSPercentile: 0.95,
				Cvss: []scanner.CvssEntry{
					{Source: "nvd@nist.gov", Version: "3.1", Vector: "CVSS:3.1/AV:N/AC:L", BaseScore: 9.8},
				},
				SeveritySource: &scanner.SeveritySource{Namespace: "nvd:cpe", FromCVSS: true}},
			// same CVE in two packages with different severities: the
			// highest severity must win in the object list (and provide
			// the detail fields with detail=1)
			{ID: "CVE-2024-0002", Severity: "medium", PackageName: "nginx", PackageVersion: "1.25", EPSS: 0.1},
			{ID: "CVE-2024-0002", Severity: "high", PackageName: "nginx", PackageVersion: "1.26",
				EPSS: 0.7, SeveritySource: &scanner.SeveritySource{Namespace: "github:language:go"}},
		},
	})
	store.Put(scanner.Result{
		Image: "b:1", Status: scanner.StatusScanned,
		Instances: []k8s.Instance{
			{Namespace: "web", Controller: "deployment/app"},
			{Namespace: "web", Controller: "cronjob/cleanup"},
		},
		Cves: []scanner.CVE{
			{ID: "CVE-2024-0002", Severity: "medium", PackageName: "libc", PackageVersion: "2.36"},
		},
	})
	return store
}

func getAffected(t *testing.T, h http.Handler, path string) map[string]any {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s -> %d: %s", path, rec.Code, rec.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("GET %s: bad JSON: %v (%s)", path, err, rec.Body.String())
	}
	return out
}

func objectCVEIDs(t *testing.T, obj map[string]any) []string {
	t.Helper()
	ids := []string{}
	for _, c := range obj["cves"].([]any) {
		ids = append(ids, c.(map[string]any)["id"].(string))
	}
	return ids
}

func TestAffectedResources(t *testing.T) {
	srv := New(Options{Store: affectedStore(t), SPA: []byte("<!-- EXPORT_DATA -->"), Mode: "test"})

	// aggregation: only the supported kinds appear (pod/ and malformed
	// controllers are ignored), ordered by namespace, kind priority, name;
	// CVEs are deduplicated per object with the highest severity winning
	payload := getAffected(t, srv.Handler(), "/api/affected-resources")
	if payload["url"] != "/api/affected-resources" {
		t.Fatalf("url = %v", payload["url"])
	}
	objects := payload["objects"].([]any)
	if len(objects) != 3 {
		t.Fatalf("objects = %v, want 3", payload["objects"])
	}
	first := objects[0].(map[string]any)
	if first["kind"] != "deployment" || first["name"] != "app" || first["namespace"] != "web" {
		t.Fatalf("objects[0] = %v", first)
	}
	want := []string{"CVE-2024-0001", "CVE-2024-0002"}
	if got := objectCVEIDs(t, first); len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("deployment cves = %v, want %v", got, want)
	}
	if got := first["cves"].([]any)[0].(map[string]any)["severity"]; got != "critical" {
		t.Fatalf("first cve severity = %v, want critical", got)
	}
	if got := first["cves"].([]any)[1].(map[string]any)["severity"]; got != "high" {
		t.Fatalf("second cve severity = %v, want high (max severity wins)", got)
	}
	second := objects[1].(map[string]any)
	if second["kind"] != "replicaset" || second["name"] != "app-bare" {
		t.Fatalf("objects[1] = %v", second)
	}
	third := objects[2].(map[string]any)
	if third["kind"] != "cronjob" || third["name"] != "cleanup" {
		t.Fatalf("objects[2] = %v", third)
	}

	// the image filter restricts the resources to the workloads running
	// that image (a CVE row lists every image containing it, so without
	// the restriction the resources of other images would leak in)
	payload = getAffected(t, srv.Handler(), "/api/affected-resources?image=a:1")
	if payload["url"] != "/api/affected-resources?image=a%3A1" {
		t.Fatalf("url with image = %v", payload["url"])
	}
	objects = payload["objects"].([]any)
	if len(objects) != 2 {
		t.Fatalf("image=a:1 objects = %v, want 2", payload["objects"])
	}
	if objects[0].(map[string]any)["name"] != "app" || objects[1].(map[string]any)["name"] != "app-bare" {
		t.Fatalf("image=a:1 objects = %v, want [app app-bare] (no cronjob/cleanup)", objects)
	}
	if got := objectCVEIDs(t, objects[0].(map[string]any)); len(got) != 2 || got[0] != "CVE-2024-0001" || got[1] != "CVE-2024-0002" {
		t.Fatalf("image=a:1 deployment cves = %v", got)
	}

	// the other image's rows only contribute their own resources and the
	// severity of their own matches
	payload = getAffected(t, srv.Handler(), "/api/affected-resources?image=b:1")
	objects = payload["objects"].([]any)
	if len(objects) != 2 {
		t.Fatalf("image=b:1 objects = %v, want 2", payload["objects"])
	}
	names := []string{objects[0].(map[string]any)["name"].(string), objects[1].(map[string]any)["name"].(string)}
	if names[0] != "app" || names[1] != "cleanup" {
		t.Fatalf("image=b:1 objects = %v, want [app cleanup]", names)
	}
	b1App := objects[0].(map[string]any)
	b1Cves := b1App["cves"].([]any)
	if len(b1Cves) != 1 || b1Cves[0].(map[string]any)["id"] != "CVE-2024-0002" || b1Cves[0].(map[string]any)["severity"] != "medium" {
		t.Fatalf("image=b:1 deployment cves = %v, want [CVE-2024-0002 medium]", b1Cves)
	}

	// detail=0 leaves the CVE entries lean (the SPA dialog payload):
	// no CVSS/EPSS/severity-source fields
	payload = getAffected(t, srv.Handler(), "/api/affected-resources?detail=0")
	if payload["url"] != "/api/affected-resources?detail=0" {
		t.Fatalf("url with detail=0 = %v", payload["url"])
	}
	objects = payload["objects"].([]any)
	first = objects[0].(map[string]any)
	for _, c := range first["cves"].([]any) {
		for _, key := range []string{"cvss", "epss", "epssPercentile", "severitySource"} {
			if _, ok := c.(map[string]any)[key]; ok {
				t.Fatalf("detail=0 payload leaks %q: %v", key, c)
			}
		}
	}

	// by default the detail is on: CVSS, EPSS and severity source are
	// included in each CVE; for a CVE deduplicated across rows the
	// highest-severity row provides them
	payload = getAffected(t, srv.Handler(), "/api/affected-resources")
	if payload["url"] != "/api/affected-resources" {
		t.Fatalf("default url = %v", payload["url"])
	}
	objects = payload["objects"].([]any)
	first = objects[0].(map[string]any)
	firstCVEs := first["cves"].([]any)
	c1 := firstCVEs[0].(map[string]any)
	if c1["id"] != "CVE-2024-0001" {
		t.Fatalf("first cve = %v, want CVE-2024-0001", c1["id"])
	}
	if c1["epss"] != 0.9 || c1["epssPercentile"] != 0.95 {
		t.Fatalf("cve detail epss = %v/%v", c1["epss"], c1["epssPercentile"])
	}
	cvss := c1["cvss"].([]any)
	if len(cvss) != 1 || cvss[0].(map[string]any)["baseScore"] != 9.8 {
		t.Fatalf("cve detail cvss = %v", c1["cvss"])
	}
	if src := c1["severitySource"].(map[string]any); src["namespace"] != "nvd:cpe" || src["fromCvss"] != true {
		t.Fatalf("cve detail severitySource = %v", c1["severitySource"])
	}
	c2 := firstCVEs[1].(map[string]any)
	if c2["id"] != "CVE-2024-0002" || c2["severity"] != "high" {
		t.Fatalf("second cve = %v", c2)
	}
	if c2["epss"] != 0.7 { // from the high-severity row, not the medium one (0.1)
		t.Fatalf("dedup cve epss = %v, want 0.7 (highest severity row wins)", c2["epss"])
	}
	if src := c2["severitySource"].(map[string]any); src["namespace"] != "github:language:go" {
		t.Fatalf("dedup cve severitySource = %v", c2["severitySource"])
	}

	// the url reflects the query string (self-describing for external tools)
	payload = getAffected(t, srv.Handler(), "/api/affected-resources?severity=critical")
	if payload["url"] != "/api/affected-resources?severity=critical" {
		t.Fatalf("url with query = %v", payload["url"])
	}
	objects = payload["objects"].([]any)
	if len(objects) != 2 {
		t.Fatalf("critical objects = %v, want 2", payload["objects"])
	}
	if got := objectCVEIDs(t, objects[0].(map[string]any)); len(got) != 1 || got[0] != "CVE-2024-0001" {
		t.Fatalf("critical deployment cves = %v, want [CVE-2024-0001]", got)
	}

	// invalid filters behave like /api/cves
	req := httptest.NewRequest(http.MethodGet, "/api/affected-resources?epssMin=abc", nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid filter -> %d, want 400", rec.Code)
	}

	// no workloads (e.g. --from-sbom): empty object list, not an error
	empty := scanner.NewStore()
	empty.SetImages([]string{"sbom:1"})
	empty.Put(scanner.Result{Image: "sbom:1", Status: scanner.StatusScanned,
		Cves: []scanner.CVE{{ID: "CVE-2024-0001", Severity: "high", PackageName: "pkg"}}})
	srvNoInst := New(Options{Store: empty, SPA: []byte("<!-- EXPORT_DATA -->"), Mode: "test"})
	payload = getAffected(t, srvNoInst.Handler(), "/api/affected-resources")
	if objects := payload["objects"].([]any); len(objects) != 0 {
		t.Fatalf("no-instance objects = %v, want []", payload["objects"])
	}
}
