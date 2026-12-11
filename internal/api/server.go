// Package api exposes the scan results as a small JSON API and serves the
// single-page application. It can also render the SPA as a single
// self-contained HTML file with the current results embedded.
package api

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/getupcloud/artifactor/internal/clusters"
	"github.com/getupcloud/artifactor/internal/k8s"
	"github.com/getupcloud/artifactor/internal/logx"
	"github.com/getupcloud/artifactor/internal/scanner"
	"github.com/getupcloud/artifactor/internal/vex"
)

// exportMarker is replaced with the embedded data snapshot when exporting.
const exportMarker = "<!-- EXPORT_DATA -->"

// namedVuln is a well-known vulnerability family (from web/names.json in
// the repository).
type namedVuln struct {
	Name string   `json:"name"`
	CVEs []string `json:"cves"`
}

// defaultNamesURL is the GitHub raw URL of the named vulnerabilities list;
// the process refreshes it at startup and falls back to the embedded copy.
const (
	defaultNamesURL       = "https://raw.githubusercontent.com/getupcloud/artifactor/main/web/names.json"
	namesFetchTimeout     = 10 * time.Second
	namesFetchMaxBodySize = 1 << 20 // 1 MiB
)

// Options wires the API server to the scan store and scan trigger.
type Options struct {
	Store     *scanner.Store
	Scanner   *scanner.Scanner
	SPA       []byte
	NamesJSON []byte // embedded contents of web/names.json (fallback list)
	NamesURL  string // override for the GitHub fetch (defaults to defaultNamesURL; mainly for tests)
	Mode      string // "in-cluster" or "kubeconfig"
	Insecure  bool   // skip TLS certificate verification for the names.json refresh
	// Clusters is the cluster registry the scan endpoint targets (nil in
	// exports and tests, where no live scanning happens).
	Clusters *clusters.Manager
	// Namespaces is the CLI --namespace list: it constrains the namespace
	// selector (the offered namespaces) and the effective scan restriction
	// when the selector is "All namespaces".
	Namespaces []string
	// ListClusterNamespaces lists the namespaces of the selected cluster for
	// the UI selector; nil falls back to the registry's client (the real
	// Kubernetes listing). Tests inject a fake.
	ListClusterNamespaces func(ctx context.Context) ([]string, error)
	// Optional context shown in the report title and status payload.
	CustomerName string
	ClusterName  string
	Version      string // binary version, shown in the status payload
	K8sErr       error
	// Restored is when the current results were loaded from the saved
	// state at startup (--state-dir); nil when the results come from a
	// live scan. Shown in the status payload.
	Restored *time.Time
	// AmLeader reports whether this replica holds the scan leadership;
	// nil = always the leader (no leader election configured). When set,
	// POST /api/scan on a non-leader replica responds 503.
	AmLeader func() bool
	DB       func() scanner.DBStatus // dynamic DB status (DB initializes in the background)
	// RefreshDB triggers a forced vulnerability DB update in the background
	// (POST /api/db/update). It returns an error when an update is already
	// in progress. Nil disables the endpoint (exports and tests).
	RefreshDB func() error
	// HistoryDir enables scan history persistence: every successful scan
	// run is saved under this directory ("" disables it).
	HistoryDir string
	// AccessLog logs one line per request (the SPA and API access log).
	// Off by default so the package tests stay quiet; the real server
	// enables it.
	AccessLog bool
	// VexDocs are the VEX documents resolved at startup (--vex); Vex is the
	// in-memory registry of documents uploaded via the UI (nil in exports
	// and tests, where no live VEX management happens).
	VexDocs []scanner.VexDoc
	Vex     *vex.Manager
}

// Server implements the HTTP API.
type Server struct {
	opts       Options
	namedMu    sync.RWMutex
	namedVulns []namedVuln
}

func New(opts Options) *Server {
	s := &Server{opts: opts}
	if err := json.Unmarshal(opts.NamesJSON, &s.namedVulns); err != nil || len(s.namedVulns) == 0 {
		s.namedVulns = []namedVuln{}
	}
	return s
}

// FetchNamedVulns refreshes the named vulnerability list from the GitHub
// repository with a 10 second timeout. On any failure the embedded copy
// stays in place and the error is returned for logging.
func (s *Server) FetchNamedVulns(ctx context.Context) error {
	url := s.opts.NamesURL
	if url == "" {
		url = defaultNamesURL
	}
	logx.Infof("downloading named vulnerabilities list from %s ...", url)
	ctx, cancel := context.WithTimeout(ctx, namesFetchTimeout)
	defer cancel()
	start := time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	client := http.DefaultClient
	if s.opts.Insecure {
		transport := http.DefaultTransport.(*http.Transport).Clone()
		// #nosec G402 -- explicit --insecure opt-in (self-signed servers)
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
		client = &http.Client{Transport: transport}
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, namesFetchMaxBodySize))
	if err != nil {
		return err
	}
	var groups []namedVuln
	if err := json.Unmarshal(data, &groups); err != nil || len(groups) == 0 {
		return fmt.Errorf("invalid names.json payload")
	}
	s.namedMu.Lock()
	s.namedVulns = groups
	s.namedMu.Unlock()
	logx.Infof("named vulnerabilities list downloaded: %d bytes, %d entrie(s) in %s", len(data), len(groups), time.Since(start).Round(time.Millisecond))
	return nil
}

// namedVulnList returns the current named vulnerability groups.
func (s *Server) namedVulnList() []namedVuln {
	s.namedMu.RLock()
	defer s.namedMu.RUnlock()
	return s.namedVulns
}

// Handler returns the HTTP routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealthz)
	mux.HandleFunc("GET /api/status", s.handleStatus)
	mux.HandleFunc("GET /api/images", s.handleImages)
	mux.HandleFunc("GET /api/cves", s.handleCVEs)
	mux.HandleFunc("GET /api/cves-page", s.handleCVEsPage)
	mux.HandleFunc("GET /api/cves.csv", s.handleCVEsCSV)
	mux.HandleFunc("GET /api/affected-resources", s.handleAffectedResources)
	mux.HandleFunc("GET /api/named-vulns", s.handleNamedVulns)
	mux.HandleFunc("GET /api/namespaces", s.handleNamespaces)
	mux.HandleFunc("GET /api/artifacts", s.handleArtifacts)
	mux.HandleFunc("GET /api/clusters", s.handleClusters)
	mux.HandleFunc("POST /api/clusters", s.handleAddCluster)
	mux.HandleFunc("DELETE /api/clusters/{name}", s.handleRemoveCluster)
	mux.HandleFunc("POST /api/clusters/select", s.handleSelectCluster)
	mux.HandleFunc("POST /api/clusters/{name}/context", s.handleSetClusterContext)
	mux.HandleFunc("GET /api/clusters/namespaces", s.handleClusterNamespaces)
	mux.HandleFunc("POST /api/clusters/namespace", s.handleSelectNamespaces)
	mux.HandleFunc("GET /api/export", s.handleExport)
	mux.HandleFunc("POST /api/scan", s.handleScan)
	mux.HandleFunc("POST /api/scan/cancel", s.handleCancelScan)
	mux.HandleFunc("POST /api/db/update", s.handleDBUpdate)
	mux.HandleFunc("GET /api/history", s.handleHistoryList)
	mux.HandleFunc("GET /api/history/{name...}", s.handleHistoryGet)
	mux.HandleFunc("GET /api/vex", s.handleVexList)
	mux.HandleFunc("POST /api/vex", s.handleAddVex)
	mux.HandleFunc("DELETE /api/vex/{name}", s.handleRemoveVex)
	mux.HandleFunc("GET /api/vex/{name}", s.handleVexDownload)
	mux.HandleFunc("GET /", s.handleSPA)
	var h http.Handler = mux
	if s.opts.AccessLog {
		h = AccessLog(mux)
	}
	return debugLog(h)
}

// debugLog logs one debug line at the entry of every request handler
// (complementing the optional access log, which logs the completion).
func debugLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		logx.Debugf("http: %s %s from %s", r.Method, r.URL.Path, r.RemoteAddr)
		next.ServeHTTP(w, r)
	})
}

// AccessLog wraps next with a middleware that logs one line per request
// after it completes: "http: <method> <path> <status> <duration> <bytes>B
// <remote>". GET /healthz (Kubernetes readiness/liveness probes) is skipped
// to keep the log clean. The metrics server reuses this middleware for its
// scrapes.
func AccessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/healthz" {
			next.ServeHTTP(w, r)
			return
		}
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w}
		next.ServeHTTP(rec, r)
		logx.Infof("http: %s %s %d %s %dB %s",
			r.Method, r.URL.Path, rec.status, formatLatency(time.Since(start)), rec.bytes, r.RemoteAddr)
	})
}

// statusRecorder captures the effective response status and the number of
// bytes written while passing everything through to the real writer.
type statusRecorder struct {
	http.ResponseWriter
	status int
	bytes  int
}

func (r *statusRecorder) WriteHeader(status int) {
	if r.status == 0 {
		r.status = status
	}
	r.ResponseWriter.WriteHeader(status)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	n, err := r.ResponseWriter.Write(b)
	r.bytes += n
	return n, err
}

// formatLatency renders a request duration: milliseconds, or microseconds
// when shorter than one millisecond.
func formatLatency(d time.Duration) string {
	if d < time.Millisecond {
		return fmt.Sprintf("%dµs", d.Microseconds())
	}
	return d.Round(time.Millisecond).String()
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"ok": "true"})
}

func (s *Server) handleSPA(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = w.Write(s.opts.SPA)
}

func (s *Server) statusPayload() map[string]any {
	db := s.opts.DB()
	if storeErr := s.opts.Store.DBError(); storeErr != "" {
		db.Error = storeErr
	}
	mode := s.opts.Mode
	selectedCluster, clusterError := "", ""
	if s.opts.Clusters != nil {
		selectedCluster = s.opts.Clusters.SelectedName()
		if sel := s.opts.Clusters.Selected(); sel != nil {
			if sel.Mode != "" {
				mode = sel.Mode
			}
			clusterError = sel.Error
		}
	}
	return map[string]any{
		"mode":            mode,
		"k8sError":        errString(s.opts.K8sErr),
		"scanning":        s.opts.Store.IsScanning(),
		"discovering":     s.opts.Store.IsDiscovering(),
		"cancelling":      s.opts.Store.IsCancelling(),
		"lastScanDone":    s.opts.Store.LastScanDone(),
		"lastScan":        s.opts.Store.Stats(),
		"customer":        s.opts.CustomerName,
		"cluster":         s.opts.ClusterName,
		"version":         s.opts.Version,
		"selectedCluster": selectedCluster,
		"clusterError":    clusterError,
		"db":              db,
		// non-nil when the results were restored from the saved state at
		// startup (--state-dir): the SPA marks the last scan as restored
		"restored": s.opts.Restored,
		// the SPA shows the History section only when history is enabled
		// (--history-dir); false/absent = hidden
		"history": s.opts.HistoryDir != "",
	}
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	// no-cache so the SPA's version check sees the fresh backend version
	// promptly after an upgrade
	w.Header().Set("Cache-Control", "no-cache")
	writeJSON(w, http.StatusOK, s.statusPayload())
}

func (s *Server) handleImages(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.opts.Store.Summaries())
}

type imageRef struct {
	Image      string `json:"image"`
	Namespace  string `json:"namespace,omitempty"`
	Controller string `json:"controller,omitempty"`
}

type cveOut struct {
	Image  string     `json:"image"`
	Images []imageRef `json:"images"`
	scanner.CVE
}

// cveRows returns every CVE across scanned images, each with the full list
// of images (and workloads) containing it, ordered by severity desc, package
// name, CVE id.
func (s *Server) cveRows() []cveOut {
	// Index every CVE across all scanned images so each row can report the
	// full list of images containing it (used by the SPA's expandable rows).
	cveImages := map[string]map[string]struct{}{}
	imageInstances := map[string][]k8s.Instance{}
	for _, res := range s.opts.Store.Snapshot("") {
		if res.Status != scanner.StatusScanned {
			continue
		}
		imageInstances[res.Image] = res.Instances
		for _, c := range res.Cves {
			if cveImages[c.ID] == nil {
				cveImages[c.ID] = map[string]struct{}{}
			}
			cveImages[c.ID][res.Image] = struct{}{}
		}
	}

	out := []cveOut{}
	for _, res := range s.opts.Store.Snapshot("") {
		if res.Status != scanner.StatusScanned {
			continue
		}
		for _, c := range res.Cves {
			images := []imageRef{}
			for img := range cveImages[c.ID] {
				if insts, ok := imageInstances[img]; ok && len(insts) > 0 {
					for _, inst := range insts {
						images = append(images, imageRef{Image: img, Namespace: inst.Namespace, Controller: inst.Controller})
					}
				} else {
					images = append(images, imageRef{Image: img})
				}
			}
			sort.Slice(images, func(i, j int) bool {
				if images[i].Image != images[j].Image {
					return images[i].Image < images[j].Image
				}
				if images[i].Namespace != images[j].Namespace {
					return images[i].Namespace < images[j].Namespace
				}
				return images[i].Controller < images[j].Controller
			})
			out = append(out, cveOut{Image: res.Image, CVE: c, Images: images})
		}
	}

	sort.SliceStable(out, func(i, j int) bool { return cveDefaultLess(out[i], out[j]) })
	return out
}

// maxCVSS returns the highest CVSS base score among the CVE's entries
// (0 when the CVE has none).
func maxCVSS(entries []scanner.CvssEntry) float64 {
	max := 0.0
	for _, e := range entries {
		if e.BaseScore > max {
			max = e.BaseScore
		}
	}
	return max
}

// compareFloats compares two float64 values (-1/0/1).
func compareFloats(a, b float64) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

// severityRank maps a severity to its display order (critical first);
// unknown severities rank last.
func severityRank(sev string) int {
	for i, s := range scanner.SeverityOrder {
		if s == sev {
			return i
		}
	}
	return len(scanner.SeverityOrder)
}

// cveDefaultLess is the deterministic default row order (severity, package,
// CVE id), used by cveRows and as the tie-breaker of explicit sorts.
func cveDefaultLess(a, b cveOut) bool {
	if ra, rb := severityRank(a.Severity), severityRank(b.Severity); ra != rb {
		return ra < rb
	}
	if a.PackageName != b.PackageName {
		return a.PackageName < b.PackageName
	}
	return a.ID < b.ID
}

// cveSortKeys are the sortable columns of the CVE table.
var cveSortKeys = map[string]bool{"cve": true, "severity": true, "package": true, "version": true, "image": true, "matcher": true, "epss": true, "cvss": true}

// sortCVEsPage sorts the filtered rows by the given column ("asc" or
// "desc"), breaking ties with the default deterministic order so pages
// stay stable. An empty key keeps the cveRows order.
func sortCVEsPage(rows []cveOut, key, dir string) {
	if key == "" {
		return
	}
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		cmp := 0
		switch key {
		case "cve":
			cmp = strings.Compare(a.ID, b.ID)
		case "severity":
			cmp = severityRank(a.Severity) - severityRank(b.Severity)
		case "package":
			cmp = strings.Compare(a.PackageName, b.PackageName)
		case "version":
			cmp = strings.Compare(a.PackageVersion, b.PackageVersion)
		case "image":
			cmp = strings.Compare(a.Image, b.Image)
		case "matcher":
			cmp = strings.Compare(a.Matcher, b.Matcher)
		case "epss":
			cmp = compareFloats(a.EPSS, b.EPSS)
		case "cvss":
			cmp = compareFloats(maxCVSS(a.Cvss), maxCVSS(b.Cvss))
		}
		if cmp == 0 {
			return cveDefaultLess(a, b)
		}
		if dir == "desc" {
			return cmp > 0
		}
		return cmp < 0
	})
}

// GET /api/cves?image=&artifact=&severity=&exclude=&id=&fixed=1&namespace=&exclude-vex=1
// severity accepts a comma-separated include list; exclude accepts a
// comma-separated list of severities to drop (used by the SPA's severity
// chips, which start all "on" and turn individual severities off); fixed=1
// keeps only CVEs that have a fixed version available; namespace keeps only
// CVEs whose affected images run in that namespace; exclude-vex=1 drops
// CVEs ignored by a VEX document (vexStatus set). artifact is a
// case-insensitive substring match against the syft artifact (package) name.
func (s *Server) handleCVEs(w http.ResponseWriter, r *http.Request) {
	rows, err := s.filteredCVEs(r.URL.Query())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, rows)
}

// GET /api/cves-page?image=&artifact=&severity=&exclude=&id=&fixed=1&namespace=&exclude-vex=1&page=1&pageSize=100&sort=&dir=
// Same filters as /api/cves plus pagination and sorting: rows are sorted
// by the given column (cve, severity, package, version, image or matcher;
// dir asc|desc, empty = the default severity/package/id order), with ties
// broken by the default order, so pages are stable across requests; a
// page beyond the last one clamps to the last page. page/pageSize must be
// positive integers (400 otherwise); pageSize is capped at 500. Responds
// {rows, total, page, pageSize}.
func (s *Server) handleCVEsPage(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page := 1
	if v := q.Get("page"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid page (must be a positive integer)"})
			return
		}
		page = n
	}
	pageSize := 100
	if v := q.Get("pageSize"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid pageSize (must be a positive integer)"})
			return
		}
		pageSize = min(n, 500)
	}
	sortKey := q.Get("sort")
	if sortKey != "" && !cveSortKeys[sortKey] {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid sort column (cve, severity, package, version, image, matcher, epss or cvss)"})
		return
	}
	dir := q.Get("dir")
	if dir == "" {
		dir = "asc"
	}
	if dir != "asc" && dir != "desc" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid dir (must be asc or desc)"})
		return
	}
	rows, err := s.filteredCVEs(q)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	sortCVEsPage(rows, sortKey, dir)
	total := len(rows)
	lastPage := (total + pageSize - 1) / pageSize
	if lastPage < 1 {
		lastPage = 1
	}
	if page > lastPage {
		page = lastPage
	}
	start := (page - 1) * pageSize
	end := start + pageSize
	if end > total {
		end = total
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"rows":     rows[start:end],
		"total":    total,
		"page":     page,
		"pageSize": pageSize,
	})
}

// filteredCVEs applies the /api/cves query filters to all CVE rows.
func (s *Server) filteredCVEs(q url.Values) ([]cveOut, error) {
	image := q.Get("image")
	namespace := q.Get("namespace")
	// multiple CVE IDs separated by spaces: a row matches when it contains
	// any of the tokens (the SPA expands named vulnerability groups into
	// these tokens client-side)
	idFilters := strings.Fields(strings.ToLower(q.Get("id")))
	artifactFilter := scanner.PackageNameFilter(q.Get("artifact"))
	fixedOnly := q.Get("fixed") == "1"
	excludeVex := q.Get("exclude-vex") == "1"
	kevOnly := q.Get("kev") == "1"
	epssMin := 0.0
	if v := q.Get("epssMin"); v != "" {
		f, err := strconv.ParseFloat(v, 64)
		if err != nil || f < 0 || f > 1 {
			return nil, errors.New("invalid epssMin (must be a number between 0 and 1)")
		}
		epssMin = f
	}

	severities := map[string]struct{}{}
	for _, sev := range strings.Split(q.Get("severity"), ",") {
		sev = strings.ToLower(strings.TrimSpace(sev))
		if sev != "" {
			severities[sev] = struct{}{}
		}
	}
	excluded := map[string]struct{}{}
	for _, sev := range strings.Split(q.Get("exclude"), ",") {
		sev = strings.ToLower(strings.TrimSpace(sev))
		if sev != "" {
			excluded[sev] = struct{}{}
		}
	}

	out := []cveOut{}
	for _, row := range s.cveRows() {
		if image != "" && row.Image != image {
			continue
		}
		if len(severities) > 0 {
			if _, ok := severities[row.Severity]; !ok {
				continue
			}
		}
		if _, skip := excluded[row.Severity]; skip {
			continue
		}
		if !artifactFilter(row.PackageName) {
			continue
		}
		if len(idFilters) > 0 && !matchesAnyID(row.ID, idFilters) {
			continue
		}
		if fixedOnly && len(row.FixedIn) == 0 {
			continue
		}
		if excludeVex && row.VexStatus != "" {
			continue
		}
		if kevOnly && !row.KEV {
			continue
		}
		if row.EPSS < epssMin {
			continue
		}
		if namespace != "" && !rowRunsInNamespace(row, namespace) {
			continue
		}
		out = append(out, row)
	}
	return out, nil
}

// csvColumns are the columns of the CSV report (append-only: new columns
// go at the end so existing consumers keep working).
var csvColumns = []string{
	"Image", "Namespace", "Controller", "CVE", "Severity", "Package",
	"Version", "Type", "PURL", "Location", "Fixed In", "Matcher",
	"Description", "Data Source", "KEV", "EPSS",
	"CVSS", "Severity Source", "Severity From CVSS",
}

// writeCVEsCSV writes the given CVE rows as CSV (RFC 4180) to w.
func writeCVEsCSV(w io.Writer, rows []cveOut) error {
	cw := csv.NewWriter(w)
	cw.UseCRLF = false
	if err := cw.Write(csvColumns); err != nil {
		return err
	}
	for _, row := range rows {
		namespaces, controllers := []string{}, []string{}
		for _, ref := range row.Images {
			if ref.Image != row.Image {
				continue
			}
			if ref.Namespace != "" {
				namespaces = appendUnique(namespaces, ref.Namespace)
			}
			if ref.Controller != "" {
				controllers = appendUnique(controllers, ref.Controller)
			}
		}
		if err := cw.Write([]string{
			row.Image,
			strings.Join(namespaces, "; "),
			strings.Join(controllers, "; "),
			row.ID,
			row.Severity,
			row.PackageName,
			row.PackageVersion,
			row.PackageType,
			row.PURL,
			strings.Join(locationPaths(row.Locations), "; "),
			strings.Join(row.FixedIn, "; "),
			row.Matcher,
			row.Description,
			row.DataSource,
			strconv.FormatBool(row.KEV),
			strconv.FormatFloat(row.EPSS, 'f', 3, 64),
			cvssCSV(row.Cvss),
			severitySourceCSV(row.SeveritySource),
			severityFromCVSSCSV(row.SeveritySource),
		}); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

// GET /api/cves.csv exports the CVE report as CSV, honoring the same query
// filters as /api/cves.
func (s *Server) handleCVEsCSV(w http.ResponseWriter, r *http.Request) {
	rows, err := s.filteredCVEs(r.URL.Query())
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="artifactor-cves.csv"`)
	w.Header().Set("Cache-Control", "no-cache")
	if err := writeCVEsCSV(w, rows); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

// cvssCSV renders the CVSS entries of a CVE as one CSV cell: one
// "source vX.Y VECTOR=score" entry per line, ";"-separated.
func cvssCSV(entries []scanner.CvssEntry) string {
	parts := make([]string, 0, len(entries))
	for _, e := range entries {
		parts = append(parts, fmt.Sprintf("%s v%s %s=%.1f", e.Source, e.Version, e.Vector, e.BaseScore))
	}
	return strings.Join(parts, "; ")
}

// severitySourceCSV renders the severity source namespace as a CSV cell
// ("" when the CVE has no severity source).
func severitySourceCSV(src *scanner.SeveritySource) string {
	if src == nil {
		return ""
	}
	return src.Namespace
}

// severityFromCVSSCSV renders whether the severity was derived from a CVSS
// score as a CSV cell ("" when the CVE has no severity source).
func severityFromCVSSCSV(src *scanner.SeveritySource) string {
	if src == nil {
		return ""
	}
	return strconv.FormatBool(src.FromCVSS)
}

// locationPaths extracts the paths of the artifact locations (the kind is
// used only as a display label in the SPA).
func locationPaths(locations []scanner.CVEArtifactLocation) []string {
	paths := make([]string, 0, len(locations))
	for _, loc := range locations {
		paths = append(paths, loc.Path)
	}
	return paths
}

// appendUnique appends v to list unless it is already present.
func appendUnique(list []string, v string) []string {
	for _, existing := range list {
		if existing == v {
			return list
		}
	}
	return append(list, v)
}

// matchesAnyID reports whether the CVE ID contains any of the given
// case-insensitive tokens.
func matchesAnyID(id string, tokens []string) bool {
	id = strings.ToLower(id)
	for _, token := range tokens {
		if strings.Contains(id, token) {
			return true
		}
	}
	return false
}

// rowRunsInNamespace reports whether the row's own image runs in the given
// namespace (a CVE row represents one package in one image).
func rowRunsInNamespace(row cveOut, namespace string) bool {
	for _, ref := range row.Images {
		if ref.Image == row.Image && ref.Namespace == namespace {
			return true
		}
	}
	return false
}

/* ---------- affected resources ---------- */

// affectedResourceKinds are the workload kinds reported by
// /api/affected-resources, in display order. Standalone pods are excluded
// (only resources that manage workloads are listed).
var affectedResourceKinds = []string{"deployment", "statefulset", "daemonset", "replicaset", "job", "cronjob"}

// affectedCVE is one vulnerability affecting a resource. The detail fields
// (CVSS, EPSS and severity source) are populated by default (external tools
// get the full data); detail=0 leaves them out — the SPA dialog asks for
// the lean payload unless the user turns the details on.
type affectedCVE struct {
	ID             string                  `json:"id"`
	Severity       string                  `json:"severity"`
	Cvss           []scanner.CvssEntry     `json:"cvss,omitempty"`
	EPSS           float64                 `json:"epss,omitempty"`
	EPSSPercentile float64                 `json:"epssPercentile,omitempty"`
	SeveritySource *scanner.SeveritySource `json:"severitySource,omitempty"`
}

// affectedResource is one workload (namespace + kind/name) affected by the
// filtered CVEs, with the deduplicated list of CVEs affecting it.
type affectedResource struct {
	Namespace string        `json:"namespace"`
	Kind      string        `json:"kind"`
	Name      string        `json:"name"`
	Cves      []affectedCVE `json:"cves"`
}

// affectedResources aggregates the filtered CVE rows into the workloads
// they affect. The owner chain is resolved at discovery time (a pod of a
// ReplicaSet of a Deployment reports deployment/x, a pod of a Job of a
// CronJob reports cronjob/x), so each object appears once; CVEs are
// deduplicated per object by ID (the highest severity wins, and with
// detail=true the winning row also provides the CVSS/EPSS/severity-source
// fields) and the objects are ordered by namespace, kind priority and name.
func (s *Server) affectedResources(q url.Values, detail bool) ([]affectedResource, error) {
	rows, err := s.filteredCVEs(q)
	if err != nil {
		return nil, err
	}
	kindRank := map[string]int{}
	for i, k := range affectedResourceKinds {
		kindRank[k] = i
	}
	// with the image filter, only the workloads running that image are
	// affected resources (a row's Images list covers every image
	// containing the CVE, not just the row's own image)
	image := q.Get("image")
	byObject := map[string]map[string]affectedCVE{}
	meta := map[string]affectedResource{}
	for _, row := range rows {
		for _, ref := range row.Images {
			if image != "" && ref.Image != image {
				continue
			}
			if ref.Namespace == "" || ref.Controller == "" {
				continue
			}
			kind, name, ok := strings.Cut(ref.Controller, "/")
			if !ok || name == "" {
				continue
			}
			if _, ok := kindRank[kind]; !ok {
				continue
			}
			key := ref.Namespace + "\x00" + kind + "\x00" + name
			cves, ok := byObject[key]
			if !ok {
				cves = map[string]affectedCVE{}
				byObject[key] = cves
				meta[key] = affectedResource{Namespace: ref.Namespace, Kind: kind, Name: name}
			}
			if prev, ok := cves[row.ID]; !ok || severityRank(row.Severity) < severityRank(prev.Severity) {
				cve := affectedCVE{ID: row.ID, Severity: row.Severity}
				if detail {
					cve.Cvss = row.Cvss
					cve.EPSS = row.EPSS
					cve.EPSSPercentile = row.EPSSPercentile
					cve.SeveritySource = row.SeveritySource
				}
				cves[row.ID] = cve
			}
		}
	}
	out := make([]affectedResource, 0, len(byObject))
	for key, cves := range byObject {
		obj := meta[key]
		obj.Cves = make([]affectedCVE, 0, len(cves))
		for _, c := range cves {
			obj.Cves = append(obj.Cves, c)
		}
		sort.Slice(obj.Cves, func(i, j int) bool {
			if ri, rj := severityRank(obj.Cves[i].Severity), severityRank(obj.Cves[j].Severity); ri != rj {
				return ri < rj
			}
			return obj.Cves[i].ID < obj.Cves[j].ID
		})
		out = append(out, obj)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Namespace != out[j].Namespace {
			return out[i].Namespace < out[j].Namespace
		}
		if ri, rj := kindRank[out[i].Kind], kindRank[out[j].Kind]; ri != rj {
			return ri < rj
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

// GET /api/affected-resources?image=&artifact=&severity=&exclude=&id=&fixed=1&namespace=&exclude-vex=1&kev=1&epssMin=&detail=0
// Same filters as /api/cves: returns the workloads affected by the filtered
// CVEs, each with its deduplicated CVE list, plus the request URL (so the
// payload is self-describing for external tools). The CVSS vectors, EPSS
// score/percentile and severity source of each CVE are included by default;
// detail=0 leaves them out (the SPA dialog asks for the lean payload unless
// the user turns the details on).
func (s *Server) handleAffectedResources(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	objects, err := s.affectedResources(q, q.Get("detail") != "0")
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	url := r.URL.Path
	if enc := q.Encode(); enc != "" {
		url += "?" + enc
	}
	writeJSON(w, http.StatusOK, map[string]any{"url": url, "objects": objects})
}

// namespaceNames returns the distinct namespaces of the workloads running
// scanned images, sorted.
func (s *Server) namespaceNames() []string {
	set := map[string]struct{}{}
	for _, res := range s.opts.Store.Snapshot("") {
		for _, inst := range res.Instances {
			if inst.Namespace != "" {
				set[inst.Namespace] = struct{}{}
			}
		}
	}
	out := make([]string, 0, len(set))
	for ns := range set {
		out = append(out, ns)
	}
	sort.Strings(out)
	return out
}

// GET /api/named-vulns returns the named vulnerability groups (freshly
// fetched from GitHub at startup, or the embedded fallback copy).
func (s *Server) handleNamedVulns(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.namedVulnList())
}

// GET /api/namespaces returns the distinct namespaces of the workloads
// running scanned images (feeds the SPA's namespace selector).
func (s *Server) handleNamespaces(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.namespaceNames())
}

// artifactNames returns the distinct syft artifact (package) names of scanned
// images, optionally restricted to one image and filtered by substring q.
func (s *Server) artifactNames(image, q string) []string {
	filter := scanner.PackageNameFilter(q)
	names := map[string]struct{}{}
	for _, res := range s.opts.Store.Snapshot(image) {
		if res.Status != scanner.StatusScanned {
			continue
		}
		for _, a := range res.Artifacts {
			if filter(a.Name) {
				names[a.Name] = struct{}{}
			}
		}
	}
	out := make([]string, 0, len(names))
	for name := range names {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// GET /api/artifacts?image=&q= returns the distinct syft artifact (package)
// names, used to feed the SPA's artifact-name filter suggestions.
func (s *Server) handleArtifacts(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	writeJSON(w, http.StatusOK, s.artifactNames(q.Get("image"), q.Get("q")))
}

/* ---------- clusters ---------- */

// GET /api/clusters returns the registered clusters (names, modes, contexts
// and errors — never the kubeconfig contents) and the selected one.
func (s *Server) handleClusters(w http.ResponseWriter, r *http.Request) {
	if s.opts.Clusters == nil {
		writeJSON(w, http.StatusOK, map[string]any{"clusters": []clusters.Info{}, "selected": ""})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"clusters": s.opts.Clusters.List(),
		"selected": s.opts.Clusters.SelectedName(),
	})
}

// addClusterRequest is the body of POST /api/clusters.
type addClusterRequest struct {
	Name       string `json:"name"`
	Kubeconfig string `json:"kubeconfig"`
}

// maxKubeconfigSize bounds the body of POST /api/clusters.
const maxKubeconfigSize = 1 << 20 // 1 MiB

// POST /api/clusters registers a cluster from a pasted kubeconfig.
func (s *Server) handleAddCluster(w http.ResponseWriter, r *http.Request) {
	if s.opts.Clusters == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "cluster management not available"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxKubeconfigSize)
	var req addClusterRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body: " + err.Error()})
		return
	}
	if err := s.opts.Clusters.Add(req.Name, req.Kubeconfig); err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, clusters.ErrDuplicate) {
			status = http.StatusConflict
		}
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"name":     strings.TrimSpace(req.Name),
		"selected": s.opts.Clusters.SelectedName(),
	})
}

// DELETE /api/clusters/{name} removes a cluster.
func (s *Server) handleRemoveCluster(w http.ResponseWriter, r *http.Request) {
	if s.opts.Clusters == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "cluster management not available"})
		return
	}
	name := r.PathValue("name")
	wasSelected := s.opts.Clusters.SelectedName() == name
	if err := s.opts.Clusters.Remove(name); err != nil {
		status := http.StatusNotFound
		if errors.Is(err, clusters.ErrLastCluster) {
			status = http.StatusConflict
		}
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	if wasSelected {
		// the results belong to the removed cluster
		s.opts.Store.SetImages(nil)
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "removed"})
}

// selectClusterRequest is the body of POST /api/clusters/select.
type selectClusterRequest struct {
	Name string `json:"name"`
}

// POST /api/clusters/select makes a cluster the scan target and drops the
// results of the previous one.
func (s *Server) handleSelectCluster(w http.ResponseWriter, r *http.Request) {
	if s.opts.Clusters == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "cluster management not available"})
		return
	}
	var req selectClusterRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body: " + err.Error()})
		return
	}
	if err := s.opts.Clusters.Select(req.Name); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	s.opts.Store.SetImages(nil)
	writeJSON(w, http.StatusOK, map[string]string{"status": "selected"})
}

// setContextRequest is the body of POST /api/clusters/{name}/context.
type setContextRequest struct {
	Context string `json:"context"`
}

// POST /api/clusters/{name}/context switches the kubeconfig context of a
// cluster and drops the current results (they belong to the previous
// context).
func (s *Server) handleSetClusterContext(w http.ResponseWriter, r *http.Request) {
	if s.opts.Clusters == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "cluster management not available"})
		return
	}
	var req setContextRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body: " + err.Error()})
		return
	}
	if err := s.opts.Clusters.SetContext(r.PathValue("name"), req.Context); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.opts.Store.SetImages(nil)
	writeJSON(w, http.StatusOK, map[string]string{"status": "context set"})
}

// availableNamespaces returns the namespaces the UI selector may offer: the
// cluster's namespaces intersected with the CLI --namespace list. With a
// non-empty CLI list the cluster is not queried at all (the flag already
// restricts the scan, so it is the whole choice set).
func (s *Server) availableNamespaces() ([]string, error) {
	if len(s.opts.Namespaces) > 0 {
		return append([]string(nil), s.opts.Namespaces...), nil
	}
	if s.opts.Clusters == nil {
		return nil, errors.New("cluster management not available")
	}
	if kc := s.opts.Clusters.RedactedKubeconfig(s.opts.Clusters.SelectedName()); kc != "" {
		for _, line := range strings.Split(kc, "\n") {
			logx.Debugf("namespace selector: kubeconfig: %s", line)
		}
	} else {
		logx.Debugf("namespace selector: cluster %q has no kubeconfig (in-cluster mode)", s.opts.Clusters.SelectedName())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if s.opts.ListClusterNamespaces != nil {
		return s.opts.ListClusterNamespaces(ctx)
	}
	client, err := s.opts.Clusters.SelectedClient()
	if err != nil {
		return nil, err
	}
	return client.Namespaces(ctx)
}

// GET /api/clusters/namespaces returns the namespaces the selector offers
// (the cluster's namespaces intersected with --namespace) and the current
// selection. 503 when the listing fails (the SPA falls back to "All").
func (s *Server) handleClusterNamespaces(w http.ResponseWriter, r *http.Request) {
	names, err := s.availableNamespaces()
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": err.Error()})
		return
	}
	selected := []string{}
	if s.opts.Clusters != nil {
		selected = s.opts.Clusters.SelectedNamespaces()
	}
	writeJSON(w, http.StatusOK, map[string]any{"namespaces": names, "selected": selected})
}

// selectNamespacesRequest is the body of POST /api/clusters/namespace.
type selectNamespacesRequest struct {
	Names []string `json:"names"`
}

// POST /api/clusters/namespace selects the namespaces the next scan is
// limited to (empty = all) and drops the current results (they belong to
// the previous scope). Every name must be in the available list (cluster
// namespaces ∩ --namespace), so the selection never escapes the flag.
func (s *Server) handleSelectNamespaces(w http.ResponseWriter, r *http.Request) {
	if s.opts.Clusters == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "cluster management not available"})
		return
	}
	var req selectNamespacesRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body: " + err.Error()})
		return
	}
	names, err := s.availableNamespaces()
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": err.Error()})
		return
	}
	allowed := map[string]bool{}
	for _, n := range names {
		allowed[n] = true
	}
	seen := map[string]bool{}
	validated := make([]string, 0, len(req.Names))
	for _, n := range req.Names {
		if !allowed[n] {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("namespace %q is not available for the selected cluster", n)})
			return
		}
		if !seen[n] {
			seen[n] = true
			validated = append(validated, n)
		}
	}
	if err := s.opts.Clusters.SelectNamespaces(validated); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.opts.Store.SetImages(nil)
	writeJSON(w, http.StatusOK, map[string]string{"status": "namespaces set"})
}

// exportSnapshot is the data embedded in an exported report.
type exportSnapshot struct {
	GeneratedAt      time.Time           `json:"generatedAt"`
	Status           map[string]any      `json:"status"`
	Images           []scanner.Summary   `json:"images"`
	Cves             []cveOut            `json:"cves"`
	Namespaces       []string            `json:"namespaces"`
	NamedVulns       []namedVuln         `json:"namedVulns"`
	Artifacts        []string            `json:"artifacts"`
	ArtifactsByImage map[string][]string `json:"artifactsByImage"`
}

// buildSnapshot collects the current results for embedding into an export.
func (s *Server) buildSnapshot() exportSnapshot {
	byImage := map[string][]string{}
	for _, res := range s.opts.Store.Snapshot("") {
		if res.Status != scanner.StatusScanned {
			continue
		}
		byImage[res.Image] = s.artifactNames(res.Image, "")
	}
	return exportSnapshot{
		GeneratedAt:      time.Now().UTC(),
		Status:           s.statusPayload(),
		Images:           s.opts.Store.Summaries(),
		Cves:             s.cveRows(),
		Namespaces:       s.namespaceNames(),
		NamedVulns:       s.namedVulnList(),
		Artifacts:        s.artifactNames("", ""),
		ArtifactsByImage: byImage,
	}
}

// ExportHTML renders the SPA as a single self-contained HTML file with the
// current results embedded as JSON, so it can be opened without the server
// (filters work offline against the frozen snapshot).
func (s *Server) ExportHTML() []byte {
	snap := s.buildSnapshot()
	data, err := json.Marshal(snap)
	if err != nil {
		data = []byte("{}")
	}
	// escape "</" so the JSON cannot break out of the <script> element
	data = bytes.ReplaceAll(data, []byte("</"), []byte(`<\/`))
	payload := append([]byte(`<script id="__artifactor_data" type="application/json">`), data...)
	payload = append(payload, []byte("</script>")...)
	return bytes.Replace(s.opts.SPA, []byte(exportMarker), payload, 1)
}

// ExportHTMLExternal renders the SPA referencing the external scan data
// chunk files (see ExportDataFiles) instead of embedding the snapshot
// inline. Unlike fetch(), <script src> tags also load sibling files when
// the report is opened locally via file://.
func (s *Server) ExportHTMLExternal(parts int) []byte {
	tags := make([]string, parts)
	for i := range tags {
		tags[i] = fmt.Sprintf(`<script src="scan-data-%d.js"></script>`, i)
	}
	return bytes.Replace(s.opts.SPA, []byte(exportMarker), []byte(strings.Join(tags, "")), 1)
}

// dataChunkSize bounds the size of each scan data chunk file. It is a var so
// tests can shrink it.
var dataChunkSize = 100 << 20 // ~100 MiB

// dataFile is one exported scan data chunk.
type dataFile struct {
	name string
	data []byte
}

// dataChunk is one chunk of the export snapshot: the cves array is spread
// across chunks (concatenated by the SPA), every other field lives only in
// the first chunk.
type dataChunk struct {
	GeneratedAt      time.Time           `json:"generatedAt,omitempty"`
	Status           map[string]any      `json:"status,omitempty"`
	Images           []scanner.Summary   `json:"images,omitempty"`
	Cves             []cveOut            `json:"cves,omitempty"`
	Namespaces       []string            `json:"namespaces,omitempty"`
	NamedVulns       []namedVuln         `json:"namedVulns,omitempty"`
	Artifacts        []string            `json:"artifacts,omitempty"`
	ArtifactsByImage map[string][]string `json:"artifactsByImage,omitempty"`
}

// ExportDataFiles renders the current results as minified JSON chunks of at
// most dataChunkSize bytes each. Every chunk file assigns one chunk to
// window.__artifactor_data_parts (loaded via <script src>, so it also works
// over file://).
func (s *Server) ExportDataFiles() []dataFile {
	snap := s.buildSnapshot()

	// the non-cves fields are small and serialized once; cve rows are
	// marshaled individually so chunks can be packed by measured size
	base := dataChunk{
		GeneratedAt:      snap.GeneratedAt,
		Status:           snap.Status,
		Images:           snap.Images,
		Namespaces:       snap.Namespaces,
		NamedVulns:       snap.NamedVulns,
		Artifacts:        snap.Artifacts,
		ArtifactsByImage: snap.ArtifactsByImage,
	}
	baseJSON, err := json.Marshal(base)
	if err != nil {
		baseJSON = []byte("{}")
	}

	rows := make([][]byte, 0, len(snap.Cves))
	for _, c := range snap.Cves {
		if row, err := json.Marshal(c); err == nil {
			rows = append(rows, row)
		}
	}

	// pack cve rows into chunks of at most dataChunkSize bytes
	var chunks [][]byte
	start := 0
	size := len(baseJSON) - 1 + len(`,"cves":[]}`) // first chunk carries the base fields
	for i, row := range rows {
		if i > start && size+len(row)+1 > dataChunkSize {
			chunks = append(chunks, assembleDataChunk(baseJSON, rows[start:i], start == 0))
			start = i
			size = len(`{"cves":[]}`)
		}
		size += len(row) + 1
	}
	chunks = append(chunks, assembleDataChunk(baseJSON, rows[start:], start == 0))

	files := make([]dataFile, 0, len(chunks))
	for i, payload := range chunks {
		payload = escapeJS(payload)
		data := append([]byte("window.__artifactor_data_parts=window.__artifactor_data_parts||[];window.__artifactor_data_parts.push("), payload...)
		data = append(data, []byte(");\n")...)
		files = append(files, dataFile{name: fmt.Sprintf("scan-data-%d.js", i), data: data})
	}
	return files
}

// assembleDataChunk merges the base fields (first chunk only) with a slice
// of pre-marshaled cve rows into one minified JSON object.
func assembleDataChunk(baseJSON []byte, rows [][]byte, first bool) []byte {
	var out []byte
	if first {
		out = append(out, baseJSON[:len(baseJSON)-1]...) // strip closing "}"
		out = append(out, `,"cves":[`...)
	} else {
		out = append(out, `{"cves":[`...)
	}
	out = append(out, joinJSONRows(rows)...)
	return append(out, ']', '}')
}

// joinJSONRows concatenates pre-marshaled JSON values with commas.
func joinJSONRows(rows [][]byte) []byte {
	if len(rows) == 0 {
		return nil
	}
	out := append([]byte(nil), rows[0]...)
	for _, r := range rows[1:] {
		out = append(out, ',')
		out = append(out, r...)
	}
	return out
}

// escapeJS keeps a JSON payload a valid JS expression even if the chunk file
// is ever inlined: escape "</" (script breakout) and the U+2028/U+2029 line
// separators (invalid in older JS string literals).
func escapeJS(data []byte) []byte {
	data = bytes.ReplaceAll(data, []byte("</"), []byte(`<\/`))
	data = bytes.ReplaceAll(data, []byte("\u2028"), []byte(`\u2028`))
	data = bytes.ReplaceAll(data, []byte("\u2029"), []byte(`\u2029`))
	return data
}

// GET /api/export downloads the self-contained report.
func (s *Server) handleExport(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="artifactor-report.html"`)
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = w.Write(s.ExportHTML())
}

func (s *Server) handleScan(w http.ResponseWriter, r *http.Request) {
	if s.opts.Scanner == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "scanner not available: " + errString(s.opts.K8sErr)})
		return
	}
	if s.opts.AmLeader != nil && !s.opts.AmLeader() {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "this replica is not the scan leader: scans run on the leader replica"})
		return
	}
	// the scan targets the selected cluster; --from-sbom mode needs none
	var client *k8s.Client
	if s.opts.Mode != "from-sbom" {
		if s.opts.Clusters == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "no cluster available"})
			return
		}
		var err error
		client, err = s.opts.Clusters.SelectedClient()
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": err.Error()})
			return
		}
	}
	// the namespace restriction of this scan: the selector's selection, or
	// the CLI --namespace list when "All namespaces" is selected
	var namespaces []string
	if s.opts.Clusters != nil {
		namespaces = s.opts.Clusters.ScanNamespaces(s.opts.Namespaces)
	}
	scanCtx, cancel := context.WithCancel(context.Background())
	if !s.opts.Store.TryStartScan(cancel) {
		cancel()
		writeJSON(w, http.StatusConflict, map[string]string{"error": "a scan is already running"})
		return
	}
	go func() {
		defer cancel()
		err := s.opts.Scanner.RunOnce(scanCtx, client, namespaces)
		s.opts.Store.FinishScan(scanner.ScanResult(err))
		if err != nil && err != context.Canceled {
			s.opts.Store.SetDBError(err.Error())
		} else if err == nil {
			s.SaveHistory()
		}
	}()
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "scan started"})
}

// POST /api/scan/cancel cancels the running scan (images still being
// scanned go back to the queued state).
func (s *Server) handleCancelScan(w http.ResponseWriter, r *http.Request) {
	if !s.opts.Store.CancelScan() {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "no scan is running"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "canceled"})
}

// POST /api/db/update triggers a forced vulnerability DB update in the
// background (bypassing the 2h update check throttle). Responds 202 when
// started, 409 when an update is already in progress and 503 when DB
// management is not available (exports/tests without a callback).
func (s *Server) handleDBUpdate(w http.ResponseWriter, r *http.Request) {
	if s.opts.RefreshDB == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "vulnerability DB management is not available"})
		return
	}
	if err := s.opts.RefreshDB(); err != nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "started"})
}

/* ---------- VEX documents (startup --vex + uploads via the UI) ---------- */

// vexInfos returns the active VEX documents for the dialog: the startup
// --vex documents first (not removable via the UI), then the uploads.
func (s *Server) vexInfos() []vex.Info {
	infos := []vex.Info{}
	for _, d := range s.opts.VexDocs {
		info, err := vex.InfoFromFile(d.Path, d.Name)
		if err != nil {
			logx.Warnf("vex document %s: %v", d.Path, err)
			continue
		}
		infos = append(infos, info)
	}
	if s.opts.Vex != nil {
		infos = append(infos, s.opts.Vex.List()...)
	}
	return infos
}

// GET /api/vex returns the active VEX documents (name, size, format,
// summary and whether each one can be removed — never the contents).
func (s *Server) handleVexList(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"files": s.vexInfos()})
}

// addVexRequest is the body of POST /api/vex.
type addVexRequest struct {
	Name    string `json:"name"`
	Content string `json:"content"`
}

// maxVexSize bounds the body of POST /api/vex.
const maxVexSize = 1 << 20 // 1 MiB

// applyVexDocs pushes the current VEX set (startup docs + uploads) into the
// scanner and reprocesses the stored matches (no rescan, no DB access).
func (s *Server) applyVexDocs() error {
	docs := append([]scanner.VexDoc(nil), s.opts.VexDocs...)
	if s.opts.Vex != nil {
		docs = append(docs, s.opts.Vex.Docs()...)
	}
	s.opts.Scanner.SetVexDocs(docs)
	return s.opts.Scanner.ReprocessVex()
}

// POST /api/vex registers an uploaded OpenVEX/CSAF document and reprocesses
// the CVE list with it (without re-scanning).
func (s *Server) handleAddVex(w http.ResponseWriter, r *http.Request) {
	if s.opts.Vex == nil || s.opts.Scanner == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "vex management not available"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxVexSize)
	var req addVexRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body: " + err.Error()})
		return
	}
	for _, d := range s.opts.VexDocs {
		if d.Name == req.Name {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "a startup --vex document with this name already exists"})
			return
		}
	}
	info, err := s.opts.Vex.Add(req.Name, []byte(req.Content))
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, vex.ErrDuplicate) {
			status = http.StatusConflict
		}
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	logx.Infof("vex document added: %s (%s, %d bytes)", info.Name, info.Format, info.Size)
	if err := s.applyVexDocs(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "vex reprocess failed: " + err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, info)
}

// DELETE /api/vex/{name} removes an uploaded document and reprocesses the
// CVE list without it.
func (s *Server) handleRemoveVex(w http.ResponseWriter, r *http.Request) {
	if s.opts.Vex == nil || s.opts.Scanner == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "vex management not available"})
		return
	}
	if err := s.opts.Vex.Remove(r.PathValue("name")); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	if err := s.applyVexDocs(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "vex reprocess failed: " + err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "removed"})
}

// GET /api/vex/{name} downloads the contents of a document (an upload or a
// startup --vex file).
func (s *Server) handleVexDownload(w http.ResponseWriter, r *http.Request) {
	if s.opts.Vex == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "vex management not available"})
		return
	}
	name := r.PathValue("name")
	content, err := s.opts.Vex.Content(name)
	if err != nil {
		for _, d := range s.opts.VexDocs {
			if d.Name == name {
				content, err = os.ReadFile(d.Path)
				break
			}
		}
	}
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+strings.ReplaceAll(name, `"`, "")+`"`)
	_, _ = w.Write(content)
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
