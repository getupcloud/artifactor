// Package metrics exposes the scan store and artifactor's own health as
// Prometheus metrics, served on a dedicated HTTP endpoint (GET /metrics)
// with a listen address separate from the SPA server (--metrics-listen,
// defaults 0.0.0.0:9090). The exposition is built with
// github.com/prometheus/client_golang: the store-derived series are
// gathered on every scrape by a custom collector (no cache — always the
// current state of the store), alongside the standard Go runtime/process
// collectors and the event-driven self-health instruments owned by the
// store.
package metrics

import (
	"fmt"
	"net"
	"net/http"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/getupcloud/artifactor/internal/k8s"
	"github.com/getupcloud/artifactor/internal/scanner"
)

// Default listen parts of --metrics-listen: every interface, port 9090.
const (
	DefaultIP   = "0.0.0.0"
	DefaultPort = "9090"
)

// ParseListen normalizes a --metrics-listen value into a listen address of
// the form "[ip]:port". The IP and the port are both optional (defaults
// DefaultIP and DefaultPort): accepted forms are "ip:port", ":port", "port",
// "ip", "[ipv6]:port", "[ipv6]" and a bare IPv6 address. An invalid port
// (not numeric or outside 0-65535) returns an error.
func ParseListen(s string) (string, error) {
	s = strings.TrimSpace(s)
	host, port := DefaultIP, DefaultPort
	switch {
	case s == "":
		// both defaults
	case strings.HasPrefix(s, "["):
		// bracketed IPv6: [::1] or [::1]:9091
		end := strings.Index(s, "]")
		if end < 0 {
			return "", fmt.Errorf("invalid listen address %q (missing closing bracket)", s)
		}
		host = s[1:end]
		if rest := s[end+1:]; rest != "" {
			if !strings.HasPrefix(rest, ":") {
				return "", fmt.Errorf("invalid listen address %q (unexpected text after %q)", s, s[:end+1])
			}
			port = rest[1:]
		}
	default:
		switch strings.Count(s, ":") {
		case 0:
			// no colon: a bare port (all digits) or an IP/hostname alone
			if isDigits(s) {
				port = s
			} else {
				host = s
			}
		case 1:
			// "ip:port" or ":port" (host may be empty)
			var err error
			host, port, err = net.SplitHostPort(s)
			if err != nil {
				return "", fmt.Errorf("invalid listen address %q: %v", s, err)
			}
		default:
			// bare IPv6 address (a port would need brackets)
			host = s
		}
	}
	if host == "" {
		host = DefaultIP
	}
	if port == "" {
		port = DefaultPort
	}
	if !validPort(port) {
		return "", fmt.Errorf("invalid metrics port %q (must be a number between 0 and 65535)", port)
	}
	return net.JoinHostPort(host, port), nil
}

// isDigits reports whether s is non-empty and composed only of digits.
func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// validPort reports whether p is a numeric port in the range 0-65535.
func validPort(p string) bool {
	n, err := strconv.Atoi(p)
	return err == nil && n >= 0 && n <= 65535
}

// splitImageRef splits a container image reference into the repository URL
// (without tag and digest) and the tag. A digest suffix (@sha256:...) is
// dropped; the tag is the part after the last ":" following the last "/",
// so a ":" inside a registry port (registry:5000/...) is not taken as the
// tag separator.
func splitImageRef(ref string) (name, tag string) {
	if i := strings.Index(ref, "@"); i >= 0 {
		ref = ref[:i]
	}
	name = ref
	slash := strings.LastIndex(ref, "/")
	if j := strings.LastIndex(ref[slash+1:], ":"); j >= 0 {
		j += slash + 1
		name = ref[:j]
		tag = ref[j+1:]
	}
	return name, tag
}

// Handler serves the Prometheus metrics of the scan store and of artifactor
// itself (self-health).
type Handler struct {
	registry *prometheus.Registry
}

// New returns a metrics handler whose exposition is gathered on every
// scrape (no cache: the store-derived series always reflect the store as it
// is at request time). cveDetail enables the per-CVE series
// (artifactor_image_cve and artifactor_image_cve_vex_suppressed); when
// disabled, only the aggregated artifactor_image_vulnerabilities counts are
// rendered — enough for dashboards and alerts, at a much lower cardinality.
// version labels the artifactor_build_info gauge.
func New(store *scanner.Store, cveDetail bool, version string) *Handler {
	registry := prometheus.NewRegistry()
	registry.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		buildInfoGauge(version),
		&storeCollector{store: store, cveDetail: cveDetail},
	)
	registry.MustRegister(store.MetricsCollectors()...)
	return &Handler{registry: registry}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/metrics" {
		http.NotFound(w, r)
		return
	}
	promhttp.HandlerFor(h.registry, promhttp.HandlerOpts{}).ServeHTTP(w, r)
}

// buildInfoGauge is artifactor_build_info{version,goversion} = 1.
func buildInfoGauge(version string) *prometheus.GaugeVec {
	g := prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "artifactor_build_info",
		Help: "Build information of the artifactor binary (1 = present).",
	}, []string{"version", "goversion"})
	g.WithLabelValues(version, runtime.Version()).Set(1)
	return g
}

// storeCollector gathers the scrape-time series derived from the store: the
// per-image artifactor_image_* metrics (same names, labels and semantics as
// the previous hand-written exposition) and the self-health gauges read
// from the store state (scan in progress, last successful scan, registry
// error ratios of the last run, grype DB built timestamp). Descriptor label
// orders are alphabetical so the exposition is deterministic.
type storeCollector struct {
	store     *scanner.Store
	cveDetail bool
}

var (
	imageStatusDesc = prometheus.NewDesc("artifactor_image_status",
		"Scan status of each container image known to artifactor, per workload instance (1 = the image is in this state; namespace/kind/object identify the workload running it, empty when there is none).",
		[]string{"image", "kind", "namespace", "object", "status", "tag"}, nil)
	imageVulnsDesc = prometheus.NewDesc("artifactor_image_vulnerabilities",
		"Count of distinct CVEs of a scanned container image, per workload instance, bucketed by severity, whether a known fix exists (fixed=\"true\"/\"false\") and whether the CVE is in CISA's Known Exploited Vulnerabilities catalog (kev=\"true\"/\"false\"). VEX-suppressed CVEs are excluded.",
		[]string{"fixed", "kev", "image", "kind", "namespace", "object", "severity", "tag"}, nil)
	imageCVEDesc = prometheus.NewDesc("artifactor_image_cve",
		"CVE found in a scanned container image, per workload instance running it (1 = present).",
		[]string{"cve", "image", "kind", "namespace", "object", "severity", "tag"}, nil)
	imageVexDesc = prometheus.NewDesc("artifactor_image_cve_vex_suppressed",
		"CVE of a scanned container image suppressed by a VEX document (not_affected or fixed; 1 = present). These do not appear in artifactor_image_cve, so they do not fire alerts.",
		[]string{"cve", "image", "tag", "vex_status"}, nil)
	imageLastScanDesc = prometheus.NewDesc("artifactor_image_last_scan_timestamp_seconds",
		"Last successful scan time of each scanned container image, in Unix seconds (no series = never scanned).",
		[]string{"image", "tag"}, nil)
	scanInProgressDesc = prometheus.NewDesc("artifactor_scan_in_progress",
		"Whether a scan run is in progress (1) or idle (0).", nil, nil)
	lastSuccessfulScanDesc = prometheus.NewDesc("artifactor_last_successful_scan_timestamp_seconds",
		"Time of the last scan run that completed successfully, in Unix seconds (no series = never succeeded).", nil, nil)
	registryErrorRatioDesc = prometheus.NewDesc("artifactor_registry_scan_error_ratio",
		"Registry access error rate of the last scan run, per registry (0..1).",
		[]string{"registry"}, nil)
	grypeDBBuiltDesc = prometheus.NewDesc("artifactor_grype_db_built_timestamp_seconds",
		"Build timestamp of the grype vulnerability database in use, in Unix seconds (no series = unknown).", nil, nil)
)

func (c *storeCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- imageStatusDesc
	ch <- imageVulnsDesc
	ch <- imageCVEDesc
	ch <- imageVexDesc
	ch <- imageLastScanDesc
	ch <- scanInProgressDesc
	ch <- lastSuccessfulScanDesc
	ch <- registryErrorRatioDesc
	ch <- grypeDBBuiltDesc
}

func (c *storeCollector) Collect(ch chan<- prometheus.Metric) {
	for _, res := range c.store.Snapshot("") {
		name, tag := splitImageRef(res.Image)
		// CVEs suppressed by a VEX document (not_affected/fixed) do not
		// count for the alerts: they are rendered in the separate
		// artifactor_image_cve_vex_suppressed gauge instead.
		suppressed, cves := splitVexSuppressed(res.Cves)
		counts := vulnerabilityCounts(cves)
		// one series per workload instance; images without instances
		// (--from-sbom) still get a series with empty object labels
		insts := res.Instances
		if len(insts) == 0 {
			insts = []k8s.Instance{{}}
		}
		for _, inst := range insts {
			kind, object := splitController(inst.Controller)
			ch <- prometheus.MustNewConstMetric(imageStatusDesc, prometheus.GaugeValue, 1,
				name, kind, inst.Namespace, object, res.Status, tag)
			for _, vc := range counts {
				ch <- prometheus.MustNewConstMetric(imageVulnsDesc, prometheus.GaugeValue, float64(vc.count),
					vc.fixed, vc.kev, name, kind, inst.Namespace, object, vc.severity, tag)
			}
			if c.cveDetail {
				for _, cve := range cves {
					ch <- prometheus.MustNewConstMetric(imageCVEDesc, prometheus.GaugeValue, 1,
						cve.ID, name, kind, inst.Namespace, object, cve.Severity, tag)
				}
			}
		}
		if c.cveDetail {
			for _, cve := range suppressed {
				ch <- prometheus.MustNewConstMetric(imageVexDesc, prometheus.GaugeValue, 1,
					cve.ID, name, tag, cve.VexStatus)
			}
		}
		if res.ScannedAt != nil {
			ch <- prometheus.MustNewConstMetric(imageLastScanDesc, prometheus.GaugeValue, float64(res.ScannedAt.Unix()),
				name, tag)
		}
	}
	inProgress := 0.0
	if c.store.IsScanning() {
		inProgress = 1
	}
	ch <- prometheus.MustNewConstMetric(scanInProgressDesc, prometheus.GaugeValue, inProgress)
	if t := c.store.LastSuccessfulScan(); t != nil {
		ch <- prometheus.MustNewConstMetric(lastSuccessfulScanDesc, prometheus.GaugeValue, float64(t.Unix()))
	}
	for _, rs := range c.store.Stats().Registries {
		ch <- prometheus.MustNewConstMetric(registryErrorRatioDesc, prometheus.GaugeValue, rs.ErrorRate, rs.Registry)
	}
	if t := c.store.GrypeDBBuilt(); t != nil {
		ch <- prometheus.MustNewConstMetric(grypeDBBuiltDesc, prometheus.GaugeValue, float64(t.Unix()))
	}
}

// vulnCount is one severity/fixed/kev bucket of the
// artifactor_image_vulnerabilities metric.
type vulnCount struct {
	severity string
	fixed    string
	kev      string
	count    int
}

// vulnerabilityCounts aggregates the CVE matches of an image into distinct
// CVE counts bucketed by severity, fixability and KEV membership. Per CVE
// ID the highest severity wins (as in the API/UI), fixed is "true" when ANY
// match of the CVE has a known fix (a fix in one package is actionable even
// when the kept match has none), and kev is "true" when ANY match is in the
// KEV catalog. Matches suppressed by a VEX document are excluded, exactly
// like in artifactor_image_cve.
func vulnerabilityCounts(cves []scanner.CVE) []vulnCount {
	type keptCVE struct {
		severity string
		fixed    bool
		kev      bool
	}
	byID := make(map[string]keptCVE, len(cves))
	for _, c := range cves {
		if c.VexStatus != "" {
			continue
		}
		entry := byID[c.ID]
		if entry.severity == "" || severityRank(c.Severity) < severityRank(entry.severity) {
			entry.severity = c.Severity
		}
		entry.fixed = entry.fixed || len(c.FixedIn) > 0
		entry.kev = entry.kev || c.KEV
		byID[c.ID] = entry
	}
	buckets := map[[3]string]int{}
	for _, entry := range byID {
		fixed := "false"
		if entry.fixed {
			fixed = "true"
		}
		kev := "false"
		if entry.kev {
			kev = "true"
		}
		buckets[[3]string{entry.severity, fixed, kev}]++
	}
	out := make([]vulnCount, 0, len(buckets))
	for key, count := range buckets {
		out = append(out, vulnCount{severity: key[0], fixed: key[1], kev: key[2], count: count})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].severity != out[j].severity {
			return severityRank(out[i].severity) < severityRank(out[j].severity)
		}
		if out[i].fixed != out[j].fixed {
			return out[i].fixed < out[j].fixed
		}
		return out[i].kev < out[j].kev
	})
	return out
}

// splitVexSuppressed partitions the CVE matches of an image into
// VEX-suppressed (VexStatus set: not_affected/fixed) and ordinary CVEs.
// Each partition is deduplicated per CVE ID separately: a CVE whose
// matches are all suppressed leaves artifactor_image_cve entirely, while
// one with both suppressed and unsuppressed matches keeps the
// unsuppressed entry (so it still fires alerts).
func splitVexSuppressed(cves []scanner.CVE) (suppressed, ordinary []scanner.CVE) {
	var s, o []scanner.CVE
	for _, c := range cves {
		if c.VexStatus != "" {
			s = append(s, c)
		} else {
			o = append(o, c)
		}
	}
	return dedupeCVEs(s), dedupeCVEs(o)
}

// dedupeCVEs collapses the CVE matches of one image into one entry per CVE
// ID. A CVE can match several packages of the same image and res.Cves holds
// one entry per (CVE, package) match; since the sample labels do not carry
// the package (that would multiply cardinality), rendering one sample per
// match would emit duplicate series, which Prometheus rejects. When the
// matches of the same CVE disagree, the highest severity wins. The order of
// the first occurrence is kept; the exposition is sorted later anyway.
func dedupeCVEs(cves []scanner.CVE) []scanner.CVE {
	if len(cves) < 2 {
		return cves
	}
	type keptCVE struct {
		index int
		rank  int
	}
	kept := make(map[string]keptCVE, len(cves))
	out := make([]scanner.CVE, 0, len(cves))
	for _, c := range cves {
		rank := severityRank(c.Severity)
		if prev, ok := kept[c.ID]; ok {
			if rank < prev.rank {
				out[prev.index] = c
				kept[c.ID] = keptCVE{index: prev.index, rank: rank}
			}
			continue
		}
		kept[c.ID] = keptCVE{index: len(out), rank: rank}
		out = append(out, c)
	}
	return out
}

// severityRank maps a severity to its position in scanner.SeverityOrder
// (critical first); unknown severities rank last, as in the API/UI.
func severityRank(sev string) int {
	for i, s := range scanner.SeverityOrder {
		if s == sev {
			return i
		}
	}
	return len(scanner.SeverityOrder)
}

// splitController splits a controller reference of the form "kind/name"
// (as recorded by the discovery, e.g. "deployment/api") into the kind and
// object name; a reference without "/" yields an empty kind.
func splitController(controller string) (kind, object string) {
	if i := strings.Index(controller, "/"); i >= 0 {
		return controller[:i], controller[i+1:]
	}
	return "", ""
}
