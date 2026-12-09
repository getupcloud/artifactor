package scanner

import (
	"slices"
	"testing"

	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/anchore/syft/syft/file"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

func TestCveFromMatchArtifactFields(t *testing.T) {
	m := match.Match{
		Vulnerability: vulnerability.Vulnerability{
			ID:       "CVE-2024-0001",
			Metadata: &vulnerability.Metadata{Severity: "Critical"},
		},
		Package: pkg.Package{
			Name:    "libssl3",
			Version: "3.0.11",
			Type:    syftPkg.DebPkg,
			PURL:    "pkg:deb/debian/libssl3@3.0.11?arch=amd64",
			Locations: file.NewLocationSet(
				file.NewLocation("/usr/lib/x86_64-linux-gnu/libcrypto.so.3"),
				file.NewVirtualLocation("/usr/lib/x86_64-linux-gnu/libssl.so.3", "/usr/lib/x86_64-linux-gnu/libssl.so.3"),
				file.NewLocation("/usr/lib/x86_64-linux-gnu/libcrypto.so.3"), // duplicate
			),
		},
	}
	c := cveFromMatch(m, nil)
	if c.PURL != "pkg:deb/debian/libssl3@3.0.11?arch=amd64" {
		t.Errorf("purl = %q", c.PURL)
	}
	want := []CVEArtifactLocation{
		{Path: "/usr/lib/x86_64-linux-gnu/libcrypto.so.3", Kind: "package"},
		{Path: "/usr/lib/x86_64-linux-gnu/libssl.so.3", Kind: "package"},
	}
	if !slices.Equal(c.Locations, want) {
		t.Errorf("locations = %+v, want %+v", c.Locations, want)
	}
}

func TestLocationKind(t *testing.T) {
	cases := map[syftPkg.Type]string{
		syftPkg.ApkPkg:                "package",
		syftPkg.DebPkg:                "package",
		syftPkg.RpmPkg:                "package",
		syftPkg.AlpmPkg:               "package",
		syftPkg.PortagePkg:            "package",
		syftPkg.BinaryPkg:             "filename",
		syftPkg.JavaPkg:               "filename",
		syftPkg.JenkinsPluginPkg:      "filename",
		syftPkg.LinuxKernelPkg:        "filename",
		syftPkg.LinuxKernelModulePkg:  "filename",
		syftPkg.GraalVMNativeImagePkg: "filename",
		syftPkg.ModelPkg:              "filename",
		syftPkg.PythonPkg:             "metadata",
		syftPkg.CondaPkg:              "metadata",
		syftPkg.Rpkg:                  "metadata",
		syftPkg.NpmPkg:                "path",
		syftPkg.GoModulePkg:           "path",
		syftPkg.GemPkg:                "path",
		syftPkg.RustPkg:               "path",
		syftPkg.UnknownPkg:            "path",
	}
	for typ, want := range cases {
		if got := locationKind(typ); got != want {
			t.Errorf("locationKind(%q) = %q, want %q", typ, got, want)
		}
	}
}

func TestCveFromMatchNoArtifact(t *testing.T) {
	m := match.Match{
		Vulnerability: vulnerability.Vulnerability{
			ID:       "CVE-2024-0002",
			Metadata: &vulnerability.Metadata{Severity: "Medium"},
		},
		Package: pkg.Package{Name: "nginx", Version: "1.25.3"},
	}
	c := cveFromMatch(m, nil)
	if c.PURL != "" {
		t.Errorf("purl = %q, want empty", c.PURL)
	}
	if len(c.Locations) != 0 {
		t.Errorf("locations = %v, want none", c.Locations)
	}
}

func TestCveFromMatchKevEpss(t *testing.T) {
	// KEV + EPSS come from the grype vulnerability metadata.
	m := match.Match{
		Vulnerability: vulnerability.Vulnerability{
			ID: "CVE-2024-0003",
			Metadata: &vulnerability.Metadata{
				Severity:       "Critical",
				KnownExploited: []vulnerability.KnownExploited{{CVE: "CVE-2024-0003"}},
				EPSS:           []vulnerability.EPSS{{CVE: "CVE-2024-0003", EPSS: 0.42, Percentile: 0.87}},
			},
		},
		Package: pkg.Package{Name: "libc", Version: "1.0"},
	}
	c := cveFromMatch(m, nil)
	if !c.KEV {
		t.Error("kev = false, want true")
	}
	if c.EPSS != 0.42 || c.EPSSPercentile != 0.87 {
		t.Errorf("epss = %v/%v, want 0.42/0.87", c.EPSS, c.EPSSPercentile)
	}

	// without metadata (or without EPSS entries) the fields stay zero
	c = cveFromMatch(match.Match{
		Vulnerability: vulnerability.Vulnerability{
			ID:       "CVE-2024-0004",
			Metadata: &vulnerability.Metadata{Severity: "Low"},
		},
		Package: pkg.Package{Name: "zlib", Version: "1.2"},
	}, nil)
	if c.KEV || c.EPSS != 0 || c.EPSSPercentile != 0 {
		t.Errorf("kev/epss = %v/%v/%v, want zero values", c.KEV, c.EPSS, c.EPSSPercentile)
	}
	c = cveFromMatch(match.Match{
		Vulnerability: vulnerability.Vulnerability{ID: "CVE-2024-0005"},
		Package:       pkg.Package{Name: "zlib", Version: "1.2"},
	}, nil)
	if c.KEV || c.EPSS != 0 || c.EPSSPercentile != 0 {
		t.Errorf("nil metadata: kev/epss = %v/%v/%v, want zero values", c.KEV, c.EPSS, c.EPSSPercentile)
	}
}

func TestCveFromMatchCvssAndSeveritySource(t *testing.T) {
	cvss := func(version string, score float64) vulnerability.Cvss {
		return vulnerability.Cvss{
			Source:  "nvd@nist.gov",
			Version: version,
			Vector:  "CVSS:" + version + "/AV:N/AC:L",
			Metrics: vulnerability.CvssMetrics{BaseScore: score},
		}
	}

	// NVD CVE record (non-normalized): the CVSS entries and the severity
	// source are exposed as-is; with no handle the nvd: namespace implies
	// the severity came from the CVSS score.
	m := match.Match{
		Vulnerability: vulnerability.Vulnerability{
			Reference: vulnerability.Reference{ID: "CVE-2026-78663", Namespace: "nvd:cpe"},
			Metadata: &vulnerability.Metadata{
				Namespace: "nvd:cpe",
				Severity:  "Critical",
				Cvss:      []vulnerability.Cvss{cvss("3.1", 9.1), cvss("4.0", 8.5)},
			},
		},
		Package: pkg.Package{Name: "stdlib", Version: "go1.24.2"},
	}
	c := cveFromMatch(m, nil)
	if len(c.Cvss) != 2 {
		t.Fatalf("cvss entries = %d, want 2", len(c.Cvss))
	}
	if c.Cvss[0].Source != "nvd@nist.gov" || c.Cvss[0].Version != "3.1" || c.Cvss[0].BaseScore != 9.1 {
		t.Errorf("cvss[0] = %+v, want nvd@nist.gov 3.1 score 9.1", c.Cvss[0])
	}
	if c.Cvss[0].Vector != "CVSS:3.1/AV:N/AC:L" {
		t.Errorf("cvss[0].vector = %q", c.Cvss[0].Vector)
	}
	if c.SeveritySource == nil || c.SeveritySource.Namespace != "nvd:cpe" || !c.SeveritySource.FromCVSS {
		t.Errorf("severitySource = %+v, want nvd:cpe fromCvss", c.SeveritySource)
	}

	// Normalized match (go advisory swapped for its CVE): no related ref
	// keeps the current ID, so the severity comes from the NVD record's
	// CVSS — the fallback the UI must make visible.
	m = match.Match{
		Vulnerability: vulnerability.Vulnerability{
			Reference: vulnerability.Reference{ID: "CVE-2026-78663", Namespace: "nvd:cpe"},
			RelatedVulnerabilities: []vulnerability.Reference{
				{ID: "GO-2026-0001", Namespace: "github:language:go"},
			},
			Metadata: &vulnerability.Metadata{
				Namespace: "nvd:cpe",
				Severity:  "Critical",
				Cvss:      []vulnerability.Cvss{cvss("3.1", 9.1)},
			},
		},
		Package: pkg.Package{Name: "golang.org/x/net", Version: "v0.45.0"},
	}
	c = cveFromMatch(m, nil)
	if c.SeveritySource == nil || c.SeveritySource.Namespace != "nvd:cpe" || !c.SeveritySource.FromCVSS {
		t.Errorf("normalized severitySource = %+v, want nvd:cpe fromCvss", c.SeveritySource)
	}
	if len(c.Cvss) != 1 || c.Cvss[0].BaseScore != 9.1 {
		t.Errorf("normalized cvss = %+v, want the NVD 9.1 entry", c.Cvss)
	}

	// Distro record with a vendor severity and no CVSS of its own: the
	// source is the distro namespace and the severity is not CVSS-derived.
	m = match.Match{
		Vulnerability: vulnerability.Vulnerability{
			Reference: vulnerability.Reference{ID: "CVE-2024-0001", Namespace: "debian:distro:debian:12"},
			Metadata: &vulnerability.Metadata{
				Namespace: "debian:distro:debian:12",
				Severity:  "high",
			},
		},
		Package: pkg.Package{Name: "libssl3", Version: "3.0.11"},
	}
	c = cveFromMatch(m, nil)
	if c.SeveritySource == nil || c.SeveritySource.Namespace != "debian:distro:debian:12" || c.SeveritySource.FromCVSS {
		t.Errorf("distro severitySource = %+v, want debian:distro:debian:12, not fromCvss", c.SeveritySource)
	}
	if len(c.Cvss) != 0 {
		t.Errorf("distro cvss = %+v, want none", c.Cvss)
	}

	// No metadata at all: severity unknown, no source, no CVSS.
	c = cveFromMatch(match.Match{
		Vulnerability: vulnerability.Vulnerability{
			Reference: vulnerability.Reference{ID: "CVE-2024-0005"},
		},
		Package: pkg.Package{Name: "zlib", Version: "1.2"},
	}, nil)
	if c.Severity != "unknown" || c.SeveritySource != nil || len(c.Cvss) != 0 {
		t.Errorf("no metadata: severity=%q source=%+v cvss=%+v, want unknown/nil/none",
			c.Severity, c.SeveritySource, c.Cvss)
	}
}

func TestCveFromMatchRelatedNvdCvss(t *testing.T) {
	// A distro record without CVSS of its own falls back to the related
	// NVD record (same CVE ID under the nvd:cpe namespace).
	m := match.Match{
		Vulnerability: vulnerability.Vulnerability{
			Reference: vulnerability.Reference{ID: "CVE-2024-0001", Namespace: "debian:distro:debian:12"},
			RelatedVulnerabilities: []vulnerability.Reference{
				{ID: "CVE-2024-0001", Namespace: "nvd:cpe"},
			},
			Metadata: &vulnerability.Metadata{
				Namespace: "debian:distro:debian:12",
				Severity:  "high",
			},
		},
		Package: pkg.Package{Name: "libssl3", Version: "3.0.11"},
	}
	lookups := 0
	lookup := func(ref vulnerability.Reference) *vulnerability.Metadata {
		lookups++
		if ref.ID != "CVE-2024-0001" || ref.Namespace != "nvd:cpe" {
			t.Errorf("lookup ref = %+v, want CVE-2024-0001@nvd:cpe", ref)
		}
		return &vulnerability.Metadata{
			Namespace: "nvd:cpe",
			Severity:  "critical",
			Cvss: []vulnerability.Cvss{{
				Source:  "nvd@nist.gov",
				Version: "3.1",
				Vector:  "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
				Metrics: vulnerability.CvssMetrics{BaseScore: 9.8},
			}},
		}
	}
	c := cveFromMatch(m, lookup)
	if lookups != 1 {
		t.Errorf("lookups = %d, want 1", lookups)
	}
	if len(c.Cvss) != 1 || c.Cvss[0].Version != "3.1" || c.Cvss[0].BaseScore != 9.8 {
		t.Errorf("cvss = %+v, want the related NVD entry", c.Cvss)
	}
	// the severity itself keeps coming from the distro record
	if c.SeveritySource == nil || c.SeveritySource.Namespace != "debian:distro:debian:12" {
		t.Errorf("severitySource = %+v, want the distro namespace", c.SeveritySource)
	}
}
