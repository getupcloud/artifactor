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
	c := cveFromMatch(m)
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
	c := cveFromMatch(m)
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
	c := cveFromMatch(m)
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
	})
	if c.KEV || c.EPSS != 0 || c.EPSSPercentile != 0 {
		t.Errorf("kev/epss = %v/%v/%v, want zero values", c.KEV, c.EPSS, c.EPSSPercentile)
	}
	c = cveFromMatch(match.Match{
		Vulnerability: vulnerability.Vulnerability{ID: "CVE-2024-0005"},
		Package:       pkg.Package{Name: "zlib", Version: "1.2"},
	})
	if c.KEV || c.EPSS != 0 || c.EPSSPercentile != 0 {
		t.Errorf("nil metadata: kev/epss = %v/%v/%v, want zero values", c.KEV, c.EPSS, c.EPSSPercentile)
	}
}
