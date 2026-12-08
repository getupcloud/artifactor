package scanner

import (
	"testing"

	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
)

func TestIsPseudoVersion(t *testing.T) {
	cases := []struct {
		version string
		want    bool
	}{
		{"v0.0.0-20260710050435-424d125775cd", true},
		{"v0.0.0-20240101000000-abcdef123456", true},
		{"v1.14.6", false},
		{"v1.14.7", false},
		{"(devel)", false},
		{"", false},
	}
	for _, c := range cases {
		if got := isPseudoVersion(c.version); got != c.want {
			t.Errorf("isPseudoVersion(%q) = %v, want %v", c.version, got, c.want)
		}
	}
}

func TestIsDevelVersion(t *testing.T) {
	cases := []struct {
		version string
		want    bool
	}{
		{"(devel)", true},
		{"(devel) built with go1.24", true},
		{"v1.14.6", false},
		{"v0.0.0-20260710050435-424d125775cd", false},
		{"", false},
	}
	for _, c := range cases {
		if got := isDevelVersion(c.version); got != c.want {
			t.Errorf("isDevelVersion(%q) = %v, want %v", c.version, got, c.want)
		}
	}
}

func TestUnevaluatedGoMainModules(t *testing.T) {
	build := func(name, version string, mainModule string) pkg.Package {
		return pkg.Package{
			Name:    name,
			Version: version,
			Type:    pkg.GoModulePkg,
			Metadata: pkg.GolangBinaryBuildinfoEntry{
				MainModule: mainModule,
			},
		}
	}
	newSBOM := func(pkgs ...pkg.Package) sbom.SBOM {
		return sbom.SBOM{Artifacts: sbom.Artifacts{Packages: pkg.NewCollection(pkgs...)}}
	}

	cases := []struct {
		name        string
		allowPseudo bool
		sbo         sbom.SBOM
		wantNames   []string
		wantReason  string
	}{
		{
			name:        "main module pseudo-version flagged when disabled",
			allowPseudo: false,
			sbo: newSBOM(
				build("github.com/coredns/coredns", "v0.0.0-20260710050435-424d125775cd", "github.com/coredns/coredns"),
			),
			wantNames:  []string{"github.com/coredns/coredns"},
			wantReason: "main module with pseudo-version",
		},
		{
			name:        "main module pseudo-version matched when enabled",
			allowPseudo: true,
			sbo: newSBOM(
				build("github.com/coredns/coredns", "v0.0.0-20260710050435-424d125775cd", "github.com/coredns/coredns"),
			),
			wantNames: nil,
		},
		{
			name:        "main module devel flagged with the flag enabled",
			allowPseudo: true,
			sbo: newSBOM(
				build("github.com/acme/app", "(devel)", "github.com/acme/app"),
			),
			wantNames:  []string{"github.com/acme/app"},
			wantReason: "main module built from source ((devel))",
		},
		{
			name:        "main module semver version never flagged",
			allowPseudo: false,
			sbo: newSBOM(
				build("github.com/coredns/coredns", "v1.14.6", "github.com/coredns/coredns"),
			),
			wantNames: nil,
		},
		{
			name:        "dependency pseudo-version never flagged",
			allowPseudo: false,
			sbo: newSBOM(
				build("golang.org/x/net", "v0.0.0-20250101000000-abcdef123456", "github.com/coredns/coredns"),
			),
			wantNames: nil,
		},
		{
			name:        "package without main module metadata never flagged",
			allowPseudo: false,
			sbo: newSBOM(
				build("golang.org/x/net", "v0.0.0-20250101000000-abcdef123456", ""),
			),
			wantNames: nil,
		},
		{
			name:        "non-go packages never flagged",
			allowPseudo: false,
			sbo: newSBOM(
				pkg.Package{Name: "busybox", Version: "v0.0.0-1", Type: pkg.ApkPkg},
			),
			wantNames: nil,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := unevaluatedGoMainModules(c.sbo, c.allowPseudo)
			if len(got) != len(c.wantNames) {
				t.Fatalf("unevaluatedGoMainModules() = %v, want %v", got, c.wantNames)
			}
			for i, entry := range got {
				if entry.Name != c.wantNames[i] {
					t.Errorf("entry[%d].Name = %q, want %q", i, entry.Name, c.wantNames[i])
				}
				if c.wantReason != "" && entry.Reason != c.wantReason {
					t.Errorf("entry[%d].Reason = %q, want %q", i, entry.Reason, c.wantReason)
				}
			}
		})
	}
}

func TestUnevaluatedSummary(t *testing.T) {
	if got := unevaluatedSummary(nil); got != "" {
		t.Errorf("unevaluatedSummary(nil) = %q, want empty", got)
	}
	got := unevaluatedSummary([]UnevaluatedPackage{{Name: "a"}, {Name: "b"}})
	if got != ", 2 package(s) not evaluated" {
		t.Errorf("unevaluatedSummary(2) = %q", got)
	}
}
