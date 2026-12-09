package scanner

import (
	"testing"

	"github.com/anchore/syft/syft/cataloging"
)

// TestCreateSBOMConfigGoSymbols checks that the Go symbol capture of the
// syft cataloger configuration follows the --go-symbols flag: all when
// enabled (the grype CLI behavior), none (the syft library default) when
// disabled.
func TestCreateSBOMConfigGoSymbols(t *testing.T) {
	off := createSBOMConfig(false)
	if off.Packages.Golang.CaptureSymbols != cataloging.SymbolScopeNone {
		t.Errorf("goSymbols=false: CaptureSymbols = %q, want %q", off.Packages.Golang.CaptureSymbols, cataloging.SymbolScopeNone)
	}

	on := createSBOMConfig(true)
	if on.Packages.Golang.CaptureSymbols != cataloging.SymbolScopeAll {
		t.Errorf("goSymbols=true: CaptureSymbols = %q, want %q", on.Packages.Golang.CaptureSymbols, cataloging.SymbolScopeAll)
	}
}
