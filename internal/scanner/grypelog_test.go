package scanner

import (
	"bytes"
	"log"
	"os"
	"strings"
	"testing"

	"github.com/getupcloud/artifactor/internal/logx"
)

func TestGrypeLogAdapter(t *testing.T) {
	var buf bytes.Buffer
	oldFlags := log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	t.Cleanup(func() {
		log.SetOutput(os.Stderr)
		log.SetFlags(oldFlags)
		logx.Set(logx.LevelInfo)
	})

	g := grypeLogAdapter{}

	// info passes at the default level
	g.Infof("downloading %s", "db")
	if !strings.Contains(buf.String(), "downloading db") {
		t.Errorf("info not forwarded: %q", buf.String())
	}

	// logrus-style fields render as key=value pairs
	g.WithFields("url", "https://x", "time", "1s").Warnf("slow")
	if !strings.Contains(buf.String(), "WARNING: url=https://x time=1s: slow") {
		t.Errorf("fields not rendered: %q", buf.String())
	}

	// debug and trace are dropped at the default level
	buf.Reset()
	g.Debugf("hidden debug")
	g.Tracef("hidden trace")
	if buf.Len() != 0 {
		t.Errorf("debug/trace leaked at info level: %q", buf.String())
	}

	// errors always pass
	buf.Reset()
	g.Errorf("boom %d", 1)
	if !strings.Contains(buf.String(), "ERROR: boom 1") {
		t.Errorf("error not forwarded: %q", buf.String())
	}
}

func TestGrypeLogAdapterCollapsesMissingGoSymbolsWarning(t *testing.T) {
	takeMissingGoSymbolsWarnings() // reset the global counter

	var buf bytes.Buffer
	oldFlags := log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	t.Cleanup(func() {
		log.SetOutput(os.Stderr)
		log.SetFlags(oldFlags)
		logx.Set(logx.LevelInfo)
	})

	g := grypeLogAdapter{}

	// the exact grype warning is counted and suppressed (Warn and Warnf)
	g.Warn("go binary packages were found but none carry function symbols; go vulnerability matching falls back to module granularity and may report false positives. if scanning an SBOM, regenerate it with symbol capture enabled for more precise results.")
	g.Warnf("%s; second phrasing", goSymbolsWarningPrefix)
	if got := takeMissingGoSymbolsWarnings(); got != 2 {
		t.Errorf("missing-go-symbols warnings counted = %d, want 2", got)
	}
	if strings.Contains(buf.String(), "function symbols") {
		t.Errorf("suppressed warning leaked through: %q", buf.String())
	}

	// the counter was reset by the take
	if got := takeMissingGoSymbolsWarnings(); got != 0 {
		t.Errorf("take did not reset the counter: got %d", got)
	}

	// other warnings pass through and are not counted
	buf.Reset()
	g.Warnf("registry slow %d", 1)
	if !strings.Contains(buf.String(), "registry slow 1") {
		t.Errorf("unrelated warning not forwarded: %q", buf.String())
	}
	if got := takeMissingGoSymbolsWarnings(); got != 0 {
		t.Errorf("unrelated warning counted: %d", got)
	}
}
