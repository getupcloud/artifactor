package scanner

import (
	"fmt"
	"strings"
	"sync/atomic"

	"github.com/anchore/go-logger"
	"github.com/anchore/grype/grype"

	"github.com/getupcloud/artifactor/internal/logx"
)

// goSymbolsWarningPrefix is the warning grype emits once per pkg.Provide call
// (i.e. once per image/SBOM) when Go binary packages carry no function
// symbols, so Go vulnerability matching falls back to module granularity.
// We collapse it into a single per-scan warning with a count.
const goSymbolsWarningPrefix = "go binary packages were found but none carry function symbols"

// missingGoSymbolsWarnings counts the suppressed goSymbolsWarningPrefix
// warnings since the last takeMissingGoSymbolsWarnings call.
var missingGoSymbolsWarnings atomic.Int64

// takeMissingGoSymbolsWarnings returns and resets the number of suppressed
// "missing Go symbols" warnings accumulated since the previous take.
func takeMissingGoSymbolsWarnings() int64 {
	return missingGoSymbolsWarnings.Swap(0)
}

// grypeLogAdapter routes grype's library logging (go-logger) through logx so
// the DB download/update messages and their failures respect --log-level.
// grype's own default logger discards everything.
type grypeLogAdapter struct {
	fields []any
}

var _ logger.Logger = grypeLogAdapter{}

func (g grypeLogAdapter) Errorf(format string, args ...any) { logx.Errorf(g.prefix()+format, args...) }
func (g grypeLogAdapter) Error(args ...any)                 { logx.Errorf("%s%s", g.prefix(), fmt.Sprint(args...)) }
func (g grypeLogAdapter) Warnf(format string, args ...any) {
	if msg := fmt.Sprintf(format, args...); strings.HasPrefix(msg, goSymbolsWarningPrefix) {
		missingGoSymbolsWarnings.Add(1)
		return
	}
	logx.Warnf(g.prefix()+format, args...)
}
func (g grypeLogAdapter) Warn(args ...any) {
	if msg := fmt.Sprint(args...); strings.HasPrefix(msg, goSymbolsWarningPrefix) {
		missingGoSymbolsWarnings.Add(1)
		return
	}
	logx.Warnf("%s%s", g.prefix(), fmt.Sprint(args...))
}
func (g grypeLogAdapter) Infof(format string, args ...any)  { logx.Infof(g.prefix()+format, args...) }
func (g grypeLogAdapter) Info(args ...any)                  { logx.Infof("%s%s", g.prefix(), fmt.Sprint(args...)) }
func (g grypeLogAdapter) Debugf(format string, args ...any) { logx.Debugf(g.prefix()+format, args...) }
func (g grypeLogAdapter) Debug(args ...any)                 { logx.Debugf("%s%s", g.prefix(), fmt.Sprint(args...)) }
func (g grypeLogAdapter) Tracef(format string, args ...any) { logx.Debugf(g.prefix()+format, args...) }
func (g grypeLogAdapter) Trace(args ...any)                 { logx.Debugf("%s%s", g.prefix(), fmt.Sprint(args...)) }

func (g grypeLogAdapter) WithFields(fields ...any) logger.MessageLogger {
	return grypeLogAdapter{fields: append(append([]any{}, g.fields...), fields...)}
}

func (g grypeLogAdapter) Nested(fields ...any) logger.Logger {
	return g.WithFields(fields...).(grypeLogAdapter)
}

// prefix renders the accumulated logrus-style key/value fields.
func (g grypeLogAdapter) prefix() string {
	if len(g.fields) == 0 {
		return ""
	}
	parts := make([]string, 0, len(g.fields)/2+1)
	for i := 0; i+1 < len(g.fields); i += 2 {
		parts = append(parts, fmt.Sprintf("%v=%v", g.fields[i], g.fields[i+1]))
	}
	if len(g.fields)%2 == 1 {
		parts = append(parts, fmt.Sprintf("%v", g.fields[len(g.fields)-1]))
	}
	return strings.Join(parts, " ") + ": "
}

// installGrypeLogger routes grype's internal logging through logx. It is
// idempotent and called whenever a DB curator is prepared.
func installGrypeLogger() {
	grype.SetLogger(grypeLogAdapter{})
}
