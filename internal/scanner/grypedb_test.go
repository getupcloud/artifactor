package scanner

import (
	"bytes"
	"log"
	"strings"
	"testing"
	"time"

	"github.com/wagoodman/go-progress"
)

// stagedProgress builds a StagedProgressable around the given stage and a
// Manual progressable (the same shape the grype curator publishes).
func stagedProgress(stage string, manual *progress.Manual) progress.StagedProgressable {
	return progress.StagedProgressable(&struct {
		progress.Stager
		progress.Progressable
	}{Stager: progress.NewAtomicStage(stage), Progressable: manual})
}

// captureLogs redirects the stdlib log output (what logx writes to) into a
// buffer for the duration of the test.
func captureLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	old := log.Writer()
	buf := &bytes.Buffer{}
	log.SetOutput(buf)
	t.Cleanup(func() { log.SetOutput(old) })
	return buf
}

func TestLogDBUpdateStages(t *testing.T) {
	oldInterval := dbUpdateStagePollInterval
	dbUpdateStagePollInterval = 10 * time.Millisecond
	t.Cleanup(func() { dbUpdateStagePollInterval = oldInterval })

	buf := captureLogs(t)

	// hydration completes while the stage is still "hydrating": the start
	// message is logged and, once the update completes, the elapsed time
	manual := progress.NewManual(1)
	prog := stagedProgress("hydrating", manual)
	stop := make(chan struct{})
	go func() {
		time.Sleep(100 * time.Millisecond)
		manual.SetCompleted()
	}()
	logDBUpdateStages(prog, stop)

	out := buf.String()
	if !strings.Contains(out, "hydrating vulnerability database ...") {
		t.Fatalf("missing hydrating message: %q", out)
	}
	if !strings.Contains(out, "vulnerability DB hydrated in") {
		t.Fatalf("missing hydrated message: %q", out)
	}
}

func TestLogDBUpdateStagesStageTransition(t *testing.T) {
	oldInterval := dbUpdateStagePollInterval
	dbUpdateStagePollInterval = 10 * time.Millisecond
	t.Cleanup(func() { dbUpdateStagePollInterval = oldInterval })

	buf := captureLogs(t)

	// the curator moves on from "hydrating" to "hashing" before the update
	// completes: the elapsed time is logged at the transition
	manual := progress.NewManual(1)
	stage := progress.NewAtomicStage("hydrating")
	prog := progress.StagedProgressable(&struct {
		progress.Stager
		progress.Progressable
	}{Stager: stage, Progressable: manual})
	stop := make(chan struct{})
	go func() {
		time.Sleep(100 * time.Millisecond)
		stage.Set("hashing")
		time.Sleep(50 * time.Millisecond)
		manual.SetCompleted()
	}()
	logDBUpdateStages(prog, stop)

	out := buf.String()
	if !strings.Contains(out, "hydrating vulnerability database ...") {
		t.Fatalf("missing hydrating message: %q", out)
	}
	if !strings.Contains(out, "vulnerability DB hydrated in") {
		t.Fatalf("missing hydrated message: %q", out)
	}
	// the elapsed time is logged exactly once (at the stage transition)
	if n := strings.Count(out, "vulnerability DB hydrated in"); n != 1 {
		t.Fatalf("hydrated message count = %d, want 1: %q", n, out)
	}
}
