package connectorruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
	"time"

	transcript "github.com/HaikeiLabs/kei-connector-runtime/internal/transcript"
	"github.com/google/uuid"
)

func TestDrainTranscriptSourcesPrioritizesRetirementAndFlushesWithinOneCycle(t *testing.T) {
	backlogPath := filepath.Join(t.TempDir(), "backlog")
	backlog, err := transcript.NewDurableBacklog(backlogPath, 1, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	source, err := transcript.NewPushSource(backlog)
	if err != nil {
		t.Fatal(err)
	}
	sdkDir := filepath.Join(backlogPath, "sdk")
	if err := os.MkdirAll(sdkDir, 0700); err != nil {
		t.Fatal(err)
	}
	openTail := "0193f6a2-7c1f-7d10-8a11-2b3c4d5e6f70"
	closedA := "0193f6a2-7c1f-7d10-8a11-2b3c4d5e6f71"
	retiring := "0193f6a2-7c1f-7d10-8a11-2b3c4d5e6f72"
	closedB := "0193f6a2-7c1f-7d10-8a11-2b3c4d5e6f73"
	for _, run := range []struct {
		id     string
		closed bool
		retire bool
	}{{openTail, false, false}, {closedA, true, false}, {retiring, false, true}, {closedB, true, false}} {
		cursor := `{"epoch":1,"last_accepted_record_seq":1,"closed":` + boolText(run.closed) + `,"idle_retiring":` + boolText(run.retire) + `}`
		checkpoint := `{"epoch":1,"last_accepted_record_seq":1,"closed":` + boolText(run.closed) + `,"idle_retiring":` + boolText(run.retire) + `}`
		for path, data := range map[string]string{
			filepath.Join(sdkDir, run.id+".jsonl"):           "{}\n",
			filepath.Join(sdkDir, run.id+".cursor.json"):     cursor,
			filepath.Join(sdkDir, run.id+".checkpoint.json"): checkpoint,
		} {
			if err := os.WriteFile(path, []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	var processed []string
	var events []string
	flushes := 0
	start := time.Now()
	var sweep transcriptDrainSweep
	more, err := drainTranscriptSources(context.Background(), source, backlog, &sweep,
		func(runID string) error {
			processed = append(processed, runID)
			events = append(events, "process:"+runID)
			if err := os.Remove(filepath.Join(sdkDir, runID+".jsonl")); err != nil {
				return err
			}
			return os.WriteFile(filepath.Join(backlogPath, "item-"+runID+".json"), []byte("{}"), 0600)
		},
		func() error {
			flushes++
			events = append(events, "flush")
			files, err := os.ReadDir(backlogPath)
			if err != nil {
				return err
			}
			for _, file := range files {
				if !file.IsDir() && filepath.Ext(file.Name()) == ".json" {
					if err := os.Remove(filepath.Join(backlogPath, file.Name())); err != nil {
						return err
					}
				}
			}
			return nil
		})
	if err != nil || more {
		t.Fatalf("drain cycle more=%v err=%v", more, err)
	}
	if elapsed := time.Since(start); elapsed >= 2*time.Second {
		t.Fatalf("drain waited for worker tick: elapsed=%v", elapsed)
	}
	if !reflect.DeepEqual(processed, []string{closedA, retiring, closedB, openTail}) {
		t.Fatalf("process order=%v; closed/retiring sources must precede open tails", processed)
	}
	if flushes != len(processed) {
		t.Fatalf("over-cap slot required %d flushes for %d source runs", flushes, len(processed))
	}
	var wantEvents []string
	for _, runID := range processed {
		wantEvents = append(wantEvents, "process:"+runID, "flush")
	}
	if !reflect.DeepEqual(events, wantEvents) {
		t.Fatalf("useful sealed work was not flushed before the next source: events=%v want=%v", events, wantEvents)
	}
}

func TestDrainTranscriptSourcesContinuesPast520BlockedRuns(t *testing.T) {
	backlogPath := filepath.Join(t.TempDir(), "backlog")
	backlog, err := transcript.NewDurableBacklog(backlogPath, 4<<20, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	source, err := transcript.NewPushSource(backlog)
	if err != nil {
		t.Fatal(err)
	}
	sdkDir := filepath.Join(backlogPath, "sdk")
	if err := os.MkdirAll(sdkDir, 0700); err != nil {
		t.Fatal(err)
	}
	ids := make([]string, transcriptWorkerMaxRunAttempts+9)
	for i := range ids {
		id, err := uuid.NewV7()
		if err != nil {
			t.Fatal(err)
		}
		ids[i] = id.String()
	}
	sort.Strings(ids)
	ready := ids[len(ids)-1]
	for _, id := range ids {
		writeWorkerRun(t, sdkDir, id, true, false)
	}
	var processed []string
	flush := func() error {
		files, err := os.ReadDir(backlogPath)
		if err != nil {
			return err
		}
		for _, file := range files {
			if !file.IsDir() && filepath.Ext(file.Name()) == ".json" {
				if err := os.Remove(filepath.Join(backlogPath, file.Name())); err != nil {
					return err
				}
			}
		}
		return nil
	}
	process := func(runID string) error {
		processed = append(processed, runID)
		if runID != ready {
			return nil // an unacknowledged closed run makes no progress.
		}
		if err := os.Remove(filepath.Join(sdkDir, runID+".jsonl")); err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(backlogPath, "ready.json"), []byte("{}"), 0600)
	}
	var sweep transcriptDrainSweep
	more, err := drainTranscriptSources(context.Background(), source, backlog, &sweep, process, flush)
	if err != nil || !more || len(processed) != transcriptWorkerMaxRunAttempts {
		t.Fatalf("first bounded cycle more=%v continuation=%s attempts=%d err=%v", more, sweep.ContinuationID, len(processed), err)
	}
	if sweep.ContinuationID != ids[transcriptWorkerMaxRunAttempts] {
		t.Fatalf("continuation=%s, want next unattempted run %s", sweep.ContinuationID, ids[transcriptWorkerMaxRunAttempts])
	}
	processed = nil
	more, err = drainTranscriptSources(context.Background(), source, backlog, &sweep, process, flush)
	if err != nil {
		t.Fatal(err)
	}
	readySeen := false
	for _, id := range processed {
		if id == ready {
			readySeen = true
			break
		}
	}
	if !readySeen {
		t.Fatalf("ready run after 520 blocked sources starved: attempts=%d next=%s", len(processed), sweep.ContinuationID)
	}
	if _, err := os.Stat(filepath.Join(sdkDir, ready+".jsonl")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ready run was not drained: %v", err)
	}
}

func TestDrainTranscriptSourcesBacksOffAfterOneBlockedOnlySweep(t *testing.T) {
	backlogPath := filepath.Join(t.TempDir(), "backlog")
	backlog, err := transcript.NewDurableBacklog(backlogPath, 4<<20, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	source, err := transcript.NewPushSource(backlog)
	if err != nil {
		t.Fatal(err)
	}
	sdkDir := filepath.Join(backlogPath, "sdk")
	if err := os.MkdirAll(sdkDir, 0700); err != nil {
		t.Fatal(err)
	}
	const pending = 530
	ids := make([]string, pending)
	for i := range ids {
		id, err := uuid.NewV7()
		if err != nil {
			t.Fatal(err)
		}
		ids[i] = id.String()
	}
	sort.Strings(ids)
	for _, id := range ids {
		writeWorkerRun(t, sdkDir, id, true, false)
	}
	var sweep transcriptDrainSweep
	attempts := 0
	process := func(string) error { attempts++; return nil }
	flush := func() error { return nil }
	more, err := drainTranscriptSources(context.Background(), source, backlog, &sweep, process, flush)
	if err != nil || !more || attempts != transcriptWorkerMaxRunAttempts || !drainShouldRetrySoon(context.Background(), more, err) {
		t.Fatalf("partial sweep more=%v attempts=%d err=%v", more, attempts, err)
	}
	attempts = 0
	more, err = drainTranscriptSources(context.Background(), source, backlog, &sweep, process, flush)
	if err != nil || more || attempts != pending-transcriptWorkerMaxRunAttempts || drainShouldRetrySoon(context.Background(), more, err) {
		t.Fatalf("completed blocked sweep more=%v attempts=%d err=%v; expected normal backoff", more, attempts, err)
	}
	if sweep.Attempted != pending {
		t.Fatalf("sweep attempted=%d, want %d", sweep.Attempted, pending)
	}
}

func TestDrainTranscriptSourcesCapRejectionFlushesBeforeScanningMoreRuns(t *testing.T) {
	backlogPath := filepath.Join(t.TempDir(), "backlog")
	backlog, err := transcript.NewDurableBacklog(backlogPath, 1<<20, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	source, err := transcript.NewPushSource(backlog)
	if err != nil {
		t.Fatal(err)
	}
	sdkDir := filepath.Join(backlogPath, "sdk")
	if err := os.MkdirAll(sdkDir, 0700); err != nil {
		t.Fatal(err)
	}
	ids := []string{"0193f6a2-7c1f-7d10-8a11-2b3c4d5e6f81", "0193f6a2-7c1f-7d10-8a11-2b3c4d5e6f82", "0193f6a2-7c1f-7d10-8a11-2b3c4d5e6f83"}
	for _, id := range ids {
		writeWorkerRun(t, sdkDir, id, true, false)
	}
	var events []string
	var sweep transcriptDrainSweep
	more, err := drainTranscriptSources(context.Background(), source, backlog, &sweep, func(runID string) error {
		events = append(events, "process:"+runID)
		return &transcript.BacklogCapError{Reason: "reserve zone reached"}
	}, func() error {
		events = append(events, "flush")
		return nil
	})
	if err != nil || more {
		t.Fatalf("reserve-zone drain more=%v err=%v", more, err)
	}
	if !reflect.DeepEqual(events, []string{"process:" + ids[0], "flush"}) {
		t.Fatalf("reserve-zone round scanned more sources before flushing: %v", events)
	}
}

func TestDrainTranscriptSourcesDeadlineRetriesSoonButCancellationDoesNot(t *testing.T) {
	makeSource := func(t *testing.T) (*transcript.PushSource, *transcript.DurableBacklog) {
		t.Helper()
		path := filepath.Join(t.TempDir(), "backlog")
		backlog, err := transcript.NewDurableBacklog(path, 1<<20, false, nil)
		if err != nil {
			t.Fatal(err)
		}
		source, err := transcript.NewPushSource(backlog)
		if err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(path, "sdk")
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		writeWorkerRun(t, dir, "0193f6a2-7c1f-7d10-8a11-2b3c4d5e6f84", true, false)
		return source, backlog
	}
	source, backlog := makeSource(t)
	deadlineCtx, cancel := context.WithTimeout(context.Background(), 5*time.Millisecond)
	defer cancel()
	var deadlineSweep transcriptDrainSweep
	more, err := drainTranscriptSources(deadlineCtx, source, backlog, &deadlineSweep, func(string) error {
		time.Sleep(10 * time.Millisecond)
		return nil
	}, func() error { return nil })
	if more || !errors.Is(err, context.DeadlineExceeded) || !drainShouldRetrySoon(context.Background(), more, err) {
		t.Fatalf("deadline more=%v err=%v did not request short retry", more, err)
	}

	cancelSource, cancelBacklog := makeSource(t)
	canceledCtx, stop := context.WithCancel(context.Background())
	stop()
	var canceledSweep transcriptDrainSweep
	more, err = drainTranscriptSources(canceledCtx, cancelSource, cancelBacklog, &canceledSweep, func(string) error { return nil }, func() error { return nil })
	if more || !errors.Is(err, context.Canceled) || drainShouldRetrySoon(context.Background(), more, err) {
		t.Fatalf("cancellation more=%v err=%v was conflated with a retryable deadline", more, err)
	}
}

func TestRotateRunsFromDisappearedContinuationWrapsSafely(t *testing.T) {
	runs := []string{"closed-a", "closed-b", "open-c"}
	if got := rotateRunsFrom(runs, "closed-b"); !reflect.DeepEqual(got, []string{"closed-b", "open-c", "closed-a"}) {
		t.Fatalf("exact continuation rotation=%v", got)
	}
	if got := rotateRunsFrom(runs, "closed-missing"); !reflect.DeepEqual(got, runs) {
		t.Fatalf("disappeared continuation did not wrap safely: %v", got)
	}
}

func writeWorkerRun(t *testing.T, sdkDir, id string, closed, retiring bool) {
	t.Helper()
	cursor := `{"epoch":1,"last_accepted_record_seq":1,"closed":` + boolText(closed) + `,"idle_retiring":` + boolText(retiring) + `}`
	checkpoint := cursor
	for path, data := range map[string]string{
		filepath.Join(sdkDir, id+".jsonl"):           "{}\n",
		filepath.Join(sdkDir, id+".cursor.json"):     cursor,
		filepath.Join(sdkDir, id+".checkpoint.json"): checkpoint,
	} {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func boolText(value bool) string {
	if value {
		return "true"
	}
	return "false"
}
