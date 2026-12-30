package connectorruntime

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	transcript "github.com/HaikeiLabs/kei-connector-runtime/internal/transcript"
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
	flushes := 0
	start := time.Now()
	more, err := drainTranscriptSources(context.Background(), source, backlog,
		func(runID string) error {
			processed = append(processed, runID)
			if err := os.Remove(filepath.Join(sdkDir, runID+".jsonl")); err != nil {
				return err
			}
			return os.WriteFile(filepath.Join(backlogPath, "item-"+runID+".json"), []byte("{}"), 0600)
		},
		func() error {
			flushes++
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
}

func boolText(value bool) string {
	if value {
		return "true"
	}
	return "false"
}
