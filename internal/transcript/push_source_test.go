package transcript

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

const pushTestRun = "0193f6a2-7c1f-7d10-8a11-2b3c4d5e6f70"

func TestPushSourceReplayAfterRestartAndBacklogCap(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "backlog")
	backlog, err := NewDurableBacklog(dir, 4096, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	source, err := NewPushSource(backlog)
	if err != nil {
		t.Fatal(err)
	}
	records := []json.RawMessage{
		json.RawMessage(`{"trace":{"trace_session_id":"session","agent_run_id":"` + pushTestRun + `"},"source_id":"sdk:` + pushTestRun + `","record_seq":1,"harness_kind":"sdk","role":"agent","kind":"message","native":{"text":"one"}}`),
		json.RawMessage(`{"trace":{"trace_session_id":"session","agent_run_id":"` + pushTestRun + `"},"source_id":"sdk:` + pushTestRun + `","record_seq":2,"harness_kind":"sdk","role":"agent","kind":"message","native":{"text":"two"}}`),
	}
	if err := source.AppendTranscriptRecords(context.Background(), pushTestRun, records); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewPushSource(backlog)
	if err != nil {
		t.Fatal(err)
	}
	got, err := restarted.ReadPushSource(pushTestRun)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, records) {
		t.Fatalf("replayed records differ: %#v", got)
	}
	decode := func(raw []json.RawMessage) []Record {
		out := make([]Record, len(raw))
		for i := range raw {
			if err := json.Unmarshal(raw[i], &out[i]); err != nil {
				t.Fatal(err)
			}
		}
		return out
	}
	before, err := ChunkRecords(decode(records), []byte("digest-key"), "dk_test")
	if err != nil {
		t.Fatal(err)
	}
	after, err := ChunkRecords(decode(got), []byte("digest-key"), "dk_test")
	if err != nil {
		t.Fatal(err)
	}
	if len(before) != len(after) || before[0].ContentDigest != after[0].ContentDigest || string(before[0].Plaintext) != string(after[0].Plaintext) {
		t.Fatal("restart did not reproduce identical transcript chunks")
	}
	info, err := os.Stat(filepath.Join(dir, "sdk", pushTestRun+".jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("spool mode=%o", info.Mode().Perm())
	}
}

func TestPushSourceChargesSpoolAgainstBacklogCap(t *testing.T) {
	backlog, err := NewDurableBacklog(filepath.Join(t.TempDir(), "backlog"), 180, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	source, err := NewPushSource(backlog)
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(string(make([]byte, 100)))
	record := json.RawMessage(`{"trace":{"agent_run_id":"` + pushTestRun + `"},"native":{"text":` + string(encoded) + `}}`)
	if err := source.AppendTranscriptRecords(context.Background(), pushTestRun, []json.RawMessage{record}); err == nil {
		t.Fatal("expected spool cap overflow")
	}
	if _, err := os.Stat(filepath.Join(backlog.dir, "sdk", pushTestRun+".jsonl")); !os.IsNotExist(err) {
		t.Fatalf("overflow left spool file: %v", err)
	}
}
