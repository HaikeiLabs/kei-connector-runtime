package transcript

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	keiruntime "github.com/HaikeiLabs/kei-connector-runtime/runtime"
)

const pushTestRun = "0193f6a2-7c1f-7d10-8a11-2b3c4d5e6f70"

func enabledPushSource(t *testing.T, backlog *DurableBacklog, epoch uint64) *PushSource {
	t.Helper()
	source, err := NewPushSource(backlog)
	if err != nil {
		t.Fatal(err)
	}
	coordinator := keiruntime.NewTranscriptCaptureCoordinator(2)
	if err := coordinator.ApplyConfig(context.Background(), keiruntime.TranscriptCaptureConfig{State: keiruntime.TranscriptCaptureEnabled, Epoch: epoch, ExpiresAt: time.Now().Add(time.Hour)}, backlog); err != nil {
		t.Fatal(err)
	}
	source.SetCaptureCoordinator(coordinator)
	return source
}

func TestPushSourceReplayAfterRestartAndBacklogCap(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "backlog")
	backlog, err := NewDurableBacklog(dir, 4096, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	source := enabledPushSource(t, backlog, 1)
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

func TestPushSourceRedactsCredentialsBeforeDurableSpool(t *testing.T) {
	backlog, err := NewDurableBacklog(filepath.Join(t.TempDir(), "backlog"), 4096, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	source := enabledPushSource(t, backlog, 1)
	secret := "eyJhbGciOiJIUzI1NiJ9.payload.signature"
	record := json.RawMessage(`{"trace":{"trace_session_id":"0193f6a2-7c1e-7b3a-9d2e-4f8a1c2b3d4e","agent_run_id":"` + pushTestRun + `"},"source_id":"sdk:` + pushTestRun + `","record_seq":1,"harness_kind":"sdk","role":"agent","kind":"message","native":{"text":"` + secret + `"}}`)
	if err := source.AppendTranscriptRecords(context.Background(), pushTestRun, []json.RawMessage{record}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(backlog.dir, "sdk", pushTestRun+".jsonl")
	spooled, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(spooled), secret) || !strings.Contains(string(spooled), "[REDACTED:jwt]") {
		t.Fatalf("durable spool did not redact secret: %s", spooled)
	}
	entries, err := source.ReadPushSourceEntries(pushTestRun)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Redactions["jwt"] != 1 {
		t.Fatalf("spool redaction metadata = %+v", entries)
	}
}

func TestPushSourceEpochFenceDropsStaleAndDisabledSpoolEntries(t *testing.T) {
	backlog, err := NewDurableBacklog(filepath.Join(t.TempDir(), "backlog"), 4096, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	coordinator := keiruntime.NewTranscriptCaptureCoordinator(1)
	if err := coordinator.ApplyConfig(context.Background(), keiruntime.TranscriptCaptureConfig{State: keiruntime.TranscriptCaptureEnabled, Epoch: 1, ExpiresAt: time.Now().Add(time.Hour)}, backlog); err != nil {
		t.Fatal(err)
	}
	source, err := NewPushSource(backlog)
	if err != nil {
		t.Fatal(err)
	}
	source.SetCaptureCoordinator(coordinator)
	record := json.RawMessage(`{"trace":{"trace_session_id":"0193f6a2-7c1e-7b3a-9d2e-4f8a1c2b3d4e","agent_run_id":"` + pushTestRun + `"},"record_seq":1,"native":{"text":"old epoch"}}`)
	if err := source.AppendTranscriptRecords(context.Background(), pushTestRun, []json.RawMessage{record}); err != nil {
		t.Fatal(err)
	}
	if err := coordinator.ApplyConfig(context.Background(), keiruntime.TranscriptCaptureConfig{State: keiruntime.TranscriptCaptureEnabled, Epoch: 2, ExpiresAt: time.Now().Add(time.Hour)}, backlog); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(backlog.dir, "sdk", pushTestRun+".jsonl")); !os.IsNotExist(err) {
		t.Fatalf("old-epoch SDK spool remains: %v", err)
	}
	if err := source.AppendTranscriptRecords(context.Background(), pushTestRun, []json.RawMessage{record}); err != nil {
		t.Fatal(err)
	}
	if err := coordinator.ApplyConfig(context.Background(), keiruntime.TranscriptCaptureConfig{State: keiruntime.TranscriptCapturePurging, Epoch: 3, ExpiresAt: time.Now().Add(time.Hour)}, backlog); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(backlog.dir, "sdk", pushTestRun+".jsonl")); !os.IsNotExist(err) {
		t.Fatalf("purging did not remove SDK spool: %v", err)
	}
}

func TestPushSourceRejectsRuntimeTokenLeakBeforeSpool(t *testing.T) {
	backlog, err := NewDurableBacklog(filepath.Join(t.TempDir(), "backlog"), 4096, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	source, err := NewPushSource(backlog)
	if err != nil {
		t.Fatal(err)
	}
	record := json.RawMessage(`{"trace":{"trace_session_id":"0193f6a2-7c1e-7b3a-9d2e-4f8a1c2b3d4e","agent_run_id":"` + pushTestRun + `"},"record_seq":1,"native":{"text":"KEI_RUNTIME_TOKEN=example-runtime-token-123"}}`)
	if err := source.AppendTranscriptRecords(context.Background(), pushTestRun, []json.RawMessage{record}); err == nil {
		t.Fatal("runtime-token leak was accepted")
	}
	if _, err := os.Stat(filepath.Join(backlog.dir, "sdk", pushTestRun+".jsonl")); !os.IsNotExist(err) {
		t.Fatalf("runtime-token leak created a spool file: %v", err)
	}
}

func TestPushSourceProcessingFailsClosedWithoutPipelineDependencies(t *testing.T) {
	backlog, err := NewDurableBacklog(filepath.Join(t.TempDir(), "backlog"), 4096, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	source := enabledPushSource(t, backlog, 1)
	record := json.RawMessage(`{"trace":{"trace_session_id":"0193f6a2-7c1e-7b3a-9d2e-4f8a1c2b3d4e","agent_run_id":"` + pushTestRun + `"},"source_id":"sdk:` + pushTestRun + `","record_seq":1,"harness_kind":"sdk","role":"agent","kind":"message","native":{"text":"test"}}`)
	if err := source.AppendTranscriptRecords(context.Background(), pushTestRun, []json.RawMessage{record}); err != nil {
		t.Fatal(err)
	}
	if err := source.ProcessPushSource(context.Background(), pushTestRun, PushPipeline{}); err == nil {
		t.Fatal("missing pipeline dependencies were accepted")
	}
	if n, err := backlog.Bytes(); err != nil || n == 0 {
		t.Fatalf("unsealed source bytes=%d err=%v", n, err)
	}
}

func TestPushSourceChargesSpoolAgainstBacklogCap(t *testing.T) {
	backlog, err := NewDurableBacklog(filepath.Join(t.TempDir(), "backlog"), 180, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	source := enabledPushSource(t, backlog, 1)
	encoded, _ := json.Marshal(string(make([]byte, 100)))
	record := json.RawMessage(`{"trace":{"agent_run_id":"` + pushTestRun + `"},"native":{"text":` + string(encoded) + `}}`)
	if err := source.AppendTranscriptRecords(context.Background(), pushTestRun, []json.RawMessage{record}); err == nil {
		t.Fatal("expected spool cap overflow")
	}
	if _, err := os.Stat(filepath.Join(backlog.dir, "sdk", pushTestRun+".jsonl")); !os.IsNotExist(err) {
		t.Fatalf("overflow left spool file: %v", err)
	}
}
