package transcript

import (
	"context"
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	keiruntime "github.com/HaikeiLabs/kei-connector-runtime/runtime"
	"github.com/HaikeiLabs/kei-connector-runtime/seal"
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

func TestPushSourceCaptureSnapshotErrorsAreRetryableButDisabledIsPermanent(t *testing.T) {
	backlog, err := NewDurableBacklog(filepath.Join(t.TempDir(), "backlog"), 4<<20, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	source, err := NewPushSource(backlog)
	if err != nil {
		t.Fatal(err)
	}
	unknownCoordinator := keiruntime.NewTranscriptCaptureCoordinator(1)
	source.SetCaptureCoordinator(unknownCoordinator)
	assertPushError := func(err error, status int, code string, retryable bool) {
		t.Helper()
		var pushErr *keiruntime.TranscriptPushError
		if !errors.As(err, &pushErr) || pushErr.Status != status || pushErr.Code != code || pushErr.Retryable != retryable {
			t.Fatalf("push error=%T %v, want %d %s retryable=%v", err, err, status, code, retryable)
		}
	}
	record := pushTestRecord(1, "snapshot")
	assertPushError(source.AppendTranscriptRecords(context.Background(), pushTestRun, []json.RawMessage{record}), 503, "transcript_capture_unavailable", true)

	disabledCoordinator := keiruntime.NewTranscriptCaptureCoordinator(1)
	if err := disabledCoordinator.ApplyConfig(context.Background(), keiruntime.TranscriptCaptureConfig{State: keiruntime.TranscriptCaptureDisabled, Epoch: 1, ExpiresAt: time.Now().Add(time.Hour)}, backlog); err != nil {
		t.Fatal(err)
	}
	source.SetCaptureCoordinator(disabledCoordinator)
	assertPushError(source.AppendTranscriptRecords(context.Background(), pushTestRun, []json.RawMessage{record}), 409, "transcript_capture_disabled", false)

	assertPushError(classifyCaptureError(keiruntime.ErrTranscriptCaptureStale), 503, "transcript_capture_unavailable", true)
}

func TestPushSourceReplayAfterRestartAndBacklogCap(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "backlog")
	backlog, err := NewDurableBacklog(dir, 4096, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	source := enabledPushSource(t, backlog, 1)
	records := []json.RawMessage{
		json.RawMessage(`{"v":1,"trace":{"trace_session_id":"0193f6a2-7c1e-7b3a-9d2e-4f8a1c2b3d4e","agent_run_id":"` + pushTestRun + `","linkage":"none"},"source_id":"sdk:` + pushTestRun + `","record_seq":1,"harness_kind":"sdk","role":"agent","kind":"message","native":{"text":"one"}}`),
		json.RawMessage(`{"v":1,"trace":{"trace_session_id":"0193f6a2-7c1e-7b3a-9d2e-4f8a1c2b3d4e","agent_run_id":"` + pushTestRun + `","linkage":"none"},"source_id":"sdk:` + pushTestRun + `","record_seq":2,"harness_kind":"sdk","role":"agent","kind":"message","native":{"text":"two"}}`),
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
	record := json.RawMessage(`{"v":1,"trace":{"trace_session_id":"0193f6a2-7c1e-7b3a-9d2e-4f8a1c2b3d4e","agent_run_id":"` + pushTestRun + `","linkage":"none"},"source_id":"sdk:` + pushTestRun + `","record_seq":1,"harness_kind":"sdk","role":"agent","kind":"message","native":{"text":"` + secret + `"}}`)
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

func TestPushSourceEpochFenceQuarantinesCorruptCursorWithoutBlockingSource(t *testing.T) {
	backlog, err := NewDurableBacklog(filepath.Join(t.TempDir(), "backlog"), 4<<20, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	source := enabledPushSource(t, backlog, 1)
	if err := source.AppendTranscriptRecords(context.Background(), pushTestRun, []json.RawMessage{pushTestRecord(1, "kept")}); err != nil {
		t.Fatal(err)
	}
	cursorPath := source.cursorPath(pushTestRun)
	if err := os.WriteFile(cursorPath, []byte(`{`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := source.loadPushCursor(pushTestRun); err != nil {
		t.Fatalf("corrupt cursor blocked source replay: %v", err)
	}
	if _, err := os.Stat(cursorPath); !os.IsNotExist(err) {
		t.Fatalf("corrupt cursor remains: %v", err)
	}
	if _, err := os.Stat(filepath.Join(backlog.dir, "sdk", pushTestRun+".jsonl")); err != nil {
		t.Fatalf("source spool was removed with corrupt cursor: %v", err)
	}
	if got := backlog.DropCounts()["corrupt_sdk_cursor"]; got != 1 {
		t.Fatalf("corrupt cursor drop count=%d, want 1", got)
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
	record := pushTestRecord(1, "old epoch")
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

func TestEnabledEpochFenceSkipsUnchangedScanAndQuarantinesMalformedLine(t *testing.T) {
	backlog, err := NewDurableBacklog(filepath.Join(t.TempDir(), "backlog"), 4<<20, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg := keiruntime.TranscriptCaptureConfig{State: keiruntime.TranscriptCaptureEnabled, Epoch: 1, ExpiresAt: time.Now().Add(time.Hour)}
	if err := backlog.DiscardStaleTranscriptCapture(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(backlog.dir, "sdk"), 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(backlog.dir, "sdk", pushTestRun+".jsonl")
	if err := os.WriteFile(path, []byte("{torn"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := backlog.DiscardStaleTranscriptCapture(context.Background(), cfg); err != nil {
		t.Fatalf("unchanged epoch rescanned spool: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("unchanged epoch changed source: %v", err)
	}
	cfg.Epoch = 2
	if err := backlog.DiscardStaleTranscriptCapture(context.Background(), cfg); err != nil {
		t.Fatalf("malformed source disabled capture during epoch fence: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("malformed source line was not quarantined: %v", err)
	}
}

func TestPushSourceRejectsMalformedEnvelopeBeforeSpool(t *testing.T) {
	backlog, err := NewDurableBacklog(filepath.Join(t.TempDir(), "backlog"), 4<<20, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	source := enabledPushSource(t, backlog, 1)
	malformed := json.RawMessage(strings.Replace(string(pushTestRecord(1, "bad version")), `"v":1`, `"v":2`, 1))
	if err := source.AppendTranscriptRecords(context.Background(), pushTestRun, []json.RawMessage{malformed}); err == nil {
		t.Fatal("unsupported envelope version was accepted")
	} else {
		var pushErr *keiruntime.TranscriptPushError
		if !errors.As(err, &pushErr) || pushErr.Status != 400 || pushErr.Retryable {
			t.Fatalf("malformed envelope error=%T %v, want permanent 400", err, err)
		}
	}
	if _, err := os.Stat(filepath.Join(backlog.dir, "sdk", pushTestRun+".jsonl")); !os.IsNotExist(err) {
		t.Fatalf("malformed envelope created source spool: %v", err)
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
	record := json.RawMessage(`{"v":1,"trace":{"trace_session_id":"0193f6a2-7c1e-7b3a-9d2e-4f8a1c2b3d4e","agent_run_id":"` + pushTestRun + `","linkage":"none"},"source_id":"sdk:` + pushTestRun + `","record_seq":1,"harness_kind":"sdk","role":"agent","kind":"message","native":{"text":"test"}}`)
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
	record := pushTestRecord(1, strings.Repeat("x", 100))
	if err := source.AppendTranscriptRecords(context.Background(), pushTestRun, []json.RawMessage{record}); err == nil {
		t.Fatal("expected spool cap overflow")
	} else {
		var pushErr *keiruntime.TranscriptPushError
		if !errors.As(err, &pushErr) || pushErr.Status != 503 || !pushErr.Retryable {
			t.Fatalf("spool cap error=%T %v, want retryable 503", err, err)
		}
	}
	if _, err := os.Stat(filepath.Join(backlog.dir, "sdk", pushTestRun+".jsonl")); !os.IsNotExist(err) {
		t.Fatalf("overflow left spool file: %v", err)
	}
}

func pushPipelineForTest(t *testing.T, epoch uint64) PushPipeline {
	t.Helper()
	public, _, err := seal.GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := seal.EncodeRecipientPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	recipient, err := seal.ParseRecipientPublicKey("push-recipient", encoded)
	if err != nil {
		t.Fatal(err)
	}
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	signer, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		t.Fatal(err)
	}
	registry := keiruntime.NewCanonicalSessionRegistry()
	if err := registry.ObserveTraceFlush(nil, nil, keiruntime.CanonicalIDs{Sessions: []keiruntime.CanonicalID{{Submitted: "0193f6a2-7c1e-7b3a-9d2e-4f8a1c2b3d4e", Canonical: "0193f6a2-7c1e-7b3a-9d2e-4f8a1c2b3d4e"}}}); err != nil {
		t.Fatal(err)
	}
	return PushPipeline{
		Settings:   func() EffectiveSettings { return EffectiveSettings{Known: true, Enabled: true, Epoch: epoch} },
		Canonical:  registry,
		Sealer:     Sealer{PipelineVersion: PipelineVersion, DigestKeyID: "dk_test", DigestKey: []byte("push-digest-key"), SignerKeyID: "sk_test", Signer: signer},
		Binding:    seal.Binding{InstallationID: "installation_test", OrgID: "org_test", WorkspaceID: "workspace_test"},
		Recipients: []seal.RecipientPublicKey{recipient},
		Now:        func() time.Time { return time.Now().Add(2 * time.Minute) },
	}
}

func pushTestRecord(seq uint64, text string) json.RawMessage {
	return json.RawMessage(`{"v":1,"trace":{"trace_session_id":"0193f6a2-7c1e-7b3a-9d2e-4f8a1c2b3d4e","agent_run_id":"` + pushTestRun + `","parent_agent_run_id":null,"linkage":"none"},"source_id":"sdk:` + pushTestRun + `","record_seq":` + fmt.Sprint(seq) + `,"harness_kind":"sdk","role":"agent","kind":"message","native":{"text":"` + text + `"}}`)
}

func TestPushSourceRecordSeqRetryIsIdempotentAndTornTailIsQuarantined(t *testing.T) {
	backlog, err := NewDurableBacklog(filepath.Join(t.TempDir(), "backlog"), 4<<20, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	source := enabledPushSource(t, backlog, 1)
	first := pushTestRecord(1, "first")
	if err := source.AppendTranscriptRecords(context.Background(), pushTestRun, []json.RawMessage{first}); err != nil {
		t.Fatal(err)
	}
	if err := source.AppendTranscriptRecords(context.Background(), pushTestRun, []json.RawMessage{first}); err != nil {
		t.Fatalf("identical retry failed: %v", err)
	}
	if err := source.AppendTranscriptRecords(context.Background(), pushTestRun, []json.RawMessage{pushTestRecord(1, "different retry payload")}); err == nil {
		t.Fatal("reused record_seq with different content was accepted")
	} else {
		var pushErr *keiruntime.TranscriptPushError
		if !errors.As(err, &pushErr) || pushErr.Status != 409 || pushErr.Code != "transcript_record_conflict" || pushErr.Retryable {
			t.Fatalf("sequence conflict=%T %v, want permanent 409", err, err)
		}
	}
	path := filepath.Join(backlog.dir, "sdk", pushTestRun+".jsonl")
	file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteString(`{"epoch":1,"record":`); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if err := source.AppendTranscriptRecords(context.Background(), pushTestRun, []json.RawMessage{pushTestRecord(2, "second")}); err != nil {
		t.Fatal(err)
	}
	entries, err := source.ReadPushSourceEntries(pushTestRun)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("spool entries=%d, want two unique record_seq values", len(entries))
	}
	if got := backlog.DropCounts()["torn_source_record"]; got != 1 {
		t.Fatalf("torn source drop count=%d, want 1", got)
	}
	if strings.Contains(string(entries[0].Record), "different retry payload") {
		t.Fatal("duplicate record_seq replaced the original record")
	}
}

func TestPushSourceCompactsSealedPrefixAndVerifiesReplayWindow(t *testing.T) {
	backlog, err := NewDurableBacklog(filepath.Join(t.TempDir(), "backlog"), 24<<20, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	source := enabledPushSource(t, backlog, 1)
	large := strings.Repeat("x", 950_000)
	for seq := uint64(1); seq <= 5; seq++ {
		if err := source.AppendTranscriptRecords(context.Background(), pushTestRun, []json.RawMessage{pushTestRecord(seq, large)}); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(backlog.dir, "sdk", pushTestRun+".jsonl")
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	pipeline := pushPipelineForTest(t, 1)
	pipeline.Now = func() time.Time { return time.Now().Add(2 * time.Minute) }
	if err := source.ProcessPushSource(context.Background(), pushTestRun, pipeline); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if after.Size() >= before.Size() || after.Size() > int64(len(pushTestRecord(5, large))*2) {
		t.Fatalf("source prefix was not compacted: before=%d after=%d", before.Size(), after.Size())
	}
	cursor, err := source.loadPushCursor(pushTestRun)
	if err != nil || cursor.LastSealedRecordSeq != 4 || cursor.Offset != 0 || len(cursor.ReplayDigests) != 5 {
		t.Fatalf("compacted cursor=%+v err=%v", cursor, err)
	}
	restarted, err := NewPushSource(backlog)
	if err != nil {
		t.Fatal(err)
	}
	restarted.SetCaptureCoordinator(source.coordinator)
	if err := restarted.AppendTranscriptRecords(context.Background(), pushTestRun, []json.RawMessage{pushTestRecord(1, large)}); err != nil {
		t.Fatalf("same replay inside durable window failed: %v", err)
	}
	mixed := []json.RawMessage{pushTestRecord(1, "changed old replay"), pushTestRecord(6, "newer record")}
	if err := restarted.AppendTranscriptRecords(context.Background(), pushTestRun, mixed); err == nil {
		t.Fatal("changed compacted sequence did not conflict")
	} else {
		var pushErr *keiruntime.TranscriptPushError
		if !errors.As(err, &pushErr) || pushErr.Status != 409 || pushErr.Code != "transcript_record_conflict" {
			t.Fatalf("compacted sequence conflict=%T %v", err, err)
		}
	}
	entries, err := restarted.ReadPushSourceEntries(pushTestRun)
	if err != nil || len(entries) != 2 || !strings.Contains(string(entries[1].Record), "newer record") {
		t.Fatalf("mixed replay/new batch lost newer record: entries=%d err=%v", len(entries), err)
	}
}

func TestPushReplayIndexWindowRetainsNewestSequences(t *testing.T) {
	digests := make(map[uint64]string, pushReplayIndexWindow+1)
	for sequence := uint64(1); sequence <= pushReplayIndexWindow+1; sequence++ {
		digests[sequence] = strings.Repeat("a", 64)
	}
	trimPushReplayDigests(digests)
	if len(digests) != pushReplayIndexWindow {
		t.Fatalf("replay index size=%d, want %d", len(digests), pushReplayIndexWindow)
	}
	if _, ok := digests[1]; ok {
		t.Fatal("oldest sequence remained in bounded replay window")
	}
	if _, ok := digests[pushReplayIndexWindow+1]; !ok {
		t.Fatal("newest sequence was evicted from bounded replay window")
	}
}

func TestPushSourceRecoversInterruptedPrefixCompaction(t *testing.T) {
	backlog, err := NewDurableBacklog(filepath.Join(t.TempDir(), "backlog"), 4<<20, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	source, err := NewPushSource(backlog)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(backlog.dir, "sdk", pushTestRun+".jsonl")
	temp, backup := path+".compact.tmp", path+".compact.bak"
	if err := os.WriteFile(path, []byte("old sealed prefix and tail"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(temp, []byte("verified unsealed tail"), 0600); err != nil {
		t.Fatal(err)
	}
	size, digest, err := source.pushFileHMAC(temp)
	if err != nil {
		t.Fatal(err)
	}
	cursor := pushSourceCursor{Epoch: 1, Offset: int64(len("old sealed prefix and tail")), CompactionPending: true, CompactionTailSize: size, CompactionTailHMAC: digest}
	if err := source.savePushCursor(pushTestRun, cursor); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, backup); err != nil {
		t.Fatal(err)
	}
	recovered, err := source.loadPushCursor(pushTestRun)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "verified unsealed tail" || recovered.CompactionPending || recovered.Offset != 0 {
		t.Fatalf("recovered cursor=%+v source=%q err=%v", recovered, data, err)
	}
	if _, err := os.Stat(backup); !os.IsNotExist(err) {
		t.Fatalf("compaction backup remains after recovery: %v", err)
	}
}

func TestPushSourceAppendAndPrefixCompactionSerialize(t *testing.T) {
	backlog, err := NewDurableBacklog(filepath.Join(t.TempDir(), "backlog"), 24<<20, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	source := enabledPushSource(t, backlog, 1)
	large := strings.Repeat("y", 950_000)
	for seq := uint64(1); seq <= 5; seq++ {
		if err := source.AppendTranscriptRecords(context.Background(), pushTestRun, []json.RawMessage{pushTestRecord(seq, large)}); err != nil {
			t.Fatal(err)
		}
	}
	pipeline := pushPipelineForTest(t, 1)
	pipeline.Now = func() time.Time { return time.Now().Add(2 * time.Minute) }
	processErr := make(chan error, 1)
	go func() { processErr <- source.ProcessPushSource(context.Background(), pushTestRun, pipeline) }()
	for seq := uint64(6); seq <= 8; seq++ {
		if err := source.AppendTranscriptRecords(context.Background(), pushTestRun, []json.RawMessage{pushTestRecord(seq, "concurrent append")}); err != nil {
			t.Fatal(err)
		}
	}
	if err := <-processErr; err != nil {
		t.Fatalf("concurrent processor failed: %v", err)
	}
	if err := source.ProcessPushSource(context.Background(), pushTestRun, pipeline); err != nil {
		t.Fatalf("post-append processing failed: %v", err)
	}
	entries, err := source.ReadPushSourceEntries(pushTestRun)
	if err != nil {
		t.Fatal(err)
	}
	var found = map[uint64]bool{}
	for _, entry := range entries {
		var record Record
		if err := json.Unmarshal(entry.Record, &record); err != nil {
			t.Fatal(err)
		}
		found[record.RecordSeq] = true
	}
	for seq := uint64(5); seq <= 8; seq++ {
		if !found[seq] {
			t.Fatalf("concurrent append/compaction lost unsealed record %d (found %v)", seq, found)
		}
	}
	cursor, err := source.loadPushCursor(pushTestRun)
	if err != nil || cursor.LastSealedRecordSeq < 4 {
		t.Fatalf("concurrent compaction cursor=%+v err=%v", cursor, err)
	}
}

func TestPushSourceIdleRetirementCleansSpoolAndAllowsRunResume(t *testing.T) {
	backlog, err := NewDurableBacklog(filepath.Join(t.TempDir(), "backlog"), 4<<20, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	source := enabledPushSource(t, backlog, 1)
	if err := source.AppendTranscriptRecords(context.Background(), pushTestRun, []json.RawMessage{pushTestRecord(1, "first")}); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(source.cursorPath(pushTestRun)); err != nil {
		t.Fatal(err)
	}
	pipeline := pushPipelineForTest(t, 1)
	pipeline.Now = func() time.Time { return time.Now().Add(pushSourceRetireIdleInterval + time.Second) }
	if err := source.ProcessPushSource(context.Background(), pushTestRun, pipeline); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(backlog.dir, "sdk", pushTestRun+".jsonl")); !os.IsNotExist(err) {
		t.Fatalf("idle-retired source spool remains: %v", err)
	}
	cursor, err := source.loadPushCursor(pushTestRun)
	if err != nil || !cursor.Closed || !cursor.IdleClosed || cursor.LastAcceptedRecordSeq != 1 {
		t.Fatalf("idle-retired cursor=%+v err=%v", cursor, err)
	}
	if _, _, err := backlog.Oldest(); err != nil {
		t.Fatalf("idle-retired source did not leave its sealed tail: %v", err)
	}
	if err := source.AppendTranscriptRecords(context.Background(), pushTestRun, []json.RawMessage{pushTestRecord(2, "resumed")}); err != nil {
		t.Fatalf("run did not resume after idle retirement: %v", err)
	}
	entries, err := source.ReadPushSourceEntries(pushTestRun)
	if err != nil || len(entries) != 1 || !strings.Contains(string(entries[0].Record), "resumed") {
		t.Fatalf("resumed source entries=%+v err=%v", entries, err)
	}
}

func TestPushSourceTailIntervalAndReplacement(t *testing.T) {
	backlog, err := NewDurableBacklog(filepath.Join(t.TempDir(), "backlog"), 4<<20, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	source := enabledPushSource(t, backlog, 1)
	pipeline := pushPipelineForTest(t, 1)
	clock := time.Now().Add(2 * time.Minute)
	pipeline.Now = func() time.Time { return clock }
	if err := source.AppendTranscriptRecords(context.Background(), pushTestRun, []json.RawMessage{pushTestRecord(1, "first")}); err != nil {
		t.Fatal(err)
	}
	if err := source.ProcessPushSource(context.Background(), pushTestRun, pipeline); err != nil {
		t.Fatal(err)
	}
	first, _, err := backlog.Oldest()
	if err != nil {
		t.Fatal(err)
	}
	if err := source.AppendTranscriptRecords(context.Background(), pushTestRun, []json.RawMessage{pushTestRecord(2, "second")}); err != nil {
		t.Fatal(err)
	}
	clock = time.Now().Add(5 * time.Minute)
	if err := source.ProcessPushSource(context.Background(), pushTestRun, pipeline); err != nil {
		t.Fatal(err)
	}
	stillFirst, _, err := backlog.Oldest()
	if err != nil || stillFirst.Metadata.ContentDigest != first.Metadata.ContentDigest {
		t.Fatalf("tail changed before 10-minute interval: item=%+v err=%v", stillFirst.Metadata, err)
	}
	clock = time.Now().Add(12 * time.Minute)
	if err := source.ProcessPushSource(context.Background(), pushTestRun, pipeline); err != nil {
		t.Fatal(err)
	}
	items, _, err := backlog.entriesLocked()
	if err != nil || len(items) != 1 {
		t.Fatalf("tail backlog entries=%d err=%v; want one replaceable tail", len(items), err)
	}
	updated, _, err := backlog.Oldest()
	if err != nil {
		t.Fatal(err)
	}
	if updated.Metadata.LastRecordSeq != 2 || updated.Metadata.ContentDigest == first.Metadata.ContentDigest {
		t.Fatalf("tail was not replaced with new records: %+v", updated.Metadata)
	}
}

func TestPushSourceDeletesClosedExactFullChunkAfterSealedCoverage(t *testing.T) {
	backlog, err := NewDurableBacklog(filepath.Join(t.TempDir(), "backlog"), 16<<20, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	source := enabledPushSource(t, backlog, 1)
	pipeline := pushPipelineForTest(t, 1)
	for start := uint64(1); start <= 2000; start += 100 {
		batch := make([]json.RawMessage, 0, 100)
		for seq := start; seq < start+100; seq++ {
			batch = append(batch, pushTestRecord(seq, "payload"))
		}
		closed := start == 1901
		if err := source.PushTranscriptSession(context.Background(), pushTestRun, batch, closed); err != nil {
			t.Fatal(err)
		}
	}
	if err := source.ProcessPushSource(context.Background(), pushTestRun, pipeline); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(backlog.dir, "sdk", pushTestRun+".jsonl")); !os.IsNotExist(err) {
		t.Fatalf("exact-full closed source remains after sealed coverage: %v", err)
	}
	item, _, err := backlog.Oldest()
	if err != nil {
		t.Fatal(err)
	}
	if item.Metadata.RecordCount != MaxChunkRecords || item.Metadata.Tail {
		t.Fatalf("full chunk metadata=%+v", item.Metadata)
	}
	if err := source.AppendTranscriptRecords(context.Background(), pushTestRun, []json.RawMessage{pushTestRecord(2001, "after close")}); err == nil {
		t.Fatal("closed session accepted a new record")
	} else {
		var pushErr *keiruntime.TranscriptPushError
		if !errors.As(err, &pushErr) || pushErr.Status != 409 || pushErr.Retryable {
			t.Fatalf("closed-session error=%T %v, want permanent 409", err, err)
		}
	}
}

func TestPushSourceCursorProcessesLargeFilesInBoundedChunksAndSkipsConsumedTail(t *testing.T) {
	backlog, err := NewDurableBacklog(filepath.Join(t.TempDir(), "backlog"), 16<<20, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	source := enabledPushSource(t, backlog, 1)
	pipeline := pushPipelineForTest(t, 1)
	for start := uint64(1); start <= 2100; start += 100 {
		end := start + 100
		if end > 2101 {
			end = 2101
		}
		batch := make([]json.RawMessage, 0, end-start)
		for seq := start; seq < end; seq++ {
			batch = append(batch, pushTestRecord(seq, "payload"))
		}
		if err := source.AppendTranscriptRecords(context.Background(), pushTestRun, batch); err != nil {
			t.Fatal(err)
		}
	}
	if err := source.ProcessPushSource(context.Background(), pushTestRun, pipeline); err != nil {
		t.Fatal(err)
	}
	items, _, err := backlog.entriesLocked()
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 {
		t.Fatalf("sealed backlog chunks=%d, want a 2,000-record chunk and one tail", len(items))
	}
	first, _, err := backlog.Oldest()
	if err != nil {
		t.Fatal(err)
	}
	if first.Metadata.RecordCount != MaxChunkRecords || first.Metadata.ChunkSeq != 0 || first.Metadata.Tail {
		t.Fatalf("first chunk metadata=%+v", first.Metadata)
	}
	if err := backlog.Remove(filepath.Join(backlog.dir, items[0].name)); err != nil {
		t.Fatal(err)
	}
	second, _, err := backlog.Oldest()
	if err != nil {
		t.Fatal(err)
	}
	if second.Metadata.RecordCount != 100 || second.Metadata.ChunkSeq != 1 || !second.Metadata.Tail {
		t.Fatalf("tail chunk metadata=%+v", second.Metadata)
	}
	if err := backlog.Remove(filepath.Join(backlog.dir, items[1].name)); err != nil {
		t.Fatal(err)
	}
	if err := source.ProcessPushSource(context.Background(), pushTestRun, pipeline); err != nil {
		t.Fatal(err)
	}
	if _, _, err := backlog.Oldest(); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("consumed records were re-enqueued: %v", err)
	}
}
