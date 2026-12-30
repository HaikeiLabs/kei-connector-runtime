package transcript

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/traceref"
	keiruntime "github.com/HaikeiLabs/kei-connector-runtime/runtime"
	"github.com/HaikeiLabs/kei-connector-runtime/seal"
	"github.com/google/uuid"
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

func TestEnabledStartupRepairsFirstAppendWithoutCheckpoint(t *testing.T) {
	backlog, err := NewDurableBacklog(filepath.Join(t.TempDir(), "backlog"), 4<<20, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	sdkDir := filepath.Join(backlog.dir, "sdk")
	if err := os.MkdirAll(sdkDir, 0700); err != nil {
		t.Fatal(err)
	}
	entry, err := json.Marshal(pushSourceEntry{Epoch: 1, Record: pushTestRecord(1, "survives first-append crash")})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(sdkDir, pushTestRun+".jsonl")
	if err := os.WriteFile(path, append(append(entry, '\n'), []byte(`{"partial":`)...), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := keiruntime.TranscriptCaptureConfig{State: keiruntime.TranscriptCaptureEnabled, Epoch: 1, ExpiresAt: time.Now().Add(time.Hour)}
	if err := backlog.DiscardStaleTranscriptCapture(context.Background(), cfg); err != nil {
		t.Fatalf("enabled startup fence rejected recoverable first append: %v", err)
	}
	source, err := NewPushSource(backlog)
	if err != nil {
		t.Fatalf("source recovery rejected recoverable first append: %v", err)
	}
	coordinator := keiruntime.NewTranscriptCaptureCoordinator(1)
	if err := coordinator.ApplyConfig(context.Background(), cfg, backlog); err != nil {
		t.Fatal(err)
	}
	source.SetCaptureCoordinator(coordinator)
	pipeline := pushPipelineForTest(t, 1)
	pipeline.Now = func() time.Time { return time.Now().Add(2 * time.Minute) }
	if err := source.ProcessPushSource(context.Background(), pushTestRun, pipeline); err != nil {
		t.Fatalf("worker could not reconstruct source from offset zero: %v", err)
	}
	entries, err := source.ReadPushSourceEntries(pushTestRun)
	if err != nil || len(entries) != 1 {
		t.Fatalf("reconstructed records=%d err=%v", len(entries), err)
	}
	cursor, err := source.loadPushCursor(pushTestRun)
	if err != nil || cursor.LastAcceptedRecordSeq != 1 {
		t.Fatalf("reconstructed cursor=%+v err=%v", cursor, err)
	}
}

func TestExplicitCloseRepairsTornTailBeforeFinalizing(t *testing.T) {
	backlog, err := NewDurableBacklog(filepath.Join(t.TempDir(), "backlog"), 4<<20, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	source := enabledPushSource(t, backlog, 1)
	if err := source.AppendTranscriptRecords(context.Background(), pushTestRun, []json.RawMessage{pushTestRecord(1, "close survives torn suffix")}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(backlog.dir, "sdk", pushTestRun+".jsonl")
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteString(`{"partial":`); err != nil {
		file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if err := source.PushTranscriptSession(context.Background(), pushTestRun, nil, true); err != nil {
		t.Fatalf("explicit close failed to repair torn source tail: %v", err)
	}
	pipeline := pushPipelineForTest(t, 1)
	if err := source.ProcessPushSource(context.Background(), pushTestRun, pipeline); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("closed source with torn tail was not finalized: %v", err)
	}
	item, _, err := backlog.Oldest()
	if err != nil || item.Metadata.FirstRecordSeq != 1 || item.Metadata.LastRecordSeq != 1 {
		t.Fatalf("closed chunk coverage=%+v err=%v", item.Metadata, err)
	}
}

func TestEnabledEpochFenceDoesNotRewriteClosedReplayMarkers(t *testing.T) {
	backlog, err := NewDurableBacklog(filepath.Join(t.TempDir(), "backlog"), 4<<20, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	source := enabledPushSource(t, backlog, 1)
	if err := source.PushTranscriptSession(context.Background(), pushTestRun, []json.RawMessage{pushTestRecord(1, "closed marker")}, true); err != nil {
		t.Fatal(err)
	}
	pipeline := pushPipelineForTest(t, 1)
	pipeline.Now = func() time.Time { return time.Now().Add(2 * time.Minute) }
	if err := source.ProcessPushSource(context.Background(), pushTestRun, pipeline); err != nil {
		t.Fatal(err)
	}
	cursorPath := filepath.Join(backlog.dir, "sdk", pushTestRun+".cursor.json")
	checkpointPath := filepath.Join(backlog.dir, "sdk", pushTestRun+".checkpoint.json")
	cursorBefore, err := os.ReadFile(cursorPath)
	if err != nil {
		t.Fatal(err)
	}
	checkpointBefore, err := os.ReadFile(checkpointPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := backlog.DiscardStaleTranscriptCapture(context.Background(), keiruntime.TranscriptCaptureConfig{State: keiruntime.TranscriptCaptureEnabled, Epoch: 2, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	cursorAfter, err := os.ReadFile(cursorPath)
	if err != nil {
		t.Fatal(err)
	}
	checkpointAfter, err := os.ReadFile(checkpointPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(cursorBefore, cursorAfter) || !bytes.Equal(checkpointBefore, checkpointAfter) {
		t.Fatal("enabled epoch fence rewrote a closed replay marker that had no source data")
	}
}

func TestPushSourceRejectsMoreThanTwoThousandRecordsAtC10(t *testing.T) {
	backlog, err := NewDurableBacklog(filepath.Join(t.TempDir(), "backlog"), 4<<20, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	source := enabledPushSource(t, backlog, 1)
	records := make([]json.RawMessage, MaxChunkRecords+1)
	for i := range records {
		records[i] = pushTestRecord(uint64(i+1), "bounded")
	}
	err = source.AppendTranscriptRecords(context.Background(), pushTestRun, records)
	var pushErr *keiruntime.TranscriptPushError
	if !errors.As(err, &pushErr) || pushErr.Status != http.StatusBadRequest || pushErr.Retryable {
		t.Fatalf("oversized C10 batch error=%T %v, want permanent 400", err, err)
	}
	if _, err := os.Stat(filepath.Join(backlog.dir, "sdk", pushTestRun+".jsonl")); !os.IsNotExist(err) {
		t.Fatalf("over-limit records were spooled: %v", err)
	}
}

func TestPushSourceCursorCorruptionRecoversDurableHighWaterCheckpoint(t *testing.T) {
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
	recovered, err := source.loadPushCursor(pushTestRun)
	if err != nil {
		t.Fatalf("checkpoint did not recover corrupt cursor: %v", err)
	}
	if recovered.LastAcceptedRecordSeq != 1 || recovered.NextChunkSeq != 0 {
		t.Fatalf("recovered cursor lost high-water state: %+v", recovered)
	}
	if _, err := os.Stat(cursorPath); err != nil {
		t.Fatalf("recovered cursor was not durably restored: %v", err)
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
	if err := source.AppendTranscriptRecords(context.Background(), pushTestRun, []json.RawMessage{pushTestRecord(2, "new epoch")}); err != nil {
		t.Fatal(err)
	}
	if err := coordinator.ApplyConfig(context.Background(), keiruntime.TranscriptCaptureConfig{State: keiruntime.TranscriptCapturePurging, Epoch: 3, ExpiresAt: time.Now().Add(time.Hour)}, backlog); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(backlog.dir, "sdk", pushTestRun+".jsonl")); !os.IsNotExist(err) {
		t.Fatalf("purging did not remove SDK spool: %v", err)
	}
	cursor, err := source.loadPushCursor(pushTestRun)
	if err != nil || cursor.Epoch != 3 || cursor.LastAcceptedRecordSeq != 2 {
		t.Fatalf("purge reset durable sequence barrier: cursor=%+v err=%v", cursor, err)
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
	return pushTestRecordFor(pushTestRun, seq, text)
}

func pushTestRecordFor(runID string, seq uint64, text string) json.RawMessage {
	return json.RawMessage(`{"v":1,"trace":{"trace_session_id":"0193f6a2-7c1e-7b3a-9d2e-4f8a1c2b3d4e","agent_run_id":"` + runID + `","parent_agent_run_id":null,"linkage":"none"},"source_id":"sdk:` + runID + `","record_seq":` + fmt.Sprint(seq) + `,"harness_kind":"sdk","role":"agent","kind":"message","native":{"text":"` + text + `"}}`)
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

type mutableCanonicalTrace struct{ ready bool }

func (c *mutableCanonicalTrace) ResolveCanonicalTrace(_ context.Context, ref traceref.TraceRef) (traceref.TraceRef, bool, error) {
	return ref, c.ready, nil
}

func (c *mutableCanonicalTrace) IsCanonicalSession(context.Context, string) (bool, error) {
	return c.ready, nil
}

type blockedSessionCanonical struct{ blocked map[string]bool }

func (c blockedSessionCanonical) ResolveCanonicalTrace(_ context.Context, trace traceref.TraceRef) (traceref.TraceRef, bool, error) {
	return trace, !c.blocked[trace.TraceSessionID.String()], nil
}

func (c blockedSessionCanonical) IsCanonicalSession(_ context.Context, session string) (bool, error) {
	return !c.blocked[session], nil
}

func TestCanonicalTimeoutDropsOnlyPendingSourceSuffix(t *testing.T) {
	backlog, err := NewDurableBacklog(filepath.Join(t.TempDir(), "backlog"), 4<<20, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	source := enabledPushSource(t, backlog, 1)
	if err := source.AppendTranscriptRecords(context.Background(), pushTestRun, []json.RawMessage{pushTestRecord(1, "previous coverage"), pushTestRecord(2, "unacknowledged suffix")}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(backlog.dir, "sdk", pushTestRun+".jsonl")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	firstNewline := bytes.IndexByte(data, '\n')
	if firstNewline < 0 {
		t.Fatal("test source has no first record boundary")
	}
	cursor, err := source.loadPushCursor(pushTestRun)
	if err != nil {
		t.Fatal(err)
	}
	cursor.Offset = int64(firstNewline + 1)
	cursor.LastSealedRecordSeq = 1
	cursor.NextChunkSeq = 1
	clock := time.Now().UTC()
	cursor.CanonicalWaitStartedAt = clock.Add(-pushCanonicalWaitTimeout - time.Second)
	if err := source.savePushCursor(pushTestRun, cursor); err != nil {
		t.Fatal(err)
	}
	pipeline := pushPipelineForTest(t, 1)
	pipeline.Canonical = &mutableCanonicalTrace{}
	pipeline.Now = func() time.Time { return clock }
	if err := source.ProcessPushSource(context.Background(), pushTestRun, pipeline); err != nil {
		t.Fatal(err)
	}
	entries, err := source.ReadPushSourceEntries(pushTestRun)
	if err != nil || len(entries) != 1 || !strings.Contains(string(entries[0].Record), "previous coverage") {
		t.Fatalf("timeout did not preserve earlier coverage: entries=%d err=%v", len(entries), err)
	}
	cursor, err = source.loadPushCursor(pushTestRun)
	if err != nil || cursor.LastAcceptedRecordSeq != 2 || cursor.LastSealedRecordSeq != 1 || cursor.Offset != int64(firstNewline+1) {
		t.Fatalf("timeout damaged source cursor coverage: cursor=%+v err=%v", cursor, err)
	}
}

func TestPushSourceCanonicalWaitResetsWhenSessionBecomesCanonical(t *testing.T) {
	backlog, err := NewDurableBacklog(filepath.Join(t.TempDir(), "backlog"), 4<<20, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	source := enabledPushSource(t, backlog, 1)
	session1 := "0193f6a2-7c1e-7b3a-9d2e-4f8a1c2b3d4e"
	session2 := "0193f6a2-7c1f-7d10-8a11-2b3c4d5e6f71"
	session3 := "0193f6a2-7c1f-7d10-8a11-2b3c4d5e6f72"
	makeRecord := func(seq uint64, session string) json.RawMessage {
		var record Record
		if err := json.Unmarshal(pushTestRecord(seq, "canonical wait"), &record); err != nil {
			t.Fatal(err)
		}
		record.Trace = json.RawMessage(`{"trace_session_id":"` + session + `","agent_run_id":"` + pushTestRun + `","linkage":"none"}`)
		encoded, err := json.Marshal(record)
		if err != nil {
			t.Fatal(err)
		}
		return encoded
	}
	canonical := blockedSessionCanonical{blocked: map[string]bool{session2: true}}
	pipeline := pushPipelineForTest(t, 1)
	pipeline.Canonical = canonical
	clock := time.Now()
	pipeline.Now = func() time.Time { return clock }
	if err := source.AppendTranscriptRecords(context.Background(), pushTestRun, []json.RawMessage{makeRecord(1, session1), makeRecord(2, session2)}); err != nil {
		t.Fatal(err)
	}
	if err := source.ProcessPushSource(context.Background(), pushTestRun, pipeline); err != nil {
		t.Fatal(err)
	}
	first, _, err := backlog.Oldest()
	if err != nil || first.Metadata.FirstRecordSeq != 1 || first.Metadata.LastRecordSeq != 1 || first.Metadata.Tail {
		t.Fatalf("canonical prefix was not sealed before pending suffix: metadata=%+v err=%v", first.Metadata, err)
	}
	cursor, err := source.loadPushCursor(pushTestRun)
	if err != nil || cursor.CanonicalWaitStartedAt.IsZero() {
		t.Fatalf("canonical wait not recorded: cursor=%+v err=%v", cursor, err)
	}
	cursor.CanonicalWaitStartedAt = clock.Add(-23 * time.Hour)
	if err := source.savePushCursor(pushTestRun, cursor); err != nil {
		t.Fatal(err)
	}
	delete(canonical.blocked, session2)
	pipeline.Canonical = canonical
	if err := source.ProcessPushSource(context.Background(), pushTestRun, pipeline); err != nil {
		t.Fatal(err)
	}
	cursor, err = source.loadPushCursor(pushTestRun)
	if err != nil || !cursor.CanonicalWaitStartedAt.IsZero() || cursor.CanonicalWaitAttempts != 0 {
		t.Fatalf("canonical wait timer was not cleared: cursor=%+v err=%v", cursor, err)
	}
	canonical.blocked[session3] = true
	pipeline.Canonical = canonical
	if err := source.AppendTranscriptRecords(context.Background(), pushTestRun, []json.RawMessage{makeRecord(3, session3)}); err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(time.Minute)
	if err := source.ProcessPushSource(context.Background(), pushTestRun, pipeline); err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(2 * time.Hour)
	if err := source.ProcessPushSource(context.Background(), pushTestRun, pipeline); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(backlog.dir, "sdk", pushTestRun+".jsonl")
	entries, err := source.ReadPushSourceEntries(pushTestRun)
	if err != nil || len(entries) != 1 {
		t.Fatalf("new canonical wait did not retain only its pending suffix: entries=%d err=%v", len(entries), err)
	}
	var pending Record
	if err := json.Unmarshal(entries[0].Record, &pending); err != nil || pending.RecordSeq != 3 {
		t.Fatalf("unexpected canonical-wait suffix record: record=%+v err=%v", pending, err)
	}
	queued, _, err := backlog.entriesLocked()
	if err != nil || len(queued) < 2 {
		t.Fatalf("earlier canonical records were not sealed: queued=%d err=%v", len(queued), err)
	}
	if got := backlog.DropCounts()["canonical_session_timeout"]; got != 0 {
		t.Fatalf("fresh canonical wait was counted as expired: %d", got)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("source was removed during fresh canonical wait: %v", err)
	}
}

func TestCanonicalTimeoutDropsOnlySuffixAfterEarlierCanonicalRecord(t *testing.T) {
	backlog, err := NewDurableBacklog(filepath.Join(t.TempDir(), "backlog"), 4<<20, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	source := enabledPushSource(t, backlog, 1)
	session1 := "0193f6a2-7c1e-7b3a-9d2e-4f8a1c2b3d4e"
	session2 := "0193f6a2-7c1f-7d10-8a11-2b3c4d5e6f71"
	makeRecord := func(seq uint64, session string) json.RawMessage {
		var record Record
		if err := json.Unmarshal(pushTestRecord(seq, "canonical suffix test"), &record); err != nil {
			t.Fatal(err)
		}
		record.Trace = json.RawMessage(`{"trace_session_id":"` + session + `","agent_run_id":"` + pushTestRun + `","linkage":"none"}`)
		encoded, err := json.Marshal(record)
		if err != nil {
			t.Fatal(err)
		}
		return encoded
	}
	canonical := blockedSessionCanonical{blocked: map[string]bool{session2: true}}
	pipeline := pushPipelineForTest(t, 1)
	pipeline.Canonical = canonical
	clock := time.Now().UTC()
	pipeline.Now = func() time.Time { return clock }
	if err := source.AppendTranscriptRecords(context.Background(), pushTestRun, []json.RawMessage{makeRecord(1, session1), makeRecord(2, session2)}); err != nil {
		t.Fatal(err)
	}
	if err := source.ProcessPushSource(context.Background(), pushTestRun, pipeline); err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(pushCanonicalWaitTimeout + time.Second)
	if err := source.ProcessPushSource(context.Background(), pushTestRun, pipeline); err != nil {
		t.Fatal(err)
	}
	item, _, err := backlog.Oldest()
	if err != nil || item.Metadata.FirstRecordSeq != 1 || item.Metadata.LastRecordSeq != 1 {
		t.Fatalf("canonical prefix was lost when suffix timed out: metadata=%+v err=%v", item.Metadata, err)
	}
	if _, err := os.Stat(filepath.Join(backlog.dir, "sdk", pushTestRun+".jsonl")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("canonical timeout retained an empty source: %v", err)
	}
	if got := backlog.DropCounts()["canonical_session_timeout"]; got != 1 {
		t.Fatalf("timeout drop count=%d, want one suffix record", got)
	}
	cursor, err := source.loadPushCursor(pushTestRun)
	if err != nil || cursor.LastAcceptedRecordSeq != 2 || cursor.LastSealedRecordSeq != 1 || cursor.NextChunkSeq != 1 {
		t.Fatalf("canonical timeout lost prefix/high-water barriers: cursor=%+v err=%v", cursor, err)
	}
}

func TestCanonicalTimeoutClearsSavedIdleRetirementAfterOneHundredHours(t *testing.T) {
	backlog, err := NewDurableBacklog(filepath.Join(t.TempDir(), "backlog"), 4<<20, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	source := enabledPushSource(t, backlog, 1)
	if err := source.AppendTranscriptRecords(context.Background(), pushTestRun, []json.RawMessage{pushTestRecord(1, "pending before long timeout")}); err != nil {
		t.Fatal(err)
	}
	pipeline := pushPipelineForTest(t, 1)
	pipeline.Canonical = &mutableCanonicalTrace{}
	clock := time.Now().UTC()
	pipeline.Now = func() time.Time { return clock }
	cursor, err := source.loadPushCursor(pushTestRun)
	if err != nil {
		t.Fatal(err)
	}
	cursor.IdleRetiring = true
	cursor.CanonicalWaitStartedAt = clock.Add(-100 * time.Hour)
	if err := source.savePushCursor(pushTestRun, cursor); err != nil {
		t.Fatal(err)
	}
	if err := source.ProcessPushSource(context.Background(), pushTestRun, pipeline); err != nil {
		t.Fatal(err)
	}
	cursor, err = source.loadPushCursor(pushTestRun)
	if err != nil || cursor.IdleRetiring || !cursor.CanonicalWaitStartedAt.IsZero() || len(cursor.ReplayDigests) != 0 || cursor.LastAcceptedRecordSeq != 1 {
		t.Fatalf("canonical timeout retained fingerprint/retirement state or lost high-water mark: cursor=%+v err=%v", cursor, err)
	}
	if _, err := os.Stat(filepath.Join(backlog.dir, "sdk", pushTestRun+".jsonl")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("canonical timeout kept a zero-byte source: %v", err)
	}
	if err := source.AppendTranscriptRecords(context.Background(), pushTestRun, []json.RawMessage{pushTestRecord(2, "later flow after timeout")}); err != nil {
		t.Fatalf("empty run did not accept the next sequence after timeout: %v", err)
	}
	entries, err := source.ReadPushSourceEntries(pushTestRun)
	var pending Record
	if len(entries) == 1 {
		_ = json.Unmarshal(entries[0].Record, &pending)
	}
	if err != nil || len(entries) != 1 || pending.RecordSeq != 2 {
		t.Fatalf("post-timeout source entries=%+v err=%v", entries, err)
	}
}

func TestPushSourceBoundsWaitForNeverCanonicalSession(t *testing.T) {
	backlog, err := NewDurableBacklog(filepath.Join(t.TempDir(), "backlog"), 4<<20, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	source := enabledPushSource(t, backlog, 1)
	if err := source.AppendTranscriptRecords(context.Background(), pushTestRun, []json.RawMessage{pushTestRecord(1, "never canonical")}); err != nil {
		t.Fatal(err)
	}
	pipeline := pushPipelineForTest(t, 1)
	canonical := &mutableCanonicalTrace{}
	pipeline.Canonical = canonical
	clock := time.Now().UTC()
	pipeline.Now = func() time.Time { return clock }
	if err := source.ProcessPushSource(context.Background(), pushTestRun, pipeline); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(backlog.dir, "sdk", pushTestRun+".jsonl")); err != nil {
		t.Fatalf("source was dropped before timeout: %v", err)
	}
	clock = clock.Add(pushCanonicalWaitTimeout + time.Second)
	if err := source.ProcessPushSource(context.Background(), pushTestRun, pipeline); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(backlog.dir, "sdk", pushTestRun+".jsonl")
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("canonical timeout did not remove the empty source: %v", err)
	}
	if got := backlog.DropCounts()["canonical_session_timeout"]; got != 1 {
		t.Fatalf("timeout drop count=%d, want 1 record", got)
	}
	cursor, err := source.loadPushCursor(pushTestRun)
	if err != nil || cursor.LastAcceptedRecordSeq != 1 || cursor.NextChunkSeq != 0 {
		t.Fatalf("timeout lost sequence barrier: %+v err=%v", cursor, err)
	}
}

func TestPushUploadMetadataIncludesObservedTimesAndEmptyRedactionsObject(t *testing.T) {
	backlog, err := NewDurableBacklog(filepath.Join(t.TempDir(), "backlog"), 4<<20, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	source := enabledPushSource(t, backlog, 1)
	observedLater := "2026-12-31T20:15:16.123456789Z"
	observedEarlier := "2026-12-31T19:15:16.123456789Z"
	var first, second Record
	if err := json.Unmarshal(pushTestRecord(1, "timestamped later"), &first); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(pushTestRecord(2, "timestamped earlier"), &second); err != nil {
		t.Fatal(err)
	}
	first.ObservedAt, second.ObservedAt = &observedLater, &observedEarlier
	encodedFirst, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	encodedSecond, err := json.Marshal(second)
	if err != nil {
		t.Fatal(err)
	}
	if err := source.AppendTranscriptRecords(context.Background(), pushTestRun, []json.RawMessage{encodedFirst, encodedSecond}); err != nil {
		t.Fatal(err)
	}
	pipeline := pushPipelineForTest(t, 1)
	pipeline.Now = func() time.Time { return time.Now().Add(2 * time.Minute) }
	if err := source.ProcessPushSource(context.Background(), pushTestRun, pipeline); err != nil {
		t.Fatal(err)
	}
	item, _, err := backlog.Oldest()
	if err != nil {
		t.Fatal(err)
	}
	wantFirst, _ := time.Parse(time.RFC3339Nano, observedEarlier)
	wantLast, _ := time.Parse(time.RFC3339Nano, observedLater)
	if item.Metadata.FirstObservedAt == nil || item.Metadata.LastObservedAt == nil || !item.Metadata.FirstObservedAt.Equal(wantFirst) || !item.Metadata.LastObservedAt.Equal(wantLast) {
		t.Fatalf("observed times missing or changed: first=%v last=%v", item.Metadata.FirstObservedAt, item.Metadata.LastObservedAt)
	}
	metadata, err := json.Marshal(item.Metadata)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(metadata), `"redactions":{}`) {
		t.Fatalf("empty redactions were not encoded as an object: %s", metadata)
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

func TestPushSourceCursorCorruptionAfterCompactionPreservesChunkSequence(t *testing.T) {
	backlog, err := NewDurableBacklog(filepath.Join(t.TempDir(), "backlog"), 20<<20, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	source := enabledPushSource(t, backlog, 1)
	large := strings.Repeat("z", 950_000)
	for sequence := uint64(1); sequence <= 5; sequence++ {
		if err := source.AppendTranscriptRecords(context.Background(), pushTestRun, []json.RawMessage{pushTestRecord(sequence, large)}); err != nil {
			t.Fatal(err)
		}
	}
	pipeline := pushPipelineForTest(t, 1)
	clock := time.Now().Add(2 * time.Minute)
	pipeline.Now = func() time.Time { return clock }
	if err := source.ProcessPushSource(context.Background(), pushTestRun, pipeline); err != nil {
		t.Fatal(err)
	}
	checkpoint, ok, err := source.loadPushCheckpoint(pushTestRun)
	if err != nil || !ok || checkpoint.NextChunkSeq != 1 || checkpoint.LastSealedRecordSeq != 4 {
		t.Fatalf("checkpoint before corruption=%+v found=%v err=%v", checkpoint, ok, err)
	}
	sourcePath := filepath.Join(backlog.dir, "sdk", pushTestRun+".jsonl")
	if file, err := os.OpenFile(sourcePath, os.O_WRONLY|os.O_APPEND, 0600); err != nil {
		t.Fatal(err)
	} else {
		_, writeErr := file.WriteString(`{"torn":true`)
		closeErr := file.Close()
		if writeErr != nil || closeErr != nil {
			t.Fatalf("append torn source suffix: write=%v close=%v", writeErr, closeErr)
		}
	}
	if err := source.AppendTranscriptRecords(context.Background(), pushTestRun, []json.RawMessage{pushTestRecord(6, "resumed after cursor corruption")}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(source.cursorPath(pushTestRun), []byte(`{`), 0600); err != nil {
		t.Fatal(err)
	}
	clock = time.Now().Add(12 * time.Minute)
	if err := source.ProcessPushSource(context.Background(), pushTestRun, pipeline); err != nil {
		t.Fatalf("processing after cursor restore failed: %v", err)
	}
	backlog.mu.Lock()
	queueEntries, _, err := backlog.entriesLocked()
	if err != nil {
		backlog.mu.Unlock()
		t.Fatal(err)
	}
	foundTail := false
	for _, queueEntry := range queueEntries {
		data, readErr := os.ReadFile(filepath.Join(backlog.dir, queueEntry.name))
		if readErr != nil {
			backlog.mu.Unlock()
			t.Fatal(readErr)
		}
		var item UploadItem
		if err := json.Unmarshal(data, &item); err != nil {
			backlog.mu.Unlock()
			t.Fatal(err)
		}
		if item.Metadata.Tail && item.Metadata.ChunkSeq == 1 && item.Metadata.LastRecordSeq == 6 {
			foundTail = true
		}
	}
	backlog.mu.Unlock()
	if !foundTail {
		t.Fatal("post-recovery upload did not preserve chunk high-water or record coverage")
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

func TestClosedRunReplayBarriersStaySmallUnderBacklogCap(t *testing.T) {
	backlog, err := NewDurableBacklog(filepath.Join(t.TempDir(), "backlog"), 2<<20, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	source := enabledPushSource(t, backlog, 1)
	pipeline := pushPipelineForTest(t, 1)
	pipeline.Now = func() time.Time { return time.Now().Add(2 * time.Minute) }
	for i := 0; i < 12; i++ {
		runUUID, err := uuid.NewV7()
		if err != nil {
			t.Fatal(err)
		}
		runID := runUUID.String()
		record := pushTestRecordFor(runID, 1, "small closed run")
		if _, err := validatePushRecord(record, runID); err != nil {
			t.Fatalf("test record invalid: %s: %v", record, err)
		}
		if err := source.AppendTranscriptRecords(context.Background(), runID, []json.RawMessage{record}); err != nil {
			t.Fatalf("append closed run %d: %v", i, err)
		}
		if err := source.ProcessPushSource(context.Background(), runID, pipeline); err != nil {
			t.Fatalf("process closed run %d: %v", i, err)
		}
		if err := source.PushTranscriptSession(context.Background(), runID, nil, true); err != nil {
			t.Fatalf("close run %d: %v", i, err)
		}
		if err := source.ProcessPushSource(context.Background(), runID, pipeline); err != nil {
			t.Fatalf("finalize run %d: %v", i, err)
		}
		cursor, err := source.loadPushCursor(runID)
		if err != nil || len(cursor.ReplayDigests) != 0 || !cursor.Closed {
			t.Fatalf("run %d did not shrink to replay barrier: %+v err=%v", i, cursor, err)
		}
	}
	var markerBytes int64
	files, err := os.ReadDir(filepath.Join(backlog.dir, "sdk"))
	if err != nil {
		t.Fatal(err)
	}
	var checkpointCount int
	for _, file := range files {
		if strings.HasSuffix(file.Name(), ".checkpoint.json") {
			checkpointCount++
		}
		if file.IsDir() {
			continue
		}
		info, err := file.Info()
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(file.Name(), ".checkpoint.json") || strings.HasSuffix(file.Name(), ".cursor.json") {
			if info.Size() > 4096 {
				t.Fatalf("closed marker %s exceeds 4 KiB: %d", file.Name(), info.Size())
			}
			markerBytes += info.Size()
		}
	}
	if checkpointCount != 12 {
		t.Fatalf("found %d closed-run checkpoints, want 12", checkpointCount)
	}
	backlog.mu.Lock()
	spoolBytes, err := backlog.sdkSpoolBytesLocked()
	backlog.mu.Unlock()
	if err != nil || spoolBytes < markerBytes || spoolBytes >= 2<<20 {
		t.Fatalf("closed-run barriers were not counted or exhausted 2 MiB cap: bytes=%d marker_bytes=%d err=%v", spoolBytes, markerBytes, err)
	}
}

func TestPushSourceFullCapCommitAccountsReleasedPrefixAndDoesNotDuplicate(t *testing.T) {
	backlog, err := NewDurableBacklog(filepath.Join(t.TempDir(), "backlog"), 16<<20, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	source := enabledPushSource(t, backlog, 1)
	for start := uint64(1); start <= 2001; start += 100 {
		end := start + 100
		if end > 2002 {
			end = 2002
		}
		batch := make([]json.RawMessage, 0, end-start)
		for seq := start; seq < end; seq++ {
			batch = append(batch, pushTestRecord(seq, "cap-accounted source payload"))
		}
		if err := source.AppendTranscriptRecords(context.Background(), pushTestRun, batch); err != nil {
			t.Fatal(err)
		}
	}
	otherRunUUID, err := uuid.NewV7()
	if err != nil {
		t.Fatal(err)
	}
	otherRun := otherRunUUID.String()
	retained := testUploadItemForRun(t, 64, 1, otherRun, "sdk:"+otherRun)
	if err := backlog.add(retained); err != nil {
		t.Fatal(err)
	}
	backlog.mu.Lock()
	_, queueBytes, err := backlog.entriesLocked()
	spoolBytes, spoolErr := backlog.sdkSpoolBytesLocked()
	if err == nil && spoolErr == nil {
		backlog.capBytes = queueBytes + spoolBytes + (64 << 10)
	}
	backlog.mu.Unlock()
	if err != nil || spoolErr != nil {
		t.Fatalf("measure full-cap setup: queue=%v spool=%v", err, spoolErr)
	}
	pipeline := pushPipelineForTest(t, 1)
	pipeline.Now = func() time.Time { return time.Now().Add(2 * time.Minute) }
	if err := source.ProcessPushSource(context.Background(), pushTestRun, pipeline); err != nil {
		t.Fatalf("source commit failed at released-prefix cap: %v", err)
	}
	cursor, err := source.loadPushCursor(pushTestRun)
	if err != nil || cursor.LastSealedRecordSeq != MaxChunkRecords || cursor.NextChunkSeq != 1 {
		t.Fatalf("first capped chunk did not commit exactly once: cursor=%+v err=%v", cursor, err)
	}
	if err := source.ProcessPushSource(context.Background(), pushTestRun, pipeline); err != nil {
		t.Fatalf("repeated process pass failed: %v", err)
	}
	items, _, err := backlog.entriesLocked()
	if err != nil || len(items) != 3 {
		t.Fatalf("repeated pass queue entries=%d err=%v, want retained item plus two source chunks", len(items), err)
	}
	foundRetained := false
	for _, entry := range items {
		data, err := os.ReadFile(filepath.Join(backlog.dir, entry.name))
		if err != nil {
			t.Fatal(err)
		}
		var item UploadItem
		if err := json.Unmarshal(data, &item); err != nil {
			t.Fatal(err)
		}
		if item.Metadata.ContentDigest == retained.Metadata.ContentDigest {
			foundRetained = true
		}
	}
	if !foundRetained {
		t.Fatal("full-cap source processing evicted another run's sealed chunk")
	}
}

func TestNearCapManyClosedRunsDrainOneChunkPerPassWithoutDeadlock(t *testing.T) {
	const capBytes = 8 << 20
	backlog, err := NewDurableBacklog(filepath.Join(t.TempDir(), "backlog"), capBytes, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	source := enabledPushSource(t, backlog, 1)
	payload := strings.Repeat("x", 36<<10)
	sdkDir := filepath.Join(backlog.dir, "sdk")
	if err := os.MkdirAll(sdkDir, 0700); err != nil {
		t.Fatal(err)
	}
	var runs []string
	var estimated int64
	for i := 0; i < 400 && estimated < capBytes; i++ {
		runUUID, err := uuid.NewV7()
		if err != nil {
			t.Fatal(err)
		}
		runID := runUUID.String()
		record := pushTestRecordFor(runID, 1, payload)
		entryBytes, err := json.Marshal(pushSourceEntry{Epoch: 1, Record: record})
		if err != nil {
			t.Fatal(err)
		}
		cursor := pushSourceCursor{Epoch: 1, LastAcceptedRecordSeq: 1, LastRecordAt: time.Now().Add(-time.Hour)}
		cursorBytes, err := json.Marshal(cursor)
		if err != nil {
			t.Fatal(err)
		}
		checkpointBytes, err := json.Marshal(checkpointFromCursor(cursor))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sdkDir, runID+".jsonl"), append(entryBytes, '\n'), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sdkDir, runID+".cursor.json"), cursorBytes, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sdkDir, runID+".checkpoint.json"), checkpointBytes, 0600); err != nil {
			t.Fatal(err)
		}
		runs = append(runs, runID)
		estimated += int64(len(entryBytes) + 1 + len(cursorBytes) + len(checkpointBytes))
	}
	if len(runs) < 200 {
		t.Fatalf("near-cap setup created only %d runs", len(runs))
	}
	for _, runID := range runs {
		path := filepath.Join(sdkDir, runID+".cursor.json")
		var cursor pushSourceCursor
		data, err := os.ReadFile(path)
		if err != nil || json.Unmarshal(data, &cursor) != nil {
			t.Fatalf("load open cursor for close simulation: %v", err)
		}
		cursor.Closed = true
		cursorBytes, err := json.Marshal(cursor)
		if err != nil {
			t.Fatal(err)
		}
		checkpointBytes, err := json.Marshal(checkpointFromCursor(cursor))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, cursorBytes, 0600); err != nil {
			t.Fatalf("persist close cursor for %s: %v", runID, err)
		}
		if err := os.WriteFile(filepath.Join(sdkDir, runID+".checkpoint.json"), checkpointBytes, 0600); err != nil {
			t.Fatalf("persist close checkpoint for %s: %v", runID, err)
		}
	}
	backlog.mu.Lock()
	spoolBytes, err := backlog.sdkSpoolBytesLocked()
	backlog.mu.Unlock()
	if err != nil || spoolBytes <= capBytes {
		t.Fatalf("close-state writes did not reproduce over-cap spool: spool=%d cap=%d err=%v", spoolBytes, capBytes, err)
	}
	pipeline := pushPipelineForTest(t, 1)
	pipeline.Canonical = canonicalFunc(func(context.Context, string) (bool, error) { return true, nil })
	pipeline.Now = func() time.Time { return time.Now().Add(2 * time.Minute) }
	var uploads int
	uploader := Uploader{
		Backlog: backlog,
		Transport: uploadFunc(func(_ context.Context, items []UploadItem) (BatchResponse, error) {
			uploads += len(items)
			results := make([]BatchResult, len(items))
			for i := range items {
				results[i] = BatchResult{Index: i, Status: "created"}
			}
			return BatchResponse{Results: results}, nil
		}),
		Canonical: canonicalFunc(func(context.Context, string) (bool, error) { return true, nil }),
		Audit:     auditFunc(func(context.Context) (bool, error) { return true, nil }),
		Settings: func() EffectiveSettings {
			return EffectiveSettings{Known: true, Enabled: true, Epoch: 1, BytesPerMinute: DefaultTranscriptBudget, BurstBytes: DefaultTranscriptBurst}
		},
	}
	var processFailures []error
	for pass := 0; pass < 40; pass++ {
		pending, err := source.PendingRunIDs()
		if err != nil {
			t.Fatal(err)
		}
		if len(pending) == 0 {
			break
		}
		if pass == 0 && len(pending) < 2 {
			t.Fatalf("first processing pass did not cover multiple source runs: %d", len(pending))
		}
		batch := pending
		if len(batch) > 24 {
			batch = batch[:24]
		}
		for _, runID := range batch {
			if err := source.ProcessPushSource(context.Background(), runID, pipeline); err != nil {
				processFailures = append(processFailures, err)
			}
		}
		if pass == 0 {
			backlog.mu.Lock()
			queued, _, queueErr := backlog.entriesLocked()
			backlog.mu.Unlock()
			if queueErr != nil || len(queued) != 1 {
				t.Fatalf("first over-cap processing batch queued %d chunks, err=%v; want one before its single flush", len(queued), queueErr)
			}
		}
		if err := uploader.Flush(context.Background()); err != nil {
			t.Fatalf("one uploader flush after pass %d: %v", pass, err)
		}
	}
	pending, err := source.PendingRunIDs()
	if err != nil || len(pending) != 0 {
		var firstFailure error
		if len(processFailures) > 0 {
			firstFailure = processFailures[0]
		}
		t.Fatalf("over-cap source runs deadlocked after pass/flush cycles: pending=%d uploads=%d process_failures=%d first_failure=%v err=%v", len(pending), uploads, len(processFailures), firstFailure, err)
	}
	if uploads < len(runs) {
		t.Fatalf("uploaded %d chunks for %d source runs", uploads, len(runs))
	}
}

func TestClosedSmallChunkGetsOneBoundedOvershootAndDrains(t *testing.T) {
	backlog, err := NewDurableBacklog(filepath.Join(t.TempDir(), "backlog"), 1<<20, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	source := enabledPushSource(t, backlog, 1)
	if err := source.AppendTranscriptRecords(context.Background(), pushTestRun, []json.RawMessage{pushTestRecord(1, "tiny closed source")}); err != nil {
		t.Fatal(err)
	}
	if err := source.PushTranscriptSession(context.Background(), pushTestRun, nil, true); err != nil {
		t.Fatal(err)
	}
	backlog.mu.Lock()
	_, queueBytes, err := backlog.entriesLocked()
	spoolBytes, spoolErr := backlog.sdkSpoolBytesLocked()
	if err == nil && spoolErr == nil {
		backlog.capBytes = queueBytes + spoolBytes
	}
	backlog.mu.Unlock()
	if err != nil || spoolErr != nil {
		t.Fatalf("measure closed small source: queue=%v spool=%v", err, spoolErr)
	}
	if err := source.ProcessPushSource(context.Background(), pushTestRun, pushPipelineForTest(t, 1)); err != nil {
		t.Fatalf("close-only small chunk did not drain through bounded overshoot: %v", err)
	}
	item, path, err := backlog.Oldest()
	if err != nil || item.Metadata.Tail || item.Metadata.ChunkSeq != 0 {
		t.Fatalf("explicit close did not finalize as non-tail: metadata=%+v err=%v", item.Metadata, err)
	}
	backlog.mu.Lock()
	_, queueBytes, err = backlog.entriesLocked()
	spoolBytes, spoolErr = backlog.sdkSpoolBytesLocked()
	capBytes := backlog.capBytes
	backlog.mu.Unlock()
	if err != nil || spoolErr != nil || queueBytes+spoolBytes > capBytes+maxTranscriptChunkOvershoot {
		t.Fatalf("one-chunk overshoot was not bounded: queue=%d spool=%d cap=%d errors=%v/%v", queueBytes, spoolBytes, capBytes, err, spoolErr)
	}
	if err := backlog.Remove(path); err != nil {
		t.Fatal(err)
	}
	backlog.mu.Lock()
	_, queueBytes, err = backlog.entriesLocked()
	spoolBytes, spoolErr = backlog.sdkSpoolBytesLocked()
	backlog.mu.Unlock()
	if err != nil || spoolErr != nil || queueBytes+spoolBytes > capBytes {
		t.Fatalf("metadata-only closed marker did not shrink below cap after drain: queue=%d spool=%d cap=%d errors=%v/%v", queueBytes, spoolBytes, capBytes, err, spoolErr)
	}
	for _, suffix := range []string{".cursor.json", ".checkpoint.json"} {
		info, err := os.Stat(filepath.Join(backlog.dir, "sdk", pushTestRun+suffix))
		if err != nil || info.Size() > 512 {
			t.Fatalf("closed marker %s did not shrink: info=%v err=%v", suffix, info, err)
		}
	}
}

func TestPushSourceIdleRetirementFinalizesAndResumesAtNextSequences(t *testing.T) {
	backlog, err := NewDurableBacklog(filepath.Join(t.TempDir(), "backlog"), 4<<20, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	source := enabledPushSource(t, backlog, 1)
	clock := time.Now().Add(2 * time.Minute)
	pipeline := pushPipelineForTest(t, 1)
	pipeline.Now = func() time.Time { return clock }
	if err := source.AppendTranscriptRecords(context.Background(), pushTestRun, []json.RawMessage{pushTestRecord(1, "idle record one")}); err != nil {
		t.Fatal(err)
	}
	if err := source.ProcessPushSource(context.Background(), pushTestRun, pipeline); err != nil {
		t.Fatal(err)
	}
	tail, _, err := backlog.Oldest()
	if err != nil || !tail.Metadata.Tail || tail.Metadata.ChunkSeq != 0 {
		t.Fatalf("initial tail=%+v err=%v", tail.Metadata, err)
	}
	cursor, err := source.loadPushCursor(pushTestRun)
	if err != nil {
		t.Fatal(err)
	}
	cursor.IdleRetiring = true // persisted intent simulates a crash before final chunk commit.
	if err := source.savePushCursor(pushTestRun, cursor); err != nil {
		t.Fatal(err)
	}
	if err := source.AppendTranscriptRecords(context.Background(), pushTestRun, []json.RawMessage{pushTestRecord(2, "must not change retiring chunk")}); err == nil {
		t.Fatal("append changed a source whose idle finalization was pending")
	} else {
		var pushErr *keiruntime.TranscriptPushError
		if !errors.As(err, &pushErr) || pushErr.Status != http.StatusServiceUnavailable {
			t.Fatalf("retiring append error=%T %v, want retryable 503", err, err)
		}
	}
	clock = time.Now().Add(pushSourceIdleRetireAfter + time.Minute)
	if err := source.ProcessPushSource(context.Background(), pushTestRun, pipeline); err != nil {
		t.Fatal(err)
	}
	items, _, err := backlog.entriesLocked()
	if err != nil || len(items) != 2 {
		t.Fatalf("tail finalization items=%d err=%v", len(items), err)
	}
	var finalized UploadItem
	for _, entry := range items {
		data, err := os.ReadFile(filepath.Join(backlog.dir, entry.name))
		if err != nil {
			t.Fatal(err)
		}
		var item UploadItem
		if err := json.Unmarshal(data, &item); err != nil {
			t.Fatal(err)
		}
		if !item.Metadata.Tail {
			finalized = item
		}
	}
	if finalized.Metadata.ChunkSeq != 1 || finalized.Metadata.FirstRecordSeq != 1 || finalized.Metadata.LastRecordSeq != 1 {
		t.Fatalf("idle finalization did not use a new sequence and preserve coverage: %+v", finalized.Metadata)
	}
	if _, err := os.Stat(filepath.Join(backlog.dir, "sdk", pushTestRun+".jsonl")); !os.IsNotExist(err) {
		t.Fatalf("idle-closed source remains: %v", err)
	}
	if err := source.AppendTranscriptRecords(context.Background(), pushTestRun, []json.RawMessage{pushTestRecord(2, "resumed record two")}); err != nil {
		t.Fatal(err)
	}
	clock = time.Now().Add(2 * time.Minute)
	if err := source.ProcessPushSource(context.Background(), pushTestRun, pipeline); err != nil {
		t.Fatal(err)
	}
	items, _, err = backlog.entriesLocked()
	if err != nil || len(items) != 3 {
		t.Fatalf("resumed run items=%d err=%v", len(items), err)
	}
	cursor, err = source.loadPushCursor(pushTestRun)
	if err != nil || cursor.NextChunkSeq != 2 || cursor.LastAcceptedRecordSeq != 2 {
		t.Fatalf("resumed cursor=%+v err=%v", cursor, err)
	}
}

func TestExplicitCloseAfterIdleWindowStaysPermanentlyClosed(t *testing.T) {
	backlog, err := NewDurableBacklog(filepath.Join(t.TempDir(), "backlog"), 4<<20, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	source := enabledPushSource(t, backlog, 1)
	pipeline := pushPipelineForTest(t, 1)
	clock := time.Now().Add(2 * time.Minute)
	pipeline.Now = func() time.Time { return clock }
	if err := source.AppendTranscriptRecords(context.Background(), pushTestRun, []json.RawMessage{pushTestRecord(1, "explicit close is final")}); err != nil {
		t.Fatal(err)
	}
	if err := source.ProcessPushSource(context.Background(), pushTestRun, pipeline); err != nil {
		t.Fatal(err)
	}
	if err := source.PushTranscriptSession(context.Background(), pushTestRun, nil, true); err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(pushSourceIdleRetireAfter + time.Minute)
	if err := source.ProcessPushSource(context.Background(), pushTestRun, pipeline); err != nil {
		t.Fatal(err)
	}
	cursor, err := source.loadPushCursor(pushTestRun)
	if err != nil || !cursor.Closed || cursor.IdleClosed {
		t.Fatalf("explicit close became idle-reopenable: cursor=%+v err=%v", cursor, err)
	}
	if err := source.AppendTranscriptRecords(context.Background(), pushTestRun, []json.RawMessage{pushTestRecord(2, "must stay closed")}); err == nil {
		t.Fatal("explicitly closed run accepted a later record")
	} else {
		var pushErr *keiruntime.TranscriptPushError
		if !errors.As(err, &pushErr) || pushErr.Status != http.StatusConflict {
			t.Fatalf("closed append error=%T %v, want permanent 409", err, err)
		}
	}
}

func TestPushSourceResumeReplacesTailWithoutLosingEarlierCoverage(t *testing.T) {
	backlog, err := NewDurableBacklog(filepath.Join(t.TempDir(), "backlog"), 4<<20, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	source := enabledPushSource(t, backlog, 1)
	pipeline := pushPipelineForTest(t, 1)
	clock := time.Now().Add(2 * time.Minute)
	pipeline.Now = func() time.Time { return clock }
	if err := source.AppendTranscriptRecords(context.Background(), pushTestRun, []json.RawMessage{pushTestRecord(1, "first survives resume")}); err != nil {
		t.Fatal(err)
	}
	if err := source.ProcessPushSource(context.Background(), pushTestRun, pipeline); err != nil {
		t.Fatal(err)
	}
	if err := source.AppendTranscriptRecords(context.Background(), pushTestRun, []json.RawMessage{pushTestRecord(2, "resumed second")}); err != nil {
		t.Fatal(err)
	}
	clock = time.Now().Add(12 * time.Minute)
	if err := source.ProcessPushSource(context.Background(), pushTestRun, pipeline); err != nil {
		t.Fatal(err)
	}
	entries, err := source.ReadPushSourceEntries(pushTestRun)
	if err != nil || len(entries) != 2 || !strings.Contains(string(entries[0].Record), "first survives resume") || !strings.Contains(string(entries[1].Record), "resumed second") {
		t.Fatalf("source did not retain complete resumed coverage: entries=%d err=%v", len(entries), err)
	}
	item, _, err := backlog.Oldest()
	if err != nil {
		t.Fatal(err)
	}
	if item.Metadata.Tail == false || item.Metadata.FirstRecordSeq != 1 || item.Metadata.LastRecordSeq != 2 {
		t.Fatalf("replacement tail coverage=%+v, want records 1..2", item.Metadata)
	}
	if err := source.PushTranscriptSession(context.Background(), pushTestRun, nil, true); err != nil {
		t.Fatal(err)
	}
	if err := source.ProcessPushSource(context.Background(), pushTestRun, pipeline); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(backlog.dir, "sdk", pushTestRun+".jsonl")); !os.IsNotExist(err) {
		t.Fatalf("explicitly closed and covered source remains: %v", err)
	}
	cursor, err := source.loadPushCursor(pushTestRun)
	if err != nil || !cursor.Closed || len(cursor.ReplayDigests) != 0 || cursor.LastAcceptedRecordSeq != 2 {
		t.Fatalf("closed cursor=%+v err=%v", cursor, err)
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
