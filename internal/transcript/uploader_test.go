package transcript

import (
	"bytes"
	"context"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/traceref"
	keiruntime "github.com/HaikeiLabs/kei-connector-runtime/runtime"
	"github.com/HaikeiLabs/kei-connector-runtime/seal"
	"github.com/google/uuid"
)

type uploadFunc func(context.Context, []UploadItem) (BatchResponse, error)

func (f uploadFunc) BatchCreate(ctx context.Context, items []UploadItem) (BatchResponse, error) {
	return f(ctx, items)
}

type canonicalFunc func(context.Context, string) (bool, error)

func (f canonicalFunc) IsCanonicalSession(ctx context.Context, id string) (bool, error) {
	return f(ctx, id)
}

type auditFunc func(context.Context) (bool, error)

func (f auditFunc) BeginTranscriptBatch(ctx context.Context) (func(), bool, error) {
	admitted, err := f(ctx)
	return func() {}, admitted, err
}

func testUploadItem(t *testing.T, size int) UploadItem { return testUploadItemWithChunkSeq(t, size, 1) }

func testUploadItemWithChunkSeq(t *testing.T, size int, chunkSeq uint64) UploadItem {
	return testUploadItemForRun(t, size, chunkSeq, pushTestRun, "src_01")
}

func testUploadItemForRun(t *testing.T, size int, chunkSeq uint64, runID, sourceID string) UploadItem {
	t.Helper()
	pub, _, err := seal.GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	recipient, err := hpke.MLKEM768P256().NewPublicKey(pub)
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
	plain := make([]byte, size)
	if _, err := rand.Read(plain); err != nil {
		t.Fatal(err)
	}
	digest := "hmac-sha256:dk_01:" + strings.Repeat("a", 64)
	binding := seal.Binding{AgentRunID: runID, ChunkSeq: chunkSeq, ContentDigest: digest, FirstRecordSeq: 1, InstallationID: "inst_01", LastRecordSeq: 1, OrgID: "org_01", SourceID: sourceID, TraceSessionID: "0193f6a2-7c1e-7b3a-9d2e-4f8a1c2b3d4e", WorkspaceID: "ws_01"}
	envelope, err := seal.Seal(plain, binding, []seal.RecipientPublicKey{{KeyID: "rk_01", Key: recipient}}, "signer_01", signer)
	if err != nil {
		t.Fatal(err)
	}
	metadata := UploadMetadata{Trace: traceref.TraceRef{TraceSessionID: uuid.MustParse(binding.TraceSessionID), AgentRunID: uuid.MustParse(binding.AgentRunID), Linkage: traceref.LinkageNone}, SourceID: binding.SourceID, ChunkSeq: binding.ChunkSeq, ContentDigest: digest, RecipientKeyIDs: []string{"rk_01"}, RecordCount: 1, PlainBytes: size, FirstRecordSeq: 1, LastRecordSeq: 1, HarnessKind: "claude_code", PipelineVersion: PipelineVersion, CaptureEpoch: 1}
	returnItem, err := NewUploadItemFromSealedChunk(SealedChunk{Envelope: envelope, PipelineVersion: PipelineVersion, PlainBytes: size, RecordCount: 1, FirstRecordSeq: 1, LastRecordSeq: 1}, metadata)
	if err != nil {
		t.Fatal(err)
	}
	return returnItem
}
func testBacklog(t *testing.T, cap int64) *DurableBacklog {
	t.Helper()
	b, err := NewDurableBacklog(filepath.Join(t.TempDir(), "backlog"), cap, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestHeartbeatSettingsFailClosedAndHonorEnabledSnapshot(t *testing.T) {
	now := time.Now()
	unknown := SettingsFromHeartbeat(keiruntime.TranscriptCaptureConfig{State: keiruntime.TranscriptCaptureEnabled, Epoch: 1, ExpiresAt: now.Add(-time.Second)}, now)
	if unknown.Known {
		t.Fatal("expired heartbeat snapshot became effective")
	}
	enabled := SettingsFromHeartbeat(keiruntime.TranscriptCaptureConfig{State: keiruntime.TranscriptCaptureEnabled, Epoch: 2, ExpiresAt: now.Add(time.Minute)}, now)
	if !enabled.Known || !enabled.Enabled || enabled.BytesPerMinute != DefaultTranscriptBudget || enabled.BurstBytes != DefaultTranscriptBurst {
		t.Fatalf("effective settings=%+v", enabled)
	}
	disabled := SettingsFromHeartbeat(keiruntime.TranscriptCaptureConfig{State: keiruntime.TranscriptCaptureDisabled, Epoch: 3, ExpiresAt: now.Add(time.Minute)}, now)
	if !disabled.Known || disabled.Enabled {
		t.Fatalf("disabled settings=%+v", disabled)
	}
}

func TestUploaderBatchHoldsYieldLeaseUntilNetworkRequestReturns(t *testing.T) {
	gate := keiruntime.NewAuditYieldGate()
	gate.MarkAuditDrained()
	backlog := testBacklog(t, 1<<20)
	if err := backlog.add(testUploadItem(t, 64)); err != nil {
		t.Fatal(err)
	}
	started, unblock := make(chan struct{}), make(chan struct{})
	uploader := Uploader{
		Backlog: backlog,
		Settings: func() EffectiveSettings {
			return EffectiveSettings{Known: true, Enabled: true, BytesPerMinute: DefaultTranscriptBudget, BurstBytes: DefaultTranscriptBurst}
		},
		Canonical: canonicalFunc(func(context.Context, string) (bool, error) { return true, nil }),
		Audit:     gate,
		Transport: uploadFunc(func(context.Context, []UploadItem) (BatchResponse, error) {
			close(started)
			<-unblock
			return BatchResponse{Results: []BatchResult{{Index: 0, Status: "created"}}}, nil
		}),
	}
	flushDone := make(chan error, 1)
	go func() { flushDone <- uploader.Flush(context.Background()) }()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("transcript upload did not start")
	}
	gate.MarkAuditPending()
	auditStarted := make(chan func(), 1)
	go func() {
		release, err := gate.BeginAuditFlush(context.Background())
		if err != nil {
			auditStarted <- nil
			return
		}
		auditStarted <- release
	}()
	select {
	case <-auditStarted:
		t.Fatal("audit flush overlapped an active transcript batch")
	case <-time.After(20 * time.Millisecond):
	}
	close(unblock)
	if err := <-flushDone; err != nil {
		t.Fatal(err)
	}
	select {
	case release := <-auditStarted:
		if release == nil {
			t.Fatal("audit flush failed to acquire gate")
		}
		release()
	case <-time.After(time.Second):
		t.Fatal("audit flush did not acquire gate after transcript batch")
	}
}

func TestUploaderTokenBucketHonorsFakeClockBudget(t *testing.T) {
	now := time.Unix(1, 0)
	u := Uploader{Now: func() time.Time { return now }}
	settings := EffectiveSettings{BytesPerMinute: 600, BurstBytes: 600}
	if !u.takeBudget(settings, 600) {
		t.Fatal("initial burst was not available")
	}
	if u.takeBudget(settings, 1) {
		t.Fatal("uploader exceeded empty token bucket")
	}
	now = now.Add(time.Second)
	if !u.takeBudget(settings, 10) {
		t.Fatal("one second of byte budget was not replenished")
	}
	if u.takeBudget(settings, 1) {
		t.Fatal("uploader exceeded replenished token bucket")
	}
}

func TestUploaderDisabledDropsAndCountsBacklog(t *testing.T) {
	var drops int64
	b, err := NewDurableBacklog(filepath.Join(t.TempDir(), "backlog"), 1<<20, false, func(reason string, count int64) {
		if reason == "disabled" {
			drops += count
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := b.add(testUploadItem(t, 128)); err != nil {
		t.Fatal(err)
	}
	calls := 0
	u := Uploader{Backlog: b, Transport: uploadFunc(func(context.Context, []UploadItem) (BatchResponse, error) { calls++; return BatchResponse{}, nil }), Settings: func() EffectiveSettings { return EffectiveSettings{Known: true, Enabled: false} }, Canonical: canonicalFunc(func(context.Context, string) (bool, error) { return true, nil }), Audit: auditFunc(func(context.Context) (bool, error) { return true, nil })}
	if err := u.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if calls != 0 {
		t.Fatalf("upload calls=%d", calls)
	}
	if n, err := b.Bytes(); err != nil || n != 0 {
		t.Fatalf("queued bytes=%d err=%v", n, err)
	}
	if drops != 1 {
		t.Fatalf("disabled drops=%d", drops)
	}
}

func TestHTTPBatchCreateMultipartWireContract(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != transcriptEndpoint {
			t.Errorf("path=%q", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer runtime-token" {
			t.Errorf("authorization missing")
		}
		if !strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/mixed; boundary=") {
			t.Errorf("content-type=%q", r.Header.Get("Content-Type"))
		}
		mr, err := r.MultipartReader()
		if err != nil {
			t.Errorf("multipart reader: %v", err)
			return
		}
		want := []string{"metadata-0", "ciphertext-0"}
		types := []string{"application/json", "application/vnd.kei.seal"}
		for i := range want {
			p, err := mr.NextPart()
			if err != nil {
				t.Errorf("part %d: %v", i, err)
				return
			}
			if p.Header.Get("Content-ID") != "<"+want[i]+">" || p.Header.Get("Content-Type") != types[i] {
				t.Errorf("part %d headers=%v", i, p.Header)
			}
			_, _ = io.Copy(io.Discard, p)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"results":[{"index":0,"status":"created"}]}`))
	}))
	defer server.Close()
	transport := HTTPUploadTransport{BaseURL: server.URL, Token: "runtime-token"}
	got, err := transport.BatchCreate(context.Background(), []UploadItem{testUploadItem(t, 12)})
	if err != nil {
		t.Fatal(err)
	}
	if got.Results[0].Status != "created" {
		t.Fatalf("response=%+v", got)
	}
}

func TestUploaderHonorsRetryAfterAndItemRetryDisposition(t *testing.T) {
	b := testBacklog(t, 1<<20)
	_ = b.add(testUploadItem(t, 64))
	var waits []time.Duration
	calls := 0
	u := Uploader{Backlog: b, Settings: func() EffectiveSettings {
		return EffectiveSettings{Known: true, Enabled: true, BytesPerMinute: DefaultTranscriptBudget, BurstBytes: DefaultTranscriptBurst}
	}, Sleep: func(_ context.Context, d time.Duration) error { waits = append(waits, d); return nil }, Canonical: canonicalFunc(func(context.Context, string) (bool, error) { return true, nil }), Audit: auditFunc(func(context.Context) (bool, error) { return true, nil }), Transport: uploadFunc(func(_ context.Context, _ []UploadItem) (BatchResponse, error) {
		calls++
		if calls == 1 {
			return BatchResponse{}, &UploadHTTPError{StatusCode: 429, RetryAfter: "7"}
		}
		if calls == 2 {
			return BatchResponse{Results: []BatchResult{{Status: "rejected", Reason: "SIGNING_KEY_UNKNOWN", Retry: "LATER"}}}, nil
		}
		return BatchResponse{Results: []BatchResult{{Status: "duplicate"}}}, nil
	})}
	if err := u.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(waits) != 2 || waits[0] != 7*time.Second || waits[1] != 30*time.Second {
		t.Fatalf("retry waits=%v", waits)
	}
	if n, _ := b.Bytes(); n != 0 {
		t.Fatalf("backlog bytes=%d", n)
	}
}

func TestUploaderRetryNoneDropsAndCountsReason(t *testing.T) {
	b := testBacklog(t, 1<<20)
	if err := b.add(testUploadItem(t, 64)); err != nil {
		t.Fatal(err)
	}
	u := Uploader{Backlog: b, Settings: func() EffectiveSettings { return EffectiveSettings{Known: true, Enabled: true} }, Canonical: canonicalFunc(func(context.Context, string) (bool, error) { return true, nil }), Audit: auditFunc(func(context.Context) (bool, error) { return true, nil }), Transport: uploadFunc(func(context.Context, []UploadItem) (BatchResponse, error) {
		return BatchResponse{Results: []BatchResult{{Index: 0, Status: "rejected", Reason: "TRANSCRIPT_SIGNATURE_INVALID", Retry: "NONE"}}}, nil
	})}
	if err := u.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if counts := b.DropCounts(); counts["upload_rejected"] != 1 {
		t.Fatalf("default drop counts=%v", counts)
	}
	if n, _ := b.Bytes(); n != 0 {
		t.Fatalf("backlog bytes=%d", n)
	}
}

func TestValidateSealedUploadRejectsPlaintextAndBindingMismatches(t *testing.T) {
	base := testUploadItem(t, 64)
	plain := base
	plain.Ciphertext = []byte("unredacted plaintext record")
	if err := ValidateSealedUpload(plain); err == nil {
		t.Fatal("plaintext/non-envelope payload was accepted")
	}
	cases := []struct {
		name   string
		mutate func(*UploadItem)
	}{
		{name: "trace session", mutate: func(i *UploadItem) {
			i.Metadata.Trace.TraceSessionID = uuid.MustParse("0193f6a2-7c20-7d10-8a11-2b3c4d5e6f70")
		}},
		{name: "agent run", mutate: func(i *UploadItem) {
			i.Metadata.Trace.AgentRunID = uuid.MustParse("0193f6a2-7c20-7d10-8a11-2b3c4d5e6f70")
		}},
		{name: "source", mutate: func(i *UploadItem) { i.Metadata.SourceID = "src_other" }},
		{name: "chunk sequence", mutate: func(i *UploadItem) { i.Metadata.ChunkSeq++ }},
		{name: "first record", mutate: func(i *UploadItem) { i.Metadata.FirstRecordSeq++ }},
		{name: "last record", mutate: func(i *UploadItem) { i.Metadata.LastRecordSeq++ }},
		{name: "tail", mutate: func(i *UploadItem) { i.Metadata.Tail = true }},
		{name: "content digest", mutate: func(i *UploadItem) { i.Metadata.ContentDigest = "hmac-sha256:dk_02:" + strings.Repeat("b", 64) }},
		{name: "recipient IDs", mutate: func(i *UploadItem) { i.Metadata.RecipientKeyIDs = []string{"rk_other"} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			item := base
			item.Metadata = base.Metadata
			item.Metadata.RecipientKeyIDs = append([]string(nil), base.Metadata.RecipientKeyIDs...)
			tc.mutate(&item)
			if err := ValidateSealedUpload(item); err == nil {
				t.Fatal("binding mismatch was accepted")
			}
		})
	}
}

func TestUploaderCanonicalAndAuditGatesFailClosed(t *testing.T) {
	okCanonical := canonicalFunc(func(context.Context, string) (bool, error) { return true, nil })
	okAudit := auditFunc(func(context.Context) (bool, error) { return true, nil })
	cases := []struct {
		name      string
		canonical CanonicalSession
		audit     AuditYield
		wantErr   bool
	}{
		{name: "canonical nil", audit: okAudit, wantErr: true},
		{name: "canonical unavailable", canonical: canonicalFunc(func(context.Context, string) (bool, error) { return false, errors.New("resolver down") }), audit: okAudit, wantErr: true},
		{name: "canonical false", canonical: canonicalFunc(func(context.Context, string) (bool, error) { return false, nil }), audit: okAudit},
		{name: "audit nil", canonical: okCanonical, wantErr: true},
		{name: "audit unavailable", canonical: okCanonical, audit: auditFunc(func(context.Context) (bool, error) { return false, errors.New("spool status unavailable") }), wantErr: true},
		{name: "audit false", canonical: okCanonical, audit: auditFunc(func(context.Context) (bool, error) { return false, nil })},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := testBacklog(t, 1<<20)
			if err := b.add(testUploadItem(t, 64)); err != nil {
				t.Fatal(err)
			}
			calls := 0
			u := Uploader{Backlog: b, Transport: uploadFunc(func(context.Context, []UploadItem) (BatchResponse, error) {
				calls++
				return BatchResponse{Results: []BatchResult{{Index: 0, Status: "created"}}}, nil
			}), Settings: func() EffectiveSettings { return EffectiveSettings{Known: true, Enabled: true} }, Canonical: tc.canonical, Audit: tc.audit}
			err := u.Flush(context.Background())
			if (err != nil) != tc.wantErr {
				t.Fatalf("Flush error=%v wantErr=%t", err, tc.wantErr)
			}
			if calls != 0 {
				t.Fatalf("upload calls=%d with failed/unready gate", calls)
			}
			if n, _ := b.Bytes(); n == 0 {
				t.Fatal("gate failure removed queued chunk")
			}
		})
	}
	coordinator := keiruntime.NewTranscriptCaptureCoordinator(1)
	if _, err := NewHeartbeatUploader(testBacklog(t, 1<<20), uploadFunc(func(context.Context, []UploadItem) (BatchResponse, error) { return BatchResponse{}, nil }), coordinator, nil, okAudit); err == nil {
		t.Fatal("constructor accepted nil canonical gate")
	}
	if _, err := NewHeartbeatUploader(testBacklog(t, 1<<20), uploadFunc(func(context.Context, []UploadItem) (BatchResponse, error) { return BatchResponse{}, nil }), coordinator, okCanonical, nil); err == nil {
		t.Fatal("constructor accepted nil audit gate")
	}
}

func TestShutdownFlushDeadlineKeepsBlockedChunk(t *testing.T) {
	b := testBacklog(t, 1<<20)
	_ = b.add(testUploadItem(t, 64))
	u := Uploader{Backlog: b, Settings: func() EffectiveSettings { return EffectiveSettings{Known: true, Enabled: true} }, Canonical: canonicalFunc(func(context.Context, string) (bool, error) { return true, nil }), Audit: auditFunc(func(context.Context) (bool, error) { return true, nil }), Transport: uploadFunc(func(ctx context.Context, _ []UploadItem) (BatchResponse, error) {
		<-ctx.Done()
		return BatchResponse{}, ctx.Err()
	})}
	start := time.Now()
	err := u.ShutdownFlush(context.Background(), 40*time.Millisecond)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("shutdown error=%v", err)
	}
	if time.Since(start) > 300*time.Millisecond {
		t.Fatal("shutdown exceeded deadline")
	}
	if n, _ := b.Bytes(); n == 0 {
		t.Fatal("blocked upload was removed from durable backlog")
	}
}

func TestBacklogCapProtectsNewSealedChunkAndReturnsError(t *testing.T) {
	item := testUploadItem(t, 32)
	encoded, err := json.Marshal(item)
	if err != nil {
		t.Fatal(err)
	}
	backlog := testBacklog(t, int64(len(encoded)+64))
	if err := os.MkdirAll(filepath.Join(backlog.dir, "sdk"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(backlog.dir, "sdk", "active.jsonl"), bytes.Repeat([]byte("x"), 128), 0600); err != nil {
		t.Fatal(err)
	}
	err = backlog.add(item)
	var capErr *BacklogCapError
	if !errors.As(err, &capErr) {
		t.Fatalf("over-cap insertion error=%T %v, want typed BacklogCapError", err, err)
	}
	queued, _, err := backlog.Oldest()
	if err != nil {
		t.Fatalf("newly sealed chunk was evicted instead of protected: %v", err)
	}
	if queued.Metadata.ContentDigest != item.Metadata.ContentDigest {
		t.Fatal("protected queue item is not the newly sealed chunk")
	}
}

func TestCanonicalReferencesKeepSourceAndQueuedTranscriptIDs(t *testing.T) {
	backlog := testBacklog(t, 4<<20)
	sdkDir := filepath.Join(backlog.dir, "sdk")
	if err := os.MkdirAll(sdkDir, 0700); err != nil {
		t.Fatal(err)
	}
	record := Record{}
	if err := json.Unmarshal(pushTestRecord(1, "pending source"), &record); err != nil {
		t.Fatal(err)
	}
	record.Trace = json.RawMessage(`{"trace_session_id":"0193f6a2-7c1e-7b3a-9d2e-4f8a1c2b3d4e","agent_run_id":"` + pushTestRun + `","parent_agent_run_id":"0193f6a2-7c1f-7d10-8a11-2b3c4d5e6f71","spawned_by_agent_run_id":"0193f6a2-7c1f-7d10-8a11-2b3c4d5e6f72","linkage":"spawned"}`)
	recordBytes, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	sourceEntry, err := json.Marshal(pushSourceEntry{Epoch: 1, Record: recordBytes})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sdkDir, pushTestRun+".jsonl"), append(sourceEntry, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	queued := testUploadItem(t, 32)
	if err := backlog.add(queued); err != nil {
		t.Fatal(err)
	}
	references, err := backlog.CanonicalReferences(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := references.Sessions["0193f6a2-7c1e-7b3a-9d2e-4f8a1c2b3d4e"]; !ok {
		t.Fatal("active SDK source session omitted from pruning references")
	}
	for _, runID := range []string{pushTestRun, "0193f6a2-7c1f-7d10-8a11-2b3c4d5e6f71", "0193f6a2-7c1f-7d10-8a11-2b3c4d5e6f72"} {
		if _, ok := references.Runs[runID]; !ok {
			t.Fatalf("active SDK source run reference %s omitted from pruning references", runID)
		}
	}
	if _, ok := references.Sessions[queued.Metadata.Trace.TraceSessionID.String()]; !ok {
		t.Fatal("queued sealed session omitted from pruning references")
	}
	if _, ok := references.Runs[queued.Metadata.Trace.AgentRunID.String()]; !ok {
		t.Fatal("queued sealed run omitted from pruning references")
	}
}

func TestCursorRebasesAfterPurgeWithoutSourceButKeepsReplayBarrier(t *testing.T) {
	backlog, err := NewDurableBacklog(filepath.Join(t.TempDir(), "backlog"), 4<<20, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	coordinator := keiruntime.NewTranscriptCaptureCoordinator(1)
	enabledOne := keiruntime.TranscriptCaptureConfig{State: keiruntime.TranscriptCaptureEnabled, Epoch: 1, ExpiresAt: time.Now().Add(time.Hour)}
	if err := coordinator.ApplyConfig(context.Background(), enabledOne, backlog); err != nil {
		t.Fatal(err)
	}
	source, err := NewPushSource(backlog)
	if err != nil {
		t.Fatal(err)
	}
	source.SetCaptureCoordinator(coordinator)
	closeRunUUID, err := uuid.NewV7()
	if err != nil {
		t.Fatal(err)
	}
	closeRun := closeRunUUID.String()
	if err := source.AppendTranscriptRecords(context.Background(), pushTestRun, []json.RawMessage{pushTestRecord(1, "before purge")}); err != nil {
		t.Fatal(err)
	}
	if err := source.AppendTranscriptRecords(context.Background(), closeRun, []json.RawMessage{pushTestRecordFor(closeRun, 1, "close after purge")}); err != nil {
		t.Fatal(err)
	}
	if err := coordinator.ApplyConfig(context.Background(), keiruntime.TranscriptCaptureConfig{State: keiruntime.TranscriptCapturePurging, Epoch: 2, ExpiresAt: time.Now().Add(time.Hour)}, backlog); err != nil {
		t.Fatal(err)
	}
	if err := coordinator.ApplyConfig(context.Background(), keiruntime.TranscriptCaptureConfig{State: keiruntime.TranscriptCaptureEnabled, Epoch: 3, ExpiresAt: time.Now().Add(time.Hour)}, backlog); err != nil {
		t.Fatal(err)
	}
	if err := source.AppendTranscriptRecords(context.Background(), pushTestRun, []json.RawMessage{pushTestRecord(1, "old replay")}); err == nil {
		t.Fatal("old replay succeeded after epoch rebase")
	} else {
		var pushErr *keiruntime.TranscriptPushError
		if !errors.As(err, &pushErr) || pushErr.Status != http.StatusConflict {
			t.Fatalf("old replay error=%T %v, want permanent 409", err, err)
		}
	}
	if err := source.AppendTranscriptRecords(context.Background(), pushTestRun, []json.RawMessage{pushTestRecord(2, "new epoch record")}); err != nil {
		t.Fatalf("new record did not rebase a no-source cursor: %v", err)
	}
	if err := source.PushTranscriptSession(context.Background(), closeRun, nil, true); err != nil {
		t.Fatalf("close did not rebase a no-source cursor: %v", err)
	}
	pushCursor, err := source.loadPushCursor(pushTestRun)
	if err != nil || pushCursor.Epoch != 3 || pushCursor.LastAcceptedRecordSeq != 2 {
		t.Fatalf("rebased push cursor=%+v err=%v", pushCursor, err)
	}
	closeCursor, err := source.loadPushCursor(closeRun)
	if err != nil || closeCursor.Epoch != 3 || closeCursor.LastAcceptedRecordSeq != 1 || !closeCursor.Closed || closeCursor.IdleClosed {
		t.Fatalf("rebased close cursor=%+v err=%v", closeCursor, err)
	}
}

func TestEnabledFenceQuarantinesOnlyCorruptCheckpointRun(t *testing.T) {
	backlog := testBacklog(t, 4<<20)
	cfg := keiruntime.TranscriptCaptureConfig{State: keiruntime.TranscriptCaptureEnabled, Epoch: 1, ExpiresAt: time.Now().Add(time.Hour)}
	coordinator := keiruntime.NewTranscriptCaptureCoordinator(1)
	if err := coordinator.ApplyConfig(context.Background(), cfg, backlog); err != nil {
		t.Fatal(err)
	}
	source, err := NewPushSource(backlog)
	if err != nil {
		t.Fatal(err)
	}
	source.SetCaptureCoordinator(coordinator)
	goodID, err := uuid.NewV7()
	if err != nil {
		t.Fatal(err)
	}
	goodRun := goodID.String()
	if err := source.AppendTranscriptRecords(context.Background(), pushTestRun, []json.RawMessage{pushTestRecord(1, "corrupt checkpoint run")}); err != nil {
		t.Fatal(err)
	}
	if err := source.AppendTranscriptRecords(context.Background(), goodRun, []json.RawMessage{pushTestRecordFor(goodRun, 1, "healthy run")}); err != nil {
		t.Fatal(err)
	}
	checkpoint := filepath.Join(backlog.dir, "sdk", pushTestRun+".checkpoint.json")
	if err := os.WriteFile(checkpoint, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	backlog.mu.Lock()
	backlog.lastFenceKnown = false
	backlog.mu.Unlock()
	if err := backlog.DiscardStaleTranscriptCapture(context.Background(), cfg); err != nil {
		t.Fatalf("one corrupt checkpoint blocked enabled fence: %v", err)
	}
	if _, err := os.Stat(filepath.Join(backlog.dir, "sdk", pushTestRun+".jsonl")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("corrupt source was not quarantined: %v", err)
	}
	if _, err := os.Stat(filepath.Join(backlog.dir, "sdk", goodRun+".jsonl")); err != nil {
		t.Fatalf("healthy source was removed: %v", err)
	}
	if counts := backlog.DropCounts(); counts["corrupt_sdk_checkpoint"] != 1 {
		t.Fatalf("corrupt checkpoint drop was not counted: %+v", counts)
	}
	if err := source.AppendTranscriptRecords(context.Background(), goodRun, []json.RawMessage{pushTestRecordFor(goodRun, 2, "healthy run continues")}); err != nil {
		t.Fatalf("healthy run stopped accepting records: %v", err)
	}
}

func TestPurgeSkipsWritesToNoSourceClosedReplayMarkers(t *testing.T) {
	backlog := testBacklog(t, 4<<20)
	sdkDir := filepath.Join(backlog.dir, "sdk")
	if err := os.MkdirAll(sdkDir, 0700); err != nil {
		t.Fatal(err)
	}
	cursor := pushSourceCursor{Epoch: 1, LastAcceptedRecordSeq: 7, LastSealedRecordSeq: 7, NextChunkSeq: 3, Closed: true}
	if err := writePushCursorFiles(sdkDir, pushTestRun, cursor); err != nil {
		t.Fatal(err)
	}
	beforeCursor, err := os.ReadFile(filepath.Join(sdkDir, pushTestRun+".cursor.json"))
	if err != nil {
		t.Fatal(err)
	}
	beforeCheckpoint, err := os.ReadFile(filepath.Join(sdkDir, pushTestRun+".checkpoint.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := backlog.DiscardStaleTranscriptCapture(context.Background(), keiruntime.TranscriptCaptureConfig{State: keiruntime.TranscriptCapturePurging, Epoch: 2}); err != nil {
		t.Fatal(err)
	}
	afterCursor, err := os.ReadFile(filepath.Join(sdkDir, pushTestRun+".cursor.json"))
	if err != nil {
		t.Fatal(err)
	}
	afterCheckpoint, err := os.ReadFile(filepath.Join(sdkDir, pushTestRun+".checkpoint.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(beforeCursor, afterCursor) || !bytes.Equal(beforeCheckpoint, afterCheckpoint) {
		t.Fatal("purge unnecessarily rewrote a no-source closed replay marker")
	}
}

func TestPurgeClearsFingerprintsButKeepsClosedReplayBarrierAndErrorCode(t *testing.T) {
	backlog := testBacklog(t, 4<<20)
	coordinator := keiruntime.NewTranscriptCaptureCoordinator(1)
	if err := coordinator.ApplyConfig(context.Background(), keiruntime.TranscriptCaptureConfig{State: keiruntime.TranscriptCaptureEnabled, Epoch: 1, ExpiresAt: time.Now().Add(time.Hour)}, backlog); err != nil {
		t.Fatal(err)
	}
	source, err := NewPushSource(backlog)
	if err != nil {
		t.Fatal(err)
	}
	source.SetCaptureCoordinator(coordinator)
	cursor := pushSourceCursor{Epoch: 1, LastAcceptedRecordSeq: 7, LastSealedRecordSeq: 7, NextChunkSeq: 3, Closed: true, ReplayDigests: map[uint64]string{7: strings.Repeat("a", 64)}}
	if err := writePushCursorFiles(filepath.Join(backlog.dir, "sdk"), pushTestRun, cursor); err != nil {
		t.Fatal(err)
	}
	if err := coordinator.ApplyConfig(context.Background(), keiruntime.TranscriptCaptureConfig{State: keiruntime.TranscriptCapturePurging, Epoch: 2, ExpiresAt: time.Now().Add(time.Hour)}, backlog); err != nil {
		t.Fatal(err)
	}
	cursor, err = source.loadPushCursor(pushTestRun)
	if err != nil || cursor.Epoch != 1 || cursor.LastAcceptedRecordSeq != 7 || cursor.NextChunkSeq != 3 || !cursor.Closed || len(cursor.ReplayDigests) != 0 {
		t.Fatalf("purge did not retain metadata-only replay barrier: cursor=%+v err=%v", cursor, err)
	}
	if err := coordinator.ApplyConfig(context.Background(), keiruntime.TranscriptCaptureConfig{State: keiruntime.TranscriptCaptureEnabled, Epoch: 3, ExpiresAt: time.Now().Add(time.Hour)}, backlog); err != nil {
		t.Fatal(err)
	}
	for name, call := range map[string]func() error{
		"push": func() error {
			return source.AppendTranscriptRecords(context.Background(), pushTestRun, []json.RawMessage{pushTestRecord(8, "after explicit close")})
		},
		"close": func() error { return source.PushTranscriptSession(context.Background(), pushTestRun, nil, true) },
	} {
		err := call()
		var pushErr *keiruntime.TranscriptPushError
		if !errors.As(err, &pushErr) || pushErr.Code != "transcript_session_closed" || pushErr.Status != http.StatusConflict {
			t.Fatalf("%s after purge error=%T %v, want transcript_session_closed 409", name, err, err)
		}
	}
}

func TestDisabledFenceRemovesSourcesWithMissingOrCorruptCheckpointPerRun(t *testing.T) {
	backlog := testBacklog(t, 4<<20)
	sdkDir := filepath.Join(backlog.dir, "sdk")
	if err := os.MkdirAll(sdkDir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, runID := range []string{pushTestRun, "0193f6a2-7c20-7d10-8a11-2b3c4d5e6f71"} {
		if err := os.WriteFile(filepath.Join(sdkDir, runID+".jsonl"), []byte("plaintext source data\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(sdkDir, pushTestRun+".checkpoint.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sdkDir, pushTestRun+".cursor.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := keiruntime.TranscriptCaptureConfig{State: keiruntime.TranscriptCapturePurging, Epoch: 2}
	if err := backlog.DiscardStaleTranscriptCapture(context.Background(), cfg); err != nil {
		t.Fatalf("purge blocked by missing/corrupt per-run cursor: %v", err)
	}
	files, err := os.ReadDir(sdkDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		if strings.HasSuffix(file.Name(), ".jsonl") || strings.HasSuffix(file.Name(), ".compact.tmp") || strings.HasSuffix(file.Name(), ".compact.bak") {
			t.Fatalf("purge left plaintext/source file %s", file.Name())
		}
	}
	cursor, found, err := loadFenceCursorState(sdkDir, pushTestRun)
	if err != nil || !found || !cursor.Closed || cursor.LastAcceptedRecordSeq != ^uint64(0) {
		t.Fatalf("corrupt checkpoint did not become a fail-closed tombstone: cursor=%+v found=%v err=%v", cursor, found, err)
	}
}

func TestDisableCleanupFailureIsNotAcknowledged(t *testing.T) {
	backlog := testBacklog(t, 1<<20)
	blockedPath := filepath.Join(backlog.dir, "sdk", pushTestRun+".jsonl")
	if err := os.MkdirAll(filepath.Join(blockedPath, "child"), 0700); err != nil {
		t.Fatal(err)
	}
	coordinator := keiruntime.NewTranscriptCaptureCoordinator(1)
	err := coordinator.ApplyConfig(context.Background(), keiruntime.TranscriptCaptureConfig{State: keiruntime.TranscriptCapturePurging, Epoch: 1}, backlog)
	if err == nil {
		t.Fatal("purge acknowledged a source removal failure")
	}
	if coordinator.Snapshot().State != keiruntime.TranscriptCaptureUnknown {
		t.Fatalf("failed cleanup left capture state %q, want unknown", coordinator.Snapshot().State)
	}
	if backlog.lastFenceKnown {
		t.Fatal("failed cleanup was recorded as a completed fence")
	}
}

func TestCanonicalReferencesFailsClosedOnCorruptSourceAndBacklog(t *testing.T) {
	sourceBacklog := testBacklog(t, 4<<20)
	if err := os.MkdirAll(filepath.Join(sourceBacklog.dir, "sdk"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sourceBacklog.dir, "sdk", pushTestRun+".jsonl"), []byte("{broken}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := sourceBacklog.CanonicalReferences(context.Background()); err == nil {
		t.Fatal("corrupt SDK source unexpectedly allowed canonical registry pruning")
	}

	queueBacklog := testBacklog(t, 4<<20)
	if err := os.WriteFile(filepath.Join(queueBacklog.dir, "00000000000000000001-corrupt.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := queueBacklog.CanonicalReferences(context.Background()); err == nil {
		t.Fatal("corrupt sealed backlog unexpectedly allowed canonical registry pruning")
	}
}

func TestEnabledEpochFenceQuarantinesCorruptSealedBacklogItem(t *testing.T) {
	b := testBacklog(t, 4<<20)
	path := filepath.Join(b.dir, "00000000000000000001-corrupt.json")
	if err := os.WriteFile(path, []byte(`{`), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := keiruntime.TranscriptCaptureConfig{State: keiruntime.TranscriptCaptureEnabled, Epoch: 1, ExpiresAt: time.Now().Add(time.Hour)}
	if err := b.DiscardStaleTranscriptCapture(context.Background(), cfg); err != nil {
		t.Fatalf("corrupt sealed item blocked enabled capture epoch: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("corrupt sealed item remains: %v", err)
	}
	if got := b.DropCounts()["corrupt_backlog_item"]; got != 1 {
		t.Fatalf("corrupt item drop count=%d, want 1", got)
	}
}

func TestOldestQuarantinesCorruptBacklogItemAndContinues(t *testing.T) {
	b := testBacklog(t, 4<<20)
	if err := b.add(testUploadItem(t, 64)); err != nil {
		t.Fatal(err)
	}
	corrupt := filepath.Join(b.dir, "00000000000000000001-corrupt.json")
	if err := os.WriteFile(corrupt, []byte(`{`), 0600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Minute)
	if err := os.Chtimes(corrupt, old, old); err != nil {
		t.Fatal(err)
	}
	item, path, err := b.Oldest()
	if err != nil || item.Metadata.ChunkSeq != 1 || path == corrupt {
		t.Fatalf("oldest item=%+v path=%q err=%v", item.Metadata, path, err)
	}
	if _, err := os.Stat(corrupt); !os.IsNotExist(err) {
		t.Fatalf("corrupt item remains: %v", err)
	}
	if got := b.DropCounts()["corrupt_backlog_item"]; got != 1 {
		t.Fatalf("corrupt backlog drop count=%d, want 1", got)
	}
}

func TestMemoryBackedFilesystemDetectsRealLinuxTmpfs(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux tmpfs integration check")
	}
	const path = "/dev/shm"
	if _, err := os.Stat(path); err != nil {
		t.Skipf("environment has no /dev/shm mount: %v", err)
	}
	var stat syscall.Statfs_t
	if err := syscall.Statfs(path, &stat); err != nil {
		t.Skipf("cannot inspect /dev/shm mount: %v", err)
	}
	if !isLinuxMemoryFilesystemType(uint64(stat.Type)) {
		t.Skip("/dev/shm exists but is not backed by Linux tmpfs/ramfs")
	}
	if !isMemoryBackedFilesystem(path) {
		t.Fatal("isMemoryBackedFilesystem did not detect confirmed /dev/shm tmpfs")
	}
}

func TestMemoryFilesystemNamesAreRecognized(t *testing.T) {
	for _, fsType := range []uint64{0x01021994, 0x858458f6} {
		if !isLinuxMemoryFilesystemType(fsType) {
			t.Errorf("Linux memory filesystem type %#x was not recognized", fsType)
		}
	}
	if isLinuxMemoryFilesystemType(0xef53) {
		t.Error("ext filesystem type was incorrectly recognized as memory-backed")
	}
	for _, name := range []string{"tmpfs", "ramfs", "memfs", "mds"} {
		if !isMemoryFilesystemName(name) {
			t.Errorf("%q was not recognized as memory-backed", name)
		}
	}
	for _, name := range []string{"apfs", "ext4", "overlay"} {
		if isMemoryFilesystemName(name) {
			t.Errorf("%q was incorrectly recognized as memory-backed", name)
		}
	}
}

func TestMemoryBackedBacklogCapsAtEightMiBAndCountsDrops(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "mem")
	var mu sync.Mutex
	drops := int64(0)
	b, err := NewDurableBacklog(dir, 50<<20, true, func(reason string, n int64) {
		if reason != "backlog_overflow" {
			t.Errorf("reason=%q", reason)
		}
		mu.Lock()
		drops += n
		mu.Unlock()
	})
	if err != nil {
		t.Fatal(err)
	}
	// JSON/base64 storage exceeds the cap after four insertions; old sealed
	// files are dropped rather than allowing memory-backed storage to grow.
	for i := 0; i < 6; i++ {
		if err := b.add(testUploadItemWithChunkSeq(t, 2<<20, uint64(i+1))); err != nil {
			t.Fatal(err)
		}
	}
	bytes, err := b.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if bytes > MemoryTranscriptBacklog {
		t.Fatalf("backlog bytes=%d > %d", bytes, MemoryTranscriptBacklog)
	}
	mu.Lock()
	defer mu.Unlock()
	if drops == 0 {
		t.Fatal("overflow drops were not counted")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) == 0 {
		t.Fatal("expected newest backlog entries to remain")
	}
}

func TestRetryAfterParsesDeltaSeconds(t *testing.T) {
	if got, ok := ParseRetryAfterSeconds("12"); !ok || got != 12*time.Second {
		t.Fatalf("got %v ok=%v", got, ok)
	}
	if _, ok := ParseRetryAfterSeconds("-1"); ok {
		t.Fatal("negative Retry-After accepted")
	}
}
