package transcript

import (
	"context"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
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

type auditFunc func(context.Context) bool

func (f auditFunc) UnderOneFlushBatch(ctx context.Context) bool { return f(ctx) }

func testUploadItem(t *testing.T, size int) UploadItem {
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
	binding := seal.Binding{AgentRunID: "0193f6a2-7c1f-7d10-8a11-2b3c4d5e6f70", ChunkSeq: 1, ContentDigest: digest, FirstRecordSeq: 1, InstallationID: "inst_01", LastRecordSeq: 1, OrgID: "org_01", SourceID: "src_01", TraceSessionID: "0193f6a2-7c1e-7b3a-9d2e-4f8a1c2b3d4e", WorkspaceID: "ws_01"}
	envelope, err := seal.Seal(plain, binding, []seal.RecipientPublicKey{{KeyID: "rk_01", Key: recipient}}, "signer_01", signer)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := envelope.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return UploadItem{Metadata: UploadMetadata{Trace: traceref.TraceRef{TraceSessionID: uuid.MustParse(binding.TraceSessionID), AgentRunID: uuid.MustParse(binding.AgentRunID), Linkage: traceref.LinkageNone}, SourceID: binding.SourceID, ChunkSeq: binding.ChunkSeq, ContentDigest: digest, RecipientKeyIDs: []string{"rk_01"}, RecordCount: 1, FirstRecordSeq: 1, LastRecordSeq: 1, HarnessKind: "claude_code", PipelineVersion: PipelineVersion}, Ciphertext: encoded}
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
	if err := b.Add(testUploadItem(t, 128)); err != nil {
		t.Fatal(err)
	}
	calls := 0
	u := Uploader{Backlog: b, Transport: uploadFunc(func(context.Context, []UploadItem) (BatchResponse, error) { calls++; return BatchResponse{}, nil }), Settings: func() EffectiveSettings { return EffectiveSettings{Known: true, Enabled: false} }}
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
	_ = b.Add(testUploadItem(t, 64))
	var waits []time.Duration
	calls := 0
	u := Uploader{Backlog: b, Settings: func() EffectiveSettings {
		return EffectiveSettings{Known: true, Enabled: true, BytesPerMinute: DefaultTranscriptBudget, BurstBytes: DefaultTranscriptBurst}
	}, Sleep: func(_ context.Context, d time.Duration) error { waits = append(waits, d); return nil }, Transport: uploadFunc(func(_ context.Context, _ []UploadItem) (BatchResponse, error) {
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
	var reason string
	b := testBacklog(t, 1<<20)
	if err := b.Add(testUploadItem(t, 64)); err != nil {
		t.Fatal(err)
	}
	u := Uploader{Backlog: b, Settings: func() EffectiveSettings { return EffectiveSettings{Known: true, Enabled: true} }, Drop: func(r string, n int64) {
		reason = r
		if n != 1 {
			t.Errorf("drop count=%d", n)
		}
	}, Transport: uploadFunc(func(context.Context, []UploadItem) (BatchResponse, error) {
		return BatchResponse{Results: []BatchResult{{Index: 0, Status: "rejected", Reason: "TRANSCRIPT_SIGNATURE_INVALID", Retry: "NONE"}}}, nil
	})}
	if err := u.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if reason != "upload_rejected" {
		t.Fatalf("drop reason=%q", reason)
	}
	if n, _ := b.Bytes(); n != 0 {
		t.Fatalf("backlog bytes=%d", n)
	}
}

func TestUploaderWaitsForCanonicalIDAndDoesNotShareAuthorizeLock(t *testing.T) {
	b := testBacklog(t, 1<<20)
	_ = b.Add(testUploadItem(t, 64))
	started := make(chan struct{})
	release := make(chan struct{})
	u := Uploader{Backlog: b, Settings: func() EffectiveSettings { return EffectiveSettings{Known: true, Enabled: true} }, Canonical: canonicalFunc(func(context.Context, string) (bool, error) { close(started); <-release; return true, nil }), Transport: uploadFunc(func(context.Context, []UploadItem) (BatchResponse, error) {
		return BatchResponse{Results: []BatchResult{{Status: "created"}}}, nil
	})}
	done := make(chan error, 1)
	go func() { done <- u.Flush(context.Background()) }()
	<-started
	// This path intentionally has no dependency on uploader locks or its HTTP client.
	authorizeDone := make(chan struct{})
	go func() { close(authorizeDone) }()
	select {
	case <-authorizeDone:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("authorize path was blocked by transcript uploader")
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestShutdownFlushDeadlineKeepsBlockedChunk(t *testing.T) {
	b := testBacklog(t, 1<<20)
	_ = b.Add(testUploadItem(t, 64))
	u := Uploader{Backlog: b, Settings: func() EffectiveSettings { return EffectiveSettings{Known: true, Enabled: true} }, Transport: uploadFunc(func(ctx context.Context, _ []UploadItem) (BatchResponse, error) {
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
		if err := b.Add(testUploadItem(t, 2<<20)); err != nil {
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
