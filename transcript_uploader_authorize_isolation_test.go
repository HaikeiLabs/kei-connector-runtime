package connectorruntime

import (
	"context"
	"crypto/hpke"
	"crypto/mldsa"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/traceref"
	transcript "github.com/HaikeiLabs/kei-connector-runtime/internal/transcript"
	keiruntime "github.com/HaikeiLabs/kei-connector-runtime/runtime"
	"github.com/HaikeiLabs/kei-connector-runtime/seal"
	"github.com/google/uuid"
)

type canonicalSessionFunc func(context.Context, string) (bool, error)

func (f canonicalSessionFunc) IsCanonicalSession(ctx context.Context, id string) (bool, error) {
	return f(ctx, id)
}

type auditYieldFunc func(context.Context) (bool, error)

func (f auditYieldFunc) BeginTranscriptBatch(ctx context.Context) (func(), bool, error) {
	admitted, err := f(ctx)
	return func() {}, admitted, err
}

func uploaderFixture(t *testing.T) (transcript.UploadItem, transcript.UploadMetadata) {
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
	binding := seal.Binding{AgentRunID: "0193f6a2-7c1f-7d10-8a11-2b3c4d5e6f70", ChunkSeq: 1, ContentDigest: "hmac-sha256:dk_01:" + strings.Repeat("a", 64), FirstRecordSeq: 1, InstallationID: "inst-fixture-0001", LastRecordSeq: 1, OrgID: "org-fixture-0001", SourceID: "src_01", TraceSessionID: "0193f6a2-7c1e-7b3a-9d2e-4f8a1c2b3d4e", WorkspaceID: "ws-fixture-0001"}
	plain := []byte("redaction-owned-by-c8b\n")
	envelope, err := seal.Seal(plain, binding, []seal.RecipientPublicKey{{KeyID: "rk_01", Key: recipient}}, "signer_01", signer)
	if err != nil {
		t.Fatal(err)
	}
	metadata := transcript.UploadMetadata{Trace: keiruntimeTrace(binding), SourceID: binding.SourceID, ChunkSeq: binding.ChunkSeq, ContentDigest: binding.ContentDigest, RecipientKeyIDs: []string{"rk_01"}, RecordCount: 1, PlainBytes: len(plain), FirstRecordSeq: 1, LastRecordSeq: 1, HarnessKind: "claude_code", PipelineVersion: transcript.PipelineVersion, CaptureEpoch: 1}
	sealed := transcript.SealedChunk{Envelope: envelope, PipelineVersion: transcript.PipelineVersion, PlainBytes: metadata.PlainBytes, RecordCount: 1, FirstRecordSeq: 1, LastRecordSeq: 1}
	item, err := transcript.NewUploadItemFromSealedChunk(sealed, metadata)
	if err != nil {
		t.Fatal(err)
	}
	return item, metadata
}

func keiruntimeTrace(binding seal.Binding) traceref.TraceRef {
	return traceref.TraceRef{TraceSessionID: uuid.MustParse(binding.TraceSessionID), AgentRunID: uuid.MustParse(binding.AgentRunID), Linkage: traceref.LinkageNone}
}

func TestBlockedTranscriptUploadDoesNotDelayRealAuthorize(t *testing.T) {
	rig := newSocketRig(t)
	sessionID := rig.startNamedSession(t)
	backlog, err := transcript.NewDurableBacklog(t.TempDir(), 1<<20, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	item, _ := uploaderFixture(t)
	if err := backlog.AddSealedChunk(transcript.SealedChunk{Envelope: mustEnvelope(t, item), PipelineVersion: transcript.PipelineVersion, PlainBytes: item.Metadata.PlainBytes, RecordCount: item.Metadata.RecordCount, FirstRecordSeq: item.Metadata.FirstRecordSeq, LastRecordSeq: item.Metadata.LastRecordSeq}, item.Metadata); err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseUpload := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseUpload()
	ingest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"results":[{"index":0,"status":"created"}]}`))
	}))
	defer ingest.Close()
	coordinator := keiruntime.NewTranscriptCaptureCoordinator(1)
	if err := coordinator.ApplyConfig(context.Background(), keiruntime.TranscriptCaptureConfig{State: keiruntime.TranscriptCaptureEnabled, Epoch: 1, ExpiresAt: time.Now().Add(time.Minute)}, backlog); err != nil {
		t.Fatal(err)
	}
	uploader, err := transcript.NewHeartbeatUploader(backlog, transcript.HTTPUploadTransport{BaseURL: ingest.URL, Token: "runtime-test-token"}, coordinator, canonicalSessionFunc(func(context.Context, string) (bool, error) { return true, nil }), auditYieldFunc(func(context.Context) (bool, error) { return true, nil }))
	if err != nil {
		t.Fatal(err)
	}
	uploadDone := make(chan error, 1)
	go func() { uploadDone <- uploader.Flush(context.Background()) }()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("upload HTTP request did not start")
	}

	start := time.Now()
	rec := socketDoSession(t, rig.client, http.MethodPost, "/v1/authorize", sessionID, `{"schema":"kei.authorize-request/v1","tool":"github.repository_read","resource":"acme/kei"}`)
	latency := time.Since(start)
	if rec.code != http.StatusOK {
		releaseUpload()
		t.Fatalf("real authorize returned %d: %s", rec.code, rec.dump)
	}
	if latency > 750*time.Millisecond {
		releaseUpload()
		t.Fatalf("authorize took %s while transcript HTTP was blocked", latency)
	}
	releaseUpload()
	if err := <-uploadDone; err != nil {
		t.Fatal(err)
	}
}

func mustEnvelope(t *testing.T, item transcript.UploadItem) seal.Envelope {
	t.Helper()
	env, err := seal.Parse(item.Ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	return env
}
