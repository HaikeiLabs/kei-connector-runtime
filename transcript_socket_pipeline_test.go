package connectorruntime

import (
	"context"
	"crypto/mldsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/transcript"
	"github.com/HaikeiLabs/kei-connector-runtime/runtime"
	"github.com/HaikeiLabs/kei-connector-runtime/seal"
	"github.com/google/uuid"
)

const (
	pipelineRunID              = "0193f6a2-7c1f-7d10-8a11-2b3c4d5e6f70"
	pipelineSessionID          = "0193f6a2-7c1e-7b3a-9d2e-4f8a1c2b3d4e"
	pipelineCanonicalRunID     = "0193f6a2-7c1f-7d10-8a11-2b3c4d5e6f71"
	pipelineCanonicalSessionID = "0193f6a2-7c1e-7b3a-9d2e-4f8a1c2b3d4f"
)

type pushPipelineSocketSource struct {
	source *transcript.PushSource
	config transcript.PushPipeline
}

func (s pushPipelineSocketSource) AppendTranscriptRecords(ctx context.Context, run string, records []json.RawMessage) error {
	return s.PushTranscriptSession(ctx, run, records, false)
}

func (s pushPipelineSocketSource) PushTranscriptSession(ctx context.Context, run string, records []json.RawMessage, closed bool) error {
	if err := s.source.PushTranscriptSession(ctx, run, records, closed); err != nil {
		return err
	}
	return s.source.ProcessPushSource(ctx, run, s.config)
}

type sealedOnlyUpload struct {
	t     *testing.T
	calls int
	items []transcript.UploadItem
}

func (u *sealedOnlyUpload) BatchCreate(_ context.Context, items []transcript.UploadItem) (transcript.BatchResponse, error) {
	u.calls++
	for _, item := range items {
		if err := transcript.ValidateSealedUpload(item); err != nil {
			u.t.Errorf("uploader received non-sealed item: %v", err)
		}
		if strings.Contains(string(item.Ciphertext), "eyJhbGciOiJIUzI1NiJ9") {
			u.t.Error("plaintext transcript reached uploader")
		}
		u.items = append(u.items, item)
	}
	results := make([]transcript.BatchResult, len(items))
	for i := range results {
		results[i] = transcript.BatchResult{Index: i, Status: "created"}
	}
	return transcript.BatchResponse{Results: results}, nil
}

func TestTranscriptSocketRedactionLeakIsPermanent400(t *testing.T) {
	backlogDir := filepath.Join(t.TempDir(), "backlog")
	backlog, err := transcript.NewDurableBacklog(backlogDir, 1<<20, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	source, err := transcript.NewPushSource(backlog)
	if err != nil {
		t.Fatal(err)
	}
	capture := runtime.NewTranscriptCaptureCoordinator(1)
	if err := capture.ApplyConfig(context.Background(), runtime.TranscriptCaptureConfig{State: runtime.TranscriptCaptureEnabled, Epoch: 1, ExpiresAt: time.Now().Add(time.Hour)}, backlog); err != nil {
		t.Fatal(err)
	}
	source.SetCaptureCoordinator(capture)
	local := runtime.NewLocalPDP(nil, nil)
	defer local.Close()
	local.SetTranscriptPushSource(source)
	h := local.NewSocketHandler(http.NotFoundHandler(), func() error { return nil }, func(*http.Request) bool { return true })
	body := `{"agent_run_id":"` + pipelineRunID + `","records":[{"v":1,"trace":{"trace_session_id":"` + pipelineSessionID + `","agent_run_id":"` + pipelineRunID + `","parent_agent_run_id":null,"linkage":"none"},"record_seq":1,"harness_kind":"codex","role":"agent","kind":"message","native":{"text":"KEI_RUNTIME_TOKEN=example-runtime-token-123"}}]}`
	req := httptest.NewRequest(http.MethodPost, "/v1/transcript-records", strings.NewReader(body))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest || w.Header().Get("Retry-After") != "" {
		t.Fatalf("token leak response status=%d retry-after=%q body=%s", w.Code, w.Header().Get("Retry-After"), w.Body.String())
	}
	if _, err := os.Stat(filepath.Join(backlogDir, "sdk", pipelineRunID+".jsonl")); !os.IsNotExist(err) {
		t.Fatalf("token-bearing source was spooled: %v", err)
	}
}

func TestTranscriptSocketSpoolRunsRedactSealUploadAndReplaysDeterministically(t *testing.T) {
	backlogDir := filepath.Join(t.TempDir(), "backlog")
	backlog, err := transcript.NewDurableBacklog(backlogDir, 1<<20, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	source, err := transcript.NewPushSource(backlog)
	if err != nil {
		t.Fatal(err)
	}
	coordinator := runtime.NewTranscriptCaptureCoordinator(2)
	if err := coordinator.ApplyConfig(context.Background(), runtime.TranscriptCaptureConfig{State: runtime.TranscriptCaptureEnabled, Epoch: 7, ExpiresAt: time.Now().Add(time.Hour)}, backlog); err != nil {
		t.Fatal(err)
	}
	source.SetCaptureCoordinator(coordinator)

	pubBytes, privateRecipient, err := seal.GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	encodedRecipient, err := seal.EncodeRecipientPublicKey(pubBytes)
	if err != nil {
		t.Fatal(err)
	}
	recipient, err := seal.ParseRecipientPublicKey("recipient_test", encodedRecipient)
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
	canonicalRegistry := runtime.NewCanonicalSessionRegistry()
	if err := canonicalRegistry.ObserveTraceFlush([]string{pipelineSessionID}, []string{pipelineRunID}, runtime.CanonicalIDs{
		Sessions: []runtime.CanonicalID{{Submitted: pipelineSessionID, Canonical: pipelineCanonicalSessionID}},
		Runs:     []runtime.CanonicalID{{Submitted: pipelineRunID, Canonical: pipelineCanonicalRunID}},
	}); err != nil {
		t.Fatal(err)
	}
	pipeline := transcript.PushPipeline{
		Settings: func() transcript.EffectiveSettings {
			return transcript.EffectiveSettings{Known: true, Enabled: true, Epoch: 7}
		},
		Canonical:  canonicalRegistry,
		Sealer:     transcript.Sealer{PipelineVersion: transcript.PipelineVersion, DigestKeyID: "digest_test", DigestKey: []byte("digest-key-material"), SignerKeyID: "signer_test", Signer: signer},
		Binding:    seal.Binding{InstallationID: "installation_test", OrgID: "org_test", WorkspaceID: "workspace_test"},
		Recipients: []seal.RecipientPublicKey{recipient},
		Now:        func() time.Time { return time.Now().Add(2 * time.Minute) },
	}
	local := runtime.NewLocalPDP(nil, nil)
	defer local.Close()
	local.SetTranscriptPushSource(pushPipelineSocketSource{source: source, config: pipeline})
	handler := local.NewSocketHandler(http.NotFoundHandler(), func() error { return nil }, func(r *http.Request) bool { return r.Header.Get("Authorization") == "Bearer runtime-test" })
	body := `{"agent_run_id":"` + pipelineRunID + `","session_closed":false,"records":[{"v":1,"trace":{"trace_session_id":"` + pipelineSessionID + `","agent_run_id":"` + pipelineRunID + `","parent_agent_run_id":null,"linkage":"none"},"source_id":"sdk:` + pipelineRunID + `","record_seq":1,"observed_at":null,"harness_kind":"codex","role":"agent","kind":"message","native":{"text":"eyJhbGciOiJIUzI1NiJ9.payload.signature"}}]}`
	request := httptest.NewRequest(http.MethodPost, "/v1/transcript-records", strings.NewReader(body))
	request.Header.Set("Authorization", "Bearer runtime-test")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusAccepted {
		t.Fatalf("socket status=%d body=%s", response.Code, response.Body.String())
	}

	upload := &sealedOnlyUpload{t: t}
	uploader := transcript.Uploader{
		Backlog: backlog, Transport: upload,
		Settings: func() transcript.EffectiveSettings {
			return transcript.EffectiveSettings{Known: true, Enabled: true, BytesPerMinute: transcript.DefaultTranscriptBudget, BurstBytes: transcript.DefaultTranscriptBurst}
		},
		Canonical: canonicalFunc(func(context.Context, string) (bool, error) { return true, nil }),
		Audit:     auditFunc(func(context.Context) (bool, error) { return true, nil }),
	}
	if err := uploader.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if upload.calls != 1 || len(upload.items) != 1 {
		t.Fatalf("upload calls=%d items=%d", upload.calls, len(upload.items))
	}
	item1 := upload.items[0]
	envelope, err := seal.Parse(item1.Ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := seal.Open(envelope, "recipient_test", privateRecipient, signer.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(plain), "eyJhbGciOiJIUzI1NiJ9") || !strings.Contains(string(plain), "[REDACTED:jwt]") {
		t.Fatalf("redaction not preserved in sealed plaintext: %s", plain)
	}

	// Lose the mutable cursor after upload. The durable checkpoint must restore
	// the accepted high-water state without re-creating an uploaded queue entry.
	if err := os.Remove(filepath.Join(backlogDir, "sdk", pipelineRunID+".cursor.json")); err != nil {
		t.Fatal(err)
	}
	restarted, err := transcript.NewPushSource(backlog)
	if err != nil {
		t.Fatal(err)
	}
	restarted.SetCaptureCoordinator(coordinator)
	if err := restarted.ProcessPushSource(context.Background(), pipelineRunID, pipeline); err != nil {
		t.Fatal(err)
	}
	if _, _, err := backlog.Oldest(); !os.IsNotExist(err) {
		t.Fatalf("restart re-created an already uploaded chunk: %v", err)
	}
	if upload.calls != 1 {
		t.Fatalf("restart caused another upload call: %d", upload.calls)
	}
	if _, err := os.Stat(filepath.Join(backlogDir, "sdk", pipelineRunID+".jsonl")); err != nil {
		t.Fatalf("unclosed source was not retained after upload: %v", err)
	}
	if item1.Metadata.Trace.AgentRunID != uuid.MustParse(pipelineCanonicalRunID) || item1.Metadata.Trace.TraceSessionID != uuid.MustParse(pipelineCanonicalSessionID) {
		t.Fatalf("trace identity=%+v", item1.Metadata.Trace)
	}
	if err := source.PushTranscriptSession(context.Background(), pipelineRunID, nil, true); err != nil {
		t.Fatal(err)
	}
	if err := restarted.ProcessPushSource(context.Background(), pipelineRunID, pipeline); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(backlogDir, "sdk", pipelineRunID+".jsonl")); !os.IsNotExist(err) {
		t.Fatalf("closed source remains after sealed coverage: %v", err)
	}
}

type canonicalFunc func(context.Context, string) (bool, error)

func (f canonicalFunc) IsCanonicalSession(ctx context.Context, session string) (bool, error) {
	return f(ctx, session)
}

type auditFunc func(context.Context) (bool, error)

func (f auditFunc) BeginTranscriptBatch(ctx context.Context) (func(), bool, error) {
	admitted, err := f(ctx)
	return func() {}, admitted, err
}
