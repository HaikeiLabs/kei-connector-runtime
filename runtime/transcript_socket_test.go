package runtime

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type transcriptPushFunc func(context.Context, string, []json.RawMessage) error

func (f transcriptPushFunc) AppendTranscriptRecords(ctx context.Context, run string, records []json.RawMessage) error {
	return f(ctx, run, records)
}

type transcriptSessionPushFunc func(context.Context, string, []json.RawMessage, bool) error

func (f transcriptSessionPushFunc) AppendTranscriptRecords(ctx context.Context, run string, records []json.RawMessage) error {
	return f(ctx, run, records, false)
}

func (f transcriptSessionPushFunc) PushTranscriptSession(ctx context.Context, run string, records []json.RawMessage, closed bool) error {
	return f(ctx, run, records, closed)
}

func TestTranscriptSocketTypedPushErrorsExposeRetryDisposition(t *testing.T) {
	local := NewLocalPDP(nil, nil)
	defer local.Close()
	pushErr := &TranscriptPushError{Status: http.StatusBadRequest, Code: "invalid_record", Message: "record is invalid"}
	local.SetTranscriptPushSource(transcriptPushFunc(func(context.Context, string, []json.RawMessage) error { return pushErr }))
	h := local.NewSocketHandler(http.NotFoundHandler(), func() error { return nil }, func(*http.Request) bool { return true })
	body, err := json.Marshal(map[string]any{"agent_run_id": "0193f6a2-7c1f-7d10-8a11-2b3c4d5e6f70", "records": []any{map[string]any{"trace": map[string]any{"agent_run_id": "0193f6a2-7c1f-7d10-8a11-2b3c4d5e6f70"}}}})
	if err != nil {
		t.Fatal(err)
	}
	request := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/v1/transcript-records", strings.NewReader(string(body)))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	permanent := request()
	if permanent.Code != http.StatusBadRequest || permanent.Header().Get("Retry-After") != "" {
		t.Fatalf("permanent response status=%d retry-after=%q", permanent.Code, permanent.Header().Get("Retry-After"))
	}
	pushErr = &TranscriptPushError{Status: http.StatusServiceUnavailable, Code: "backlog_busy", Message: "retry later", Retryable: true}
	retryable := request()
	if retryable.Code != http.StatusServiceUnavailable || retryable.Header().Get("Retry-After") != "30" {
		t.Fatalf("retryable response status=%d retry-after=%q body=%s", retryable.Code, retryable.Header().Get("Retry-After"), retryable.Body.String())
	}
}

func TestTranscriptSocketAcceptsCloseOnlySessionRequest(t *testing.T) {
	local := NewLocalPDP(nil, nil)
	defer local.Close()
	called := false
	local.SetTranscriptPushSource(transcriptSessionPushFunc(func(_ context.Context, run string, records []json.RawMessage, closed bool) error {
		called = true
		if run != "0193f6a2-7c1f-7d10-8a11-2b3c4d5e6f70" || len(records) != 0 || !closed {
			t.Fatalf("close-only push run=%q records=%d closed=%v", run, len(records), closed)
		}
		return nil
	}))
	h := local.NewSocketHandler(http.NotFoundHandler(), func() error { return nil }, func(r *http.Request) bool { return r.Header.Get("Authorization") == "Bearer runtime" })
	r := httptest.NewRequest(http.MethodPost, "/v1/transcript-records", strings.NewReader(`{"agent_run_id":"0193f6a2-7c1f-7d10-8a11-2b3c4d5e6f70","records":[],"session_closed":true}`))
	r.Header.Set("Authorization", "Bearer runtime")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusAccepted || !called {
		t.Fatalf("close-only response=%d called=%v body=%s", w.Code, called, w.Body.String())
	}
}

func TestTranscriptSocketRouteAuthenticatesBoundsAndEnforcesRun(t *testing.T) {
	local := NewLocalPDP(nil, nil)
	defer local.Close()
	calls := 0
	local.SetTranscriptPushSource(transcriptPushFunc(func(_ context.Context, run string, records []json.RawMessage) error {
		calls++
		if run != "0193f6a2-7c1f-7d10-8a11-2b3c4d5e6f70" || len(records) != 1 {
			t.Fatalf("run=%q records=%d", run, len(records))
		}
		return nil
	}))
	h := local.NewSocketHandler(http.NotFoundHandler(), func() error { return nil }, func(r *http.Request) bool { return r.Header.Get("Authorization") == "Bearer runtime" })
	body := `{"agent_run_id":"0193f6a2-7c1f-7d10-8a11-2b3c4d5e6f70","records":[{"trace":{"agent_run_id":"0193f6a2-7c1f-7d10-8a11-2b3c4d5e6f70"},"native":{}}]}`
	request := func(auth, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/v1/transcript-records", strings.NewReader(body))
		r.Header.Set("Authorization", auth)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if got := request("", body).Code; got != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status=%d", got)
	}
	if got := request("Bearer runtime", `{"agent_run_id":"0193f6a2-7c1f-7d10-8a11-2b3c4d5e6f70","records":[{"trace":{"agent_run_id":"0193f6a2-7c1f-7d10-8a11-2b3c4d5e6f70-invalid"}}]}`).Code; got != http.StatusBadRequest {
		t.Fatalf("mismatch status=%d", got)
	}
	oversized := `{"padding":"` + strings.Repeat("x", MaxTranscriptSocketRequestBytes+1) + `"}`
	if got := request("Bearer runtime", oversized).Code; got != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize status=%d", got)
	}
	if got := request("Bearer runtime", body).Code; got != http.StatusAccepted {
		t.Fatalf("accepted status=%d", got)
	}
	if calls != 1 {
		t.Fatalf("spool calls=%d", calls)
	}
}
