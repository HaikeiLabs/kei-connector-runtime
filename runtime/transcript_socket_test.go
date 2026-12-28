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
