package sessionid

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/google/uuid"
)

// An answer to an SDK record moves the SDK session and its runs. It never
// moves a session that a harness key points to, its token or its runs: that
// session follows only the answers to its own records.
func TestAdoptSDKAnswer(t *testing.T) {
	const token = "ks_shared"
	cases := []struct {
		name  string
		req   Request // the session that holds the token
		moves bool
	}{
		{"SDK session", Request{KSToken: token}, true},
		{"harness session", Request{HarnessKind: "claude", HarnessSessionID: "h", KSToken: token}, false},
		{"pid session", Request{HarnessKind: "claude", HarnessSessionID: "42", KSToken: token, PIDFallback: true}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := New()
			s := mustResolve(t, r, tc.req)
			run, _ := r.RunID(s.TraceSessionID, RootRun)
			session, keptRun := mustV7(t), mustV7(t)
			if got := r.AdoptSDKSession(s.TraceSessionID, session); got != tc.moves {
				t.Errorf("AdoptSDKSession = %v, want %v", got, tc.moves)
			}
			if got := r.AdoptSDKRun(run, keptRun); got != tc.moves {
				t.Errorf("AdoptSDKRun = %v, want %v", got, tc.moves)
			}
			want, wantRun := s.TraceSessionID, run
			if tc.moves {
				want, wantRun = session, keptRun
			}
			wantID(t, r, "session", tc.req, want)
			wantID(t, r, "token", Request{KSToken: token}, want)
			if got, _ := r.RunID(want, RootRun); got != wantRun {
				t.Errorf("root run = %s, want %s", got, wantRun)
			}
			// Its own answer still moves it.
			own := mustV7(t)
			r.AdoptSession(want, own)
			wantID(t, r, "session after its own answer", tc.req, own)
		})
	}
}

// An SDK session may be answered with a harness session's trace: it joins it.
func TestAdoptSDKAnswerJoinsAHarnessSession(t *testing.T) {
	r := New()
	h := Request{HarnessKind: "claude", HarnessSessionID: "h"}
	hs, sdk := mustResolve(t, r, h), mustResolve(t, r, Request{KSToken: "ks_sdk"})
	if !r.AdoptSDKSession(sdk.TraceSessionID, hs.TraceSessionID) {
		t.Fatal("the SDK session did not adopt the harness session's trace")
	}
	wantID(t, r, "token", Request{KSToken: "ks_sdk"}, hs.TraceSessionID)
	mustResolve(t, r, Request{HarnessKind: "claude", HarnessSessionID: "other", KSToken: "ks_sdk"})
	wantID(t, r, "token after another harness session", Request{KSToken: "ks_sdk"}, hs.TraceSessionID)
	wantID(t, r, "harness session", h, hs.TraceSessionID)
}

// A state file saved with the wrong source names no harness session, so the
// entry is an SDK session until a harness session adopts it.
func TestAdoptSDKAnswerWithStateSavedWithTheWrongSource(t *testing.T) {
	dir, c := t.TempDir(), newClock()
	if err := os.WriteFile(filepath.Join(dir, FileName), []byte(mislabelledState), 0o600); err != nil {
		t.Fatal(err)
	}
	r := mustOpen(t, dir, c)
	old := uuid.MustParse("019ad750-0000-7000-8000-000000000001")
	first := Request{HarnessKind: "claude", HarnessSessionID: "first", KSToken: "ks_shared"}
	h := mustResolve(t, r, first)
	r.AdoptSession(h.TraceSessionID, old)
	if r.AdoptSDKSession(old, mustV7(t)) {
		t.Error("an SDK answer moved the repaired harness session")
	}
	mustClose(t, r)
	wantID(t, mustOpen(t, dir, c), "harness session after restart", first, old)
}
