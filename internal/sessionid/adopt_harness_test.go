package sessionid

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/google/uuid"
)

// An SDK session and two harness sessions started from one shell share one
// token. The first harness session has an ID of its own before it brings the
// token, takes the token from the SDK session, and the catalog then answers
// that both are the SDK session's trace. The first
// harness session must keep the token and its trace ID, whatever order the
// second session and the catalog's answers arrive in, and after a restart.
func TestAdoptIntoSDKSessionKeepsTokenOnFirstHarness(t *testing.T) {
	const token = "ks_shared"
	first := Request{HarnessKind: "claude", HarnessSessionID: "first", KSToken: token}
	second := Request{HarnessKind: "claude", HarnessSessionID: "second", KSToken: token}
	cases := []struct {
		name string
		// steps run after the first harness session took the token. adopt
		// delivers the catalog's answer for it.
		steps func(t *testing.T, r *Resolver, adopt func())
	}{
		{"second starts after the answer", func(t *testing.T, r *Resolver, adopt func()) {
			adopt()
			mustResolve(t, r, second)
		}},
		{"second starts before the answer", func(t *testing.T, r *Resolver, adopt func()) {
			mustResolve(t, r, second)
			adopt()
			mustResolve(t, r, second)
		}},
		{"a retried flush repeats the answer", func(t *testing.T, r *Resolver, adopt func()) {
			adopt()
			mustResolve(t, r, second)
			adopt()
			mustResolve(t, r, first)
			mustResolve(t, r, second)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir, c := t.TempDir(), newClock()
			r := mustOpen(t, dir, c)
			mustResolve(t, r, Request{HarnessKind: first.HarnessKind, HarnessSessionID: first.HarnessSessionID})
			sdk := mustResolve(t, r, Request{KSToken: token})
			h1 := mustResolve(t, r, first)
			answers := 0
			tc.steps(t, r, func() {
				answers++
				if used := r.AdoptSession(h1.TraceSessionID, sdk.TraceSessionID); used != (answers == 1) {
					t.Errorf("answer %d was used: %v", answers, used)
				}
			})
			h2 := mustResolve(t, r, second)

			check := func(when string, r *Resolver) {
				t.Helper()
				wantID(t, r, when+": token", Request{KSToken: token}, sdk.TraceSessionID)
				wantID(t, r, when+": first harness", first, sdk.TraceSessionID)
				wantID(t, r, when+": second harness", second, h2.TraceSessionID)
				wantID(t, r, when+": token after both harnesses", Request{KSToken: token}, sdk.TraceSessionID)
			}
			if h2.TraceSessionID == sdk.TraceSessionID {
				t.Fatal("the two harness sessions share one trace session")
			}
			check("before restart", r)
			mustClose(t, r)
			check("after restart", mustOpen(t, dir, c))
		})
	}
}

// A session known only by its parent pid is never persisted, but while it
// lives it holds the token like any harness session. Merging it into an SDK
// session must not take that SDK session off disk.
func TestAdoptPIDFallbackIntoSDKSession(t *testing.T) {
	const token = "ks_shared"
	dir, c := t.TempDir(), newClock()
	r := mustOpen(t, dir, c)
	sdk := mustResolve(t, r, Request{KSToken: token})
	pid := mustResolve(t, r, Request{HarnessKind: "claude", HarnessSessionID: "4242", KSToken: token, PIDFallback: true})
	r.AdoptSession(pid.TraceSessionID, sdk.TraceSessionID)
	mustResolve(t, r, Request{HarnessKind: "claude", HarnessSessionID: "second", KSToken: token})

	wantID(t, r, "token", Request{KSToken: token}, sdk.TraceSessionID)
	mustClose(t, r)
	wantID(t, mustOpen(t, dir, c), "token after restart", Request{KSToken: token}, sdk.TraceSessionID)
}

// The other way round: a harness session merged into a pid session has a
// native ID, so it can be resumed and must be persisted.
func TestAdoptHarnessIntoPIDFallbackSurvivesRestart(t *testing.T) {
	dir, c := t.TempDir(), newClock()
	r := mustOpen(t, dir, c)
	pid := mustResolve(t, r, Request{HarnessKind: "claude", HarnessSessionID: "4242", PIDFallback: true})
	native := Request{HarnessKind: "claude", HarnessSessionID: "native"}
	h := mustResolve(t, r, native)
	r.AdoptSession(h.TraceSessionID, pid.TraceSessionID)
	mustClose(t, r)
	wantID(t, mustOpen(t, dir, c), "harness after restart", native, pid.TraceSessionID)
}

// mislabelledState is a sessions.json written by an earlier release after a
// harness session ("first") adopted an SDK session's trace: the entry still
// has the SDK session's source, and the harness session's own ID is not in
// the file. The second entry is an ordinary harness session.
const mislabelledState = `{"version":1,"sessions":[
{"trace_session_id":"019ad750-0000-7000-8000-000000000001","kind":"custom","harness_session_id":"ks:b5b9f39345c893ff2682c6496c8b3c01","source":"ks","last_used":"2026-12-01T00:00:00Z","ks_keys":["b5b9f39345c893ff2682c6496c8b3c014330bf4abd7b7fe7a334f45f8324f3dc"],"runs":{"root":"019ad750-0000-7000-8000-0000000000a1"}},
{"trace_session_id":"019ad750-0000-7000-8000-000000000002","kind":"codex","harness_session_id":"other","source":"harness","last_used":"2026-12-01T00:00:00Z"}]}`

func TestOpenStateSavedWithTheWrongSource(t *testing.T) {
	const token = "ks_shared"
	canonical := uuid.MustParse("019ad750-0000-7000-8000-000000000001")
	root := uuid.MustParse("019ad750-0000-7000-8000-0000000000a1")
	first := Request{HarnessKind: "claude", HarnessSessionID: "first", KSToken: token}
	dir, c := t.TempDir(), newClock()
	if err := os.WriteFile(filepath.Join(dir, FileName), []byte(mislabelledState), 0o600); err != nil {
		t.Fatal(err)
	}

	r := mustOpen(t, dir, c)
	wantID(t, r, "token", Request{KSToken: token}, canonical)
	wantID(t, r, "ordinary harness session", Request{HarnessKind: "codex", HarnessSessionID: "other"}, uuid.MustParse("019ad750-0000-7000-8000-000000000002"))
	if run, err := r.RunID(canonical, RootRun); err != nil || run != root {
		t.Fatalf("root run = %s, %v; want %s", run, err, root)
	}

	// The file does not name the harness session, so it is stamped a new ID
	// once. The catalog answers with the one it kept, and that now sticks.
	h1 := mustResolve(t, r, first)
	r.AdoptSession(h1.TraceSessionID, canonical)
	mustResolve(t, r, Request{HarnessKind: "claude", HarnessSessionID: "second", KSToken: token})
	wantID(t, r, "token after the answer", Request{KSToken: token}, canonical)
	mustClose(t, r)
	wantID(t, mustOpen(t, dir, c), "first harness after restart", first, canonical)
}

func wantID(t *testing.T, r *Resolver, what string, req Request, want uuid.UUID) {
	t.Helper()
	if got := mustResolve(t, r, req); got.TraceSessionID != want {
		t.Errorf("%s resolves to %s, want %s", what, got.TraceSessionID, want)
	}
}
