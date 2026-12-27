package sessionid

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sync"
	"testing"

	"github.com/google/uuid"
)

func mustResolve(t *testing.T, r *Resolver, req Request) Session {
	t.Helper()
	s, err := r.Resolve(req)
	if err != nil {
		t.Fatalf("Resolve(%+v): %v", req, err)
	}
	if s.TraceSessionID.Version() != 7 {
		t.Fatalf("Resolve(%+v) returned %s, want a version 7 uuid", req, s.TraceSessionID)
	}
	return s
}

func TestResolveHarnessKey(t *testing.T) {
	r := New()
	base := mustResolve(t, r, Request{HarnessKind: "claude", HarnessSessionID: "session-a"})

	cases := []struct {
		name       string
		req        Request
		wantSameID bool
	}{
		{name: "same kind and native id", req: Request{HarnessKind: "claude", HarnessSessionID: "session-a"}, wantSameID: true},
		{name: "same native id with a ks token", req: Request{HarnessKind: "claude", HarnessSessionID: "session-a", KSToken: "ks_one"}, wantSameID: true},
		{name: "same kind different native id", req: Request{HarnessKind: "claude", HarnessSessionID: "session-b"}, wantSameID: false},
		{name: "different kind same native id", req: Request{HarnessKind: "codex", HarnessSessionID: "session-a"}, wantSameID: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := mustResolve(t, r, tc.req)
			if tc.wantSameID != (s.TraceSessionID == base.TraceSessionID) {
				t.Fatalf("Resolve(%+v) = %s, base %s, want same=%v", tc.req, s.TraceSessionID, base.TraceSessionID, tc.wantSameID)
			}
		})
	}
}

func TestResolveSessionFields(t *testing.T) {
	sum := sha256.Sum256([]byte("ks_sdk"))
	cases := []struct {
		name string
		req  Request
		want Session
	}{
		{
			name: "harness session",
			req:  Request{HarnessKind: "claude", HarnessSessionID: "native-1", KSToken: "ks_x"},
			want: Session{Kind: "claude", HarnessSessionID: "native-1", Source: SourceHarness},
		},
		{
			name: "pid fallback is marked",
			req:  Request{HarnessKind: "claude", HarnessSessionID: "4242", PIDFallback: true},
			want: Session{Kind: "claude", HarnessSessionID: "4242", Source: SourcePIDFallback},
		},
		{
			name: "ks only session reports kind custom with a hashed id",
			req:  Request{KSToken: "ks_sdk"},
			want: Session{Kind: "custom", HarnessSessionID: "ks:" + hex.EncodeToString(sum[:16]), Source: SourceKS},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := mustResolve(t, New(), tc.req)
			tc.want.TraceSessionID = got.TraceSessionID
			if got != tc.want {
				t.Fatalf("Resolve(%+v) = %+v, want %+v", tc.req, got, tc.want)
			}
		})
	}
}

func TestResolveKSRules(t *testing.T) {
	t.Run("two harness sessions sharing one ks token get two ids", func(t *testing.T) {
		r := New()
		a := mustResolve(t, r, Request{HarnessKind: "claude", HarnessSessionID: "window-1", KSToken: "ks_shared"})
		b := mustResolve(t, r, Request{HarnessKind: "claude", HarnessSessionID: "window-2", KSToken: "ks_shared"})
		if a.TraceSessionID == b.TraceSessionID {
			t.Fatalf("both windows resolved to %s, want two sessions", a.TraceSessionID)
		}
		// The ks key stays on the first harness session: it is never moved.
		ks := mustResolve(t, r, Request{KSToken: "ks_shared"})
		if ks.TraceSessionID != a.TraceSessionID {
			t.Fatalf("ks-only resolve = %s, want the first harness session %s", ks.TraceSessionID, a.TraceSessionID)
		}
	})
	t.Run("harness session adopts the ks-only session that arrived earlier", func(t *testing.T) {
		r := New()
		sdk := mustResolve(t, r, Request{KSToken: "ks_late"})
		h := mustResolve(t, r, Request{HarnessKind: "claude", HarnessSessionID: "native", KSToken: "ks_late"})
		if h.TraceSessionID != sdk.TraceSessionID {
			t.Fatalf("harness session minted %s instead of adopting the SDK's %s", h.TraceSessionID, sdk.TraceSessionID)
		}
		if h.Kind != "claude" || h.HarnessSessionID != "native" || h.Source != SourceHarness {
			t.Fatalf("adopted session = %+v, want the harness fields", h)
		}
		again := mustResolve(t, r, Request{KSToken: "ks_late"})
		if again.TraceSessionID != h.TraceSessionID {
			t.Fatalf("ks key = %s, want the adopted session %s", again.TraceSessionID, h.TraceSessionID)
		}
	})
	t.Run("same ks token without a harness id is stable", func(t *testing.T) {
		r := New()
		a := mustResolve(t, r, Request{KSToken: "ks_same"})
		b := mustResolve(t, r, Request{KSToken: "ks_same"})
		if a.TraceSessionID != b.TraceSessionID {
			t.Fatalf("ks-only resolves = %s and %s, want one id", a.TraceSessionID, b.TraceSessionID)
		}
	})
}

func TestResolveRejectsMissingKeys(t *testing.T) {
	cases := []struct {
		name string
		req  Request
	}{
		{name: "no harness id and no ks token", req: Request{HarnessKind: "claude"}},
		{name: "harness id without a kind", req: Request{HarnessSessionID: "native"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := New().Resolve(tc.req); !errors.Is(err, ErrNoSessionKey) {
				t.Fatalf("Resolve(%+v) error = %v, want ErrNoSessionKey", tc.req, err)
			}
		})
	}
}

func TestResolveConcurrentSameKey(t *testing.T) {
	r := New()
	const goroutines = 1000
	ids := make([]uuid.UUID, goroutines)
	var wg sync.WaitGroup
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			s, err := r.Resolve(Request{HarnessKind: "claude", HarnessSessionID: "session-a", KSToken: "ks_c"})
			if err != nil {
				t.Errorf("Resolve: %v", err)
			}
			ids[i] = s.TraceSessionID
		}(i)
	}
	wg.Wait()
	for i, id := range ids {
		if id != ids[0] {
			t.Fatalf("goroutine %d resolved %s, want the one id %s", i, id, ids[0])
		}
	}
}
