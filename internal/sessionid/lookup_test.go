package sessionid

import (
	"testing"
	"time"
)

// TestLookupDoesNotMint covers the read-only lookup the first-party
// diagnostics boundary uses: it must find sessions and runs the Resolver
// already holds and must never create them. Minting from a diagnostics path
// would break the single-writer intent of the trace session map.
func TestLookupDoesNotMint(t *testing.T) {
	r := New()
	if _, ok := r.Lookup(Request{KSToken: "ks_unknown"}); ok {
		t.Fatal("unknown ks token minted a trace session")
	}
	if _, err := r.Resolve(Request{KSToken: "ks_known"}); err != nil {
		t.Fatal(err)
	}
	got, ok := r.Lookup(Request{KSToken: "ks_known"})
	if !ok {
		t.Fatal("known ks token not found")
	}
	again, ok := r.Lookup(Request{KSToken: "ks_known"})
	if !ok || again.TraceSessionID != got.TraceSessionID {
		t.Fatal("lookup is not stable")
	}
	// A second Resolve must keep the first session: Lookup never re-minted it.
	resolved, err := r.Resolve(Request{KSToken: "ks_known"})
	if err != nil || resolved.TraceSessionID != got.TraceSessionID {
		t.Fatalf("lookup changed the session: %v vs %v", resolved.TraceSessionID, got.TraceSessionID)
	}

	if _, ok := r.LookupRun(got.TraceSessionID, RootRun); ok {
		t.Fatal("unknown run minted an agent run id")
	}
	minted, err := r.RunID(got.TraceSessionID, RootRun)
	if err != nil {
		t.Fatal(err)
	}
	found, ok := r.LookupRun(got.TraceSessionID, RootRun)
	if !ok || found != minted {
		t.Fatalf("LookupRun = %v, %v; want %v", found, ok, minted)
	}
	if _, ok := r.LookupRun(got.TraceSessionID, "subagent-1"); ok {
		t.Fatal("unknown subagent run minted an agent run id")
	}
}

// TestLookupHonoursTTL pins that an expired entry is a miss, not a re-mint.
func TestLookupHonoursTTL(t *testing.T) {
	r := New()
	r.ttl = time.Hour
	if _, err := r.Resolve(Request{KSToken: "ks_ttl"}); err != nil {
		t.Fatal(err)
	}
	r.now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	if _, ok := r.Lookup(Request{KSToken: "ks_ttl"}); ok {
		t.Fatal("expired session still lookable")
	}
}
