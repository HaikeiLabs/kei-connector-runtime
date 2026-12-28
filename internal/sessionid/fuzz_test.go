package sessionid

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// FuzzStateFile starts a runtime on any bytes. It must not fail or crash, and
// a harness session may take over only an ID that the file marks as minted here
// and that no other entry has. A file it cannot read counts as no file.
func FuzzStateFile(f *testing.F) {
	const id = "019ad750-0000-7000-8000-000000000001"
	d := newStateDir(newClock())
	if _, err := d.r.Resolve(sdkReq); err != nil {
		f.Fatal(err)
	}
	d.save()
	written := string(d.file)
	f.Add([]byte(written))
	f.Add(throughOldRuntime(f, d.file))
	if _, err := d.r.Resolve(reqA); err != nil {
		f.Fatal(err)
	}
	d.save()
	f.Add(d.file)
	f.Add([]byte(mislabelledState))
	for _, s := range []string{
		"", "null", "[]", `{"version":1}`, `{"version":1,"sessions":null}`, `{"version":1,"sessions":[null,{}]}`,
		strings.Replace(written, `"version":1`, `"version":2`, 1),
		strings.Replace(written, `"minted_here":true`, `"minted_here":"true"`, 1),
		strings.Replace(written, `"minted_here":true`, `"minted_here":false,"Minted_Here":true`, 1),
		strings.Replace(written, `"source":"ks"`, `"source":"harness"`, 1),
		written[:len(written)/2], written + written, "\x00" + written,
		strings.Repeat("[", 20000),
		`{"version":1,"sessions":[` + strings.Repeat(`{"trace_session_id":"`+id+`","minted_here":true},`, 200) + `{}]}`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		d := newStateDir(newClock())
		d.file = raw
		d.start()
		var m fileMap
		readable := json.Unmarshal(raw, &m) == nil && m.Version == 1
		marked, count := map[uuid.UUID]bool{}, map[uuid.UUID]int{}
		for _, s := range m.Sessions {
			marked[s.TraceSessionID] = marked[s.TraceSessionID] || s.MintedHere
			count[s.TraceSessionID]++
		}
		if !readable && len(d.r.sessions) > 0 {
			t.Fatalf("%d sessions from a file that cannot be read", len(d.r.sessions))
		}
		sdk, hadSDK := d.r.Lookup(sdkReq)
		_, hadA := d.r.Lookup(reqA)
		a := mustResolve(t, d.r, reqA).TraceSessionID
		if !hadA && count[a] > 0 && (!marked[a] || count[a] > 1 || !hadSDK || sdk.TraceSessionID != a || sdk.Source != SourceKS) {
			t.Fatalf("a harness session took over %s, which the file does not offer", a)
		}
		_, hadB := d.r.Lookup(reqB)
		b := mustResolve(t, d.r, reqB).TraceSessionID
		if !hadB && (b == a || count[b] > 0) {
			t.Fatalf("the second harness session has %s of the file", b)
		}
		if hadA != hadB && a == b {
			t.Fatal("two harness sessions share one trace session")
		}
		// What it writes next is a good file that no longer offers the ID.
		d.save()
		if err := json.Unmarshal(d.file, &m); err != nil {
			t.Fatal(err)
		}
		d.start()
		wantID(t, d.r, "A after a restart", reqA, a)
		wantID(t, d.r, "B after a restart", reqB, b)
	})
}

// FuzzSessionKeys resolves an SDK session and two harness sessions with any
// kinds, session IDs and tokens. Equal keys have one ID, also after a restart;
// different harness sessions never do.
func FuzzSessionKeys(f *testing.F) {
	f.Add("claude", "a", sharedToken, "codex", "b", sharedToken, false)
	f.Add("claude", "a", sharedToken, "claude", "a", "ks_other", false)
	f.Add("claude", "4242", sharedToken, "claude", "a", sharedToken, true)
	f.Add("cl", "audea", "", "claude", "a", "", false)
	f.Add("custom", KSRef(sharedToken), sharedToken, "claude", "a", sharedToken, false)
	f.Add("", "a", sharedToken, "claude", "", sharedToken, false)
	f.Add("a\x00", "b", "\xff\xfe", "a", "\x00b", "\xff\xfd", false)
	f.Add(strings.Repeat("k", 5000), strings.Repeat("s", 5000), strings.Repeat("t", 5000), "claude", "", "", false)
	f.Fuzz(func(t *testing.T, kind1, id1, tok1, kind2, id2, tok2 string, pid bool) {
		d := newStateDir(newClock())
		get := func(req Request) uuid.UUID {
			s, err := d.r.Resolve(req)
			bad := req.HarnessSessionID == "" && req.KSToken == "" || req.HarnessSessionID != "" && req.HarnessKind == ""
			if (err != nil) != bad {
				t.Fatalf("Resolve(%+v): %v", req, err)
			}
			if err == nil && s.TraceSessionID.Version() != 7 {
				t.Fatalf("Resolve(%+v) = %s", req, s.TraceSessionID)
			}
			return s.TraceSessionID
		}
		sdk := get(Request{KSToken: tok1})
		one := Request{HarnessKind: kind1, HarnessSessionID: id1, KSToken: tok1, PIDFallback: pid}
		two := Request{HarnessKind: kind2, HarnessSessionID: id2, KSToken: tok2}
		a, b := get(one), get(two)
		if a == uuid.Nil || b == uuid.Nil {
			return
		}
		harness1, harness2 := id1 != "", id2 != ""
		same := kind1 == kind2 && id1 == id2
		if harness1 && harness2 && (a == b) != same {
			t.Fatalf("%+v has %s and %+v has %s", one, a, two, b)
		}
		if harness1 && !pid && tok1 != "" && a != sdk {
			t.Fatalf("the harness session has %s, want the SDK session's %s", a, sdk)
		}
		if harness1 && pid && a == sdk {
			t.Fatal("a session known by its process ID took over an ID")
		}
		if get(one) != a || get(two) != b {
			t.Fatal("the ID changed")
		}
		if validText(kind1, id1, kind2, id2) && !pid {
			d.save()
			d.start()
			if get(one) != a || get(two) != b {
				t.Fatal("the ID changed after a restart")
			}
		}
	})
}

// validText reports whether JSON keeps the strings as they are.
func validText(s ...string) bool {
	for _, v := range s {
		if strings.ToValidUTF8(v, "") != v {
			return false
		}
	}
	return true
}
