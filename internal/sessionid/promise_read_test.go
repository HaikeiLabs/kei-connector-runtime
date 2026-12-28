package sessionid

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// Promise: a file that is damaged or not ours adds no session, and a file that
// cannot be read is an error.

const storedID = "019ad750-0000-7000-8000-000000000001"

// writeEntry writes a file with one session, last used when newClock starts.
func writeEntry(t *testing.T, dir, version, id, source, native, key, end string) {
	t.Helper()
	body := `{"version":` + version + `,"sessions":[{"trace_session_id":"` + id + `","kind":"claude","harness_session_id":"` + native +
		`","source":"` + source + `","last_used":"2026-12-01T00:00:00Z","ks_keys":["` + key + `"]}` + end
	if err := os.WriteFile(filepath.Join(dir, FileName), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func sharedKey() string {
	sum := sha256.Sum256([]byte(sharedToken))
	return hex.EncodeToString(sum[:])
}

func TestOpenIgnoresWhatItMustNotTrust(t *testing.T) {
	key := sharedKey()
	for _, tc := range []struct {
		name, version, id, source, native, key, end string
		known                                       bool
	}{
		{"a good file", "1", storedID, "harness", "a", key, "]}", true},
		{"unknown version", "2", storedID, "harness", "a", key, "]}", false},
		{"cut off", "1", storedID, "harness", "a", key, "", false},
		{"not a version 7 ID", "1", "019ad750-0000-4000-8000-000000000001", "harness", "a", key, "]}", false},
		{"a process ID session", "1", storedID, "pid_fallback", "a", key, "]}", false},
		{"half a token key", "1", storedID, "ks", "x", key[:32], "]}", false},
		{"a token key with other characters", "1", storedID, "ks", "x", key + "zz", "]}", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeEntry(t, dir, tc.version, tc.id, tc.source, tc.native, tc.key, tc.end)
			r := mustOpen(t, dir, newClock())
			_, byToken := r.Lookup(sdkReq)
			_, byName := r.Lookup(reqA)
			if byToken != tc.known || byName != tc.known {
				t.Errorf("known by its token %v and by its name %v, want %v", byToken, byName, tc.known)
			}
			// A key that is not whole must not count as the key of all zeros.
			if !tc.known && len(r.ks) != 0 {
				t.Errorf("%d token keys loaded, want none", len(r.ks))
			}
		})
	}
}

func TestLastUseInTheFutureIsCutWhenLoaded(t *testing.T) {
	dir, c := t.TempDir(), newClock()
	writeEntry(t, dir, "1", storedID, "harness", "a", sharedKey(), "]}")
	c.set(c.now().Add(-10 * day)) // the file is ten days ahead
	r := mustOpen(t, dir, c)
	c.set(c.now().Add(30*day + time.Minute))
	if _, ok := r.Lookup(reqA); ok {
		t.Error("the session lives longer than any other")
	}
}

func TestOpenAndLoadReportWhatTheyCannotRead(t *testing.T) {
	c := newClock()
	t.Run("an expired session is not loaded", func(t *testing.T) {
		dir := t.TempDir()
		writeEntry(t, dir, "1", storedID, "harness", "a", sharedKey(), "]}")
		later := newClock()
		later.set(later.now().Add(31 * day))
		if _, ok := inFile(t, dir, later, reqA); ok {
			t.Error("Load kept it")
		}
	})
	t.Run("the file is a directory", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, FileName), 0o700); err != nil {
			t.Fatal(err)
		}
		for name, open := range map[string]func(string, time.Duration, func() time.Time) (*Resolver, error){"Open": Open, "Load": Load} {
			if _, err := open(dir, day, c.now); err == nil || !strings.Contains(err.Error(), FileName) {
				t.Errorf("%s: %v, want an error that names the file", name, err)
			}
		}
	})
	t.Run("the state directory cannot be made", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "file")
		if err := os.WriteFile(file, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(filepath.Join(file, "state"), day, c.now); err == nil {
			t.Error("no error")
		}
	})
	t.Run("a new state directory is private", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "state")
		mustOpen(t, dir, c)
		if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != fs.FileMode(0o700) {
			t.Errorf("mode %v (%v), want 0700", info.Mode().Perm(), err)
		}
	})
}

func TestLookupMissesWhatItMustNotFind(t *testing.T) {
	r := New()
	a := mustResolve(t, r, reqA)
	b := mustResolve(t, r, reqB) // the token stays with A
	alone := mustResolve(t, r, harnessReq("alone"))
	for _, tc := range []struct {
		req  Request
		want Session
	}{{reqA, a}, {reqB, b}, {harnessReq("alone"), alone}} {
		if got, ok := r.Lookup(tc.req); !ok || got != tc.want {
			t.Errorf("Lookup(%+v) = %+v, %v; want %+v", tc.req, got, ok, tc.want)
		}
	}

	// Entries under empty keys must not be found, should they ever exist.
	r.sessions[a.TraceSessionID].runs = map[string]uuid.UUID{"": mustV7(t)}
	r.harness[harnessKey{"", reqA.HarnessSessionID}] = a.TraceSessionID
	r.ks[sha256.Sum256(nil)] = a.TraceSessionID
	for _, req := range []Request{
		{},
		{HarnessKind: "claude"},
		{HarnessSessionID: reqA.HarnessSessionID},
		{HarnessSessionID: reqA.HarnessSessionID, KSToken: sharedToken},
	} {
		if got, ok := r.Lookup(req); ok {
			t.Errorf("Lookup(%+v) = %+v, want a miss", req, got)
		}
	}
	if _, ok := r.LookupRun(a.TraceSessionID, ""); ok {
		t.Error("a run without a key was found")
	}
	if _, ok := r.LookupRun(mustV7(t), RootRun); ok {
		t.Error("a run of an unknown session was found")
	}
}
