package sessionid

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

// storm resolves an SDK session and harness sessions from many goroutines at
// once, all with one token, while others save and send late answers. It returns
// the ID of each harness session, and those the SDK was given.
func storm(r *Resolver, harnesses []string, answers []uuid.UUID) (ids map[string]map[uuid.UUID]bool, sdk map[uuid.UUID]bool, err error) {
	ids, sdk = map[string]map[uuid.UUID]bool{}, map[uuid.UUID]bool{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	start := make(chan struct{})
	do := func(f func(i int) error) {
		wg.Go(func() {
			<-start
			for i := range 40 {
				if e := f(i); e != nil {
					mu.Lock()
					err = e
					mu.Unlock()
				}
			}
		})
	}
	for _, h := range harnesses {
		ids[h] = map[uuid.UUID]bool{}
		for range 3 {
			do(func(int) error {
				s, e := r.Resolve(Request{HarnessKind: "claude", HarnessSessionID: h, KSToken: sharedToken})
				mu.Lock()
				ids[h][s.TraceSessionID] = true
				mu.Unlock()
				if e == nil {
					_, e = r.RunID(s.TraceSessionID, RootRun)
				}
				return e
			})
		}
	}
	for range 4 {
		do(func(int) error {
			s, e := r.Resolve(sdkReq)
			mu.Lock()
			sdk[s.TraceSessionID] = true
			mu.Unlock()
			return e
		})
	}
	do(func(int) error { return r.Save() })
	do(func(i int) error {
		if s, ok := r.Lookup(sdkReq); ok && i < len(answers) {
			r.AdoptSDKSession(s.TraceSessionID, answers[i])
		}
		return nil
	})
	close(start)
	wg.Wait()
	return ids, sdk, err
}

func harnessNames(prefix string, n int) []string {
	names := make([]string, n)
	for i := range names {
		names[i] = fmt.Sprintf("%s-%d", prefix, i)
	}
	return names
}

// wantOwnIDs fails when a harness session had more than one ID, or one of
// another harness session.
func wantOwnIDs(t *testing.T, seen map[uuid.UUID]string, ids map[string]map[uuid.UUID]bool) {
	t.Helper()
	for h, set := range ids {
		if len(set) != 1 {
			t.Errorf("harness session %s had the IDs %v, want one", h, set)
		}
		for id := range set {
			if other, ok := seen[id]; ok && other != h {
				t.Errorf("harness sessions %s and %s share %s", h, other, id)
			}
			seen[id] = h
		}
	}
}

func TestConcurrentHarnessSessionsStayApart(t *testing.T) {
	for round := range 6 {
		clk, dir := newClock(), t.TempDir()
		r := mustOpen(t, dir, clk)
		first := mustResolve(t, r, sdkReq).TraceSessionID
		var answers []uuid.UUID
		if round%3 == 2 {
			answers = []uuid.UUID{newV7()} // the SDK session is answered with a foreign ID
		}
		names := harnessNames("h", 6)
		ids, _, err := storm(r, names, answers)
		if err != nil {
			t.Fatal(err)
		}
		seen := map[uuid.UUID]string{}
		wantOwnIDs(t, seen, ids)
		if _, taken := seen[first]; !taken && answers == nil {
			t.Error("no harness session took over the SDK session's ID")
		}
		for _, id := range answers {
			if h, taken := seen[id]; taken {
				t.Errorf("harness session %s took over an ID from an answer", h)
			}
		}
		mustClose(t, r)
		r = mustOpen(t, dir, clk)
		again, _, err := storm(r, append(names, "late"), nil)
		if err != nil {
			t.Fatal(err)
		}
		wantOwnIDs(t, seen, again)
	}
}

const childDir = "KEI_TEST_SESSIONID_CHILD_DIR"

// TestSessionProcess is the child process of TestProcessesStayApart.
func TestSessionProcess(t *testing.T) {
	dir := os.Getenv(childDir)
	if dir == "" {
		t.Skip("run by TestProcessesStayApart")
	}
	name := os.Getenv(childDir + "_NAME")
	r, err := Open(dir, day, time.Now)
	if os.Getenv(childDir+"_COPY") != "" {
		r, err = Load(dir, day, time.Now)
	}
	if err != nil {
		t.Fatal(err)
	}
	ids, _, err := storm(r, harnessNames(name, 4), nil)
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv(childDir+"_KILL") == "" {
		if err := r.Close(); err != nil {
			t.Fatal(err)
		}
	}
	out, err := json.Marshal(ids)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(os.Getenv(childDir+"_OUT"), out, 0o600); err != nil {
		t.Fatal(err)
	}
	if os.Getenv(childDir+"_KILL") != "" {
		p, _ := os.FindProcess(os.Getpid())
		_ = p.Kill()
		select {}
	}
}

// TestProcessesStayApart runs real processes at once: two that own a state
// directory each, and one beside the first with a copy of its file. In a second
// round the owners start again on their files; the first one had been killed.
func TestProcessesStayApart(t *testing.T) {
	dirs := []string{t.TempDir(), t.TempDir()}
	for _, dir := range dirs {
		r, err := Open(dir, day, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		mustResolve(t, r, sdkReq)
		mustClose(t, r)
	}
	seen := map[uuid.UUID]string{}
	for round := range 2 {
		type child struct {
			name, out string
			killed    bool
			cmd       *exec.Cmd
		}
		var children []child
		for i, dir := range []string{dirs[0], dirs[1], dirs[0]} {
			c := child{name: fmt.Sprintf("round%d-process%d", round, i), out: t.TempDir() + "/ids", killed: i == 0 && round == 0}
			c.cmd = exec.Command(os.Args[0], "-test.run=^TestSessionProcess$")
			c.cmd.Env = append(os.Environ(), childDir+"="+dir, childDir+"_NAME="+c.name, childDir+"_OUT="+c.out)
			if i == 2 {
				c.cmd.Env = append(c.cmd.Env, childDir+"_COPY=1")
			}
			if c.killed {
				c.cmd.Env = append(c.cmd.Env, childDir+"_KILL=1")
			}
			if err := c.cmd.Start(); err != nil {
				t.Fatal(err)
			}
			children = append(children, c)
		}
		for _, c := range children {
			if err := c.cmd.Wait(); err != nil && !c.killed {
				t.Fatalf("%s: %v", c.name, err)
			}
			raw, err := os.ReadFile(c.out)
			if err != nil {
				t.Fatal(err)
			}
			var ids map[string]map[uuid.UUID]bool
			if err := json.Unmarshal(raw, &ids); err != nil {
				t.Fatal(err)
			}
			wantOwnIDs(t, seen, ids)
		}
	}
	if len(seen) != 2*3*4 {
		t.Errorf("%d IDs, want %d", len(seen), 2*3*4)
	}
}
