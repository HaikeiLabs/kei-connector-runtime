package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// filedRecords is a control plane that files records under the sender.
type filedRecords struct {
	mu    sync.Mutex
	filed map[string][]string
	down  bool
}

type installationClient struct {
	plane        *filedRecords
	installation string
}

func (c installationClient) FlushHarnessAudit(_ context.Context, records []json.RawMessage) (HarnessAuditFlushResult, error) {
	c.plane.mu.Lock()
	defer c.plane.mu.Unlock()
	if c.plane.down {
		return HarnessAuditFlushResult{}, errors.New("control plane down")
	}
	for _, raw := range records {
		var rec struct {
			ToolUseID string `json:"tool_use_id"`
		}
		_ = json.Unmarshal(raw, &rec)
		c.plane.filed[c.installation] = append(c.plane.filed[c.installation], rec.ToolUseID)
	}
	return HarnessAuditFlushResult{Upserted: len(records)}, nil
}

type ownedQueue struct {
	t     *testing.T
	path  string
	state string
	plane *filedRecords
	logs  *syncLog
}

type syncLog struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *syncLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *syncLog) lines(msg string) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []string
	for line := range strings.Lines(l.b.String()) {
		if strings.Contains(line, msg) {
			out = append(out, line)
		}
	}
	return out
}

func newOwnedQueue(t *testing.T) *ownedQueue {
	state := t.TempDir()
	q := &ownedQueue{t: t, state: state, path: HarnessAuditPath(state), plane: &filedRecords{filed: map[string][]string{}}, logs: &syncLog{}}
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(q.logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return q
}

func (q *ownedQueue) append(ids ...string) {
	q.t.Helper()
	for _, id := range ids {
		if err := NewPrivateAuditSpool(q.path, 0).Append(EventClassHarnessTool, fmt.Appendf(nil, `{"event_class":"harness_tool","tool_use_id":%q}`, id)); err != nil {
			q.t.Fatal(err)
		}
	}
}

// start is a new process with the credential of installation.
func (q *ownedQueue) start(installation string) *Collector {
	c := NewCollector(q.path, nil, 0)
	c.HarnessAuditClient = installationClient{q.plane, installation}
	c.Owner = NewQueueOwner(q.path, q.state, func(context.Context) (*Identity, error) { return &Identity{ID: installation}, nil })
	return c
}

func (q *ownedQueue) run(installation string) {
	q.t.Helper()
	if _, err := q.start(installation).Run(context.Background()); err != nil {
		q.t.Fatal(err)
	}
}

func (q *ownedQueue) queueWhileDown(installation string, ids ...string) {
	q.t.Helper()
	q.plane.down = true
	q.append(ids...)
	if _, err := q.start(installation).Run(context.Background()); err == nil {
		q.t.Fatal("the flush did not fail")
	}
	q.plane.down = false
}

func (q *ownedQueue) wantFiled(installation string, want ...string) {
	q.t.Helper()
	if got := q.plane.filed[installation]; !slices.Equal(got, want) {
		q.t.Errorf("filed under %s: %v, want %v", installation, got, want)
	}
}

// aside returns the record IDs in the set-aside folders of installation.
func (q *ownedQueue) aside(installation string) []string {
	q.t.Helper()
	files, _ := filepath.Glob(filepath.Join(q.path+".set-aside", "*-"+installation, filepath.Base(q.path)+"*"))
	var ids []string
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			q.t.Fatal(err)
		}
		for line := range strings.Lines(string(data)) {
			var rec struct {
				ToolUseID string `json:"tool_use_id"`
			}
			if json.Unmarshal([]byte(line), &rec) == nil && rec.ToolUseID != "" {
				ids = append(ids, rec.ToolUseID)
			}
		}
	}
	return ids
}

const setAsideLog = "audit queue of another installation set aside"

func TestQueueOfAnotherInstallationIsSetAside(t *testing.T) {
	q := newOwnedQueue(t)
	q.queueWhileDown("a", "a1", "a2") // sealed into a segment
	q.append("a3")                    // in the active file
	q.run("b")
	q.append("b1")
	q.run("b")
	q.wantFiled("a")
	q.wantFiled("b", "b1")
	if got := q.aside("a"); !slices.Equal(slices.Sorted(slices.Values(got)), []string{"a1", "a2", "a3"}) {
		t.Errorf("set aside: %v", got)
	}
	lines := q.logs.lines(setAsideLog)
	if len(lines) != 1 {
		t.Fatalf("%d log lines, want 1: %v", len(lines), lines)
	}
	folders, _ := filepath.Glob(q.path + ".set-aside/*")
	for _, want := range []string{"level=WARN", "records=3", "installation_id=a", folders[0], "set_aside_folders=1", "set_aside_total_bytes=", "after the credential changed"} {
		if !strings.Contains(lines[0], want) {
			t.Errorf("the log line lacks %q: %s", want, lines[0])
		}
	}
	if strings.Contains(lines[0], " bytes=0 ") || strings.Contains(lines[0], "total_bytes=0 ") {
		t.Errorf("no size: %s", lines[0])
	}
	for _, name := range []string{".meta", ".state"} {
		if files, _ := filepath.Glob(filepath.Join(folders[0], "*"+name)); name == ".meta" && len(files) != 1 {
			t.Errorf("%s was not moved", name)
		}
	}
}

// TestSetAsideCountsOnlyUnsentRecords: records the control plane already took
// are in the folder but not in the count.
func TestSetAsideCountsOnlyUnsentRecords(t *testing.T) {
	q := newOwnedQueue(t)
	q.queueWhileDown("a", "a1", "a2", "a3")
	if err := NewCollector(q.path, nil, 0).writeState(collectorState{Segment: 1, LinesSent: 2}); err != nil {
		t.Fatal(err)
	}
	q.run("b")
	if lines := q.logs.lines(setAsideLog); len(lines) != 1 || !strings.Contains(lines[0], "records=1 ") {
		t.Errorf("log = %v, want records=1", lines)
	}
	if states, _ := filepath.Glob(q.path + ".set-aside/*/*.state"); len(states) != 1 {
		t.Error("the send position was not moved")
	}
}

// TestNewKeySameInstallation: rotating the key moves nothing.
func TestNewKeySameInstallation(t *testing.T) {
	q := newOwnedQueue(t)
	q.queueWhileDown("a", "a1")
	q.run("a")
	q.wantFiled("a", "a1")
	if _, err := os.Stat(q.path + ".set-aside"); !os.IsNotExist(err) {
		t.Error("something was set aside")
	}
}

// TestEmptyQueueChangesOwner: with nothing queued there is nothing to move.
func TestEmptyQueueChangesOwner(t *testing.T) {
	q := newOwnedQueue(t)
	q.append("a1")
	q.run("a")
	q.run("b")
	q.append("b1")
	q.run("b")
	q.wantFiled("a", "a1")
	q.wantFiled("b", "b1")
	if _, err := os.Stat(q.path + ".set-aside"); !os.IsNotExist(err) {
		t.Error("an empty queue was set aside")
	}
}

func TestTwoSwitchesInARow(t *testing.T) {
	q := newOwnedQueue(t)
	q.queueWhileDown("a", "a1")
	q.run("b") // moves a1, and has nothing of its own
	q.append("b1")
	q.run("c")
	q.append("c1")
	q.run("c")
	q.run("a") // back to the first: its old queue stays aside
	q.wantFiled("a")
	q.wantFiled("b")
	q.wantFiled("c", "c1")
	if a, b := q.aside("a"), q.aside("b"); !slices.Equal(a, []string{"a1"}) || !slices.Equal(b, []string{"b1"}) {
		t.Errorf("set aside: a=%v b=%v", a, b)
	}
	if lines := q.logs.lines("set aside earlier are still on disk"); len(lines) == 0 || !strings.Contains(lines[len(lines)-1], "set_aside_folders=2") {
		t.Errorf("a start with old folders does not report them: %v", lines)
	}
}

// stopMoveAt makes the move fail at its nth step, as if the process died there.
func stopMoveAt(t *testing.T, step int) (steps *int) {
	n := 0
	beforeSetAsideStep = func() error {
		if n++; n > step {
			return errors.New("killed")
		}
		return nil
	}
	t.Cleanup(func() { beforeSetAsideStep = func() error { return nil } })
	return &n
}

// TestCrashDuringTheMove stops the move at every step, lets a hook write, and
// starts again. No record is lost, overwritten or sent under B.
func TestCrashDuringTheMove(t *testing.T) {
	stoppedAt := 0
	for step := range 12 {
		t.Run(fmt.Sprint(step), func(t *testing.T) {
			q := newOwnedQueue(t)
			q.queueWhileDown("a", "a1")
			q.queueWhileDown("a", "a2")
			q.append("a3")
			steps := stopMoveAt(t, step)
			_, err := q.start("b").Run(context.Background())
			beforeSetAsideStep = func() error { return nil }
			if stopped := *steps > step; stopped != (err != nil) {
				t.Fatalf("stopped = %v, err = %v", stopped, err)
			}
			want := []string{"a1", "a2", "a3", "late"}
			if err == nil {
				want = want[:3] // the move finished, so late belongs to B
			} else {
				stoppedAt++
			}
			q.append("late")
			q.run("b")
			q.append("b1")
			q.run("b")
			if got := slices.Sorted(slices.Values(q.aside("a"))); !slices.Equal(got, want) {
				t.Errorf("set aside: %v, want %v", got, want)
			}
			if got := q.plane.filed["b"]; !slices.Contains(got, "b1") || slices.Contains(got, "a1") || len(got) != 5-len(want) {
				t.Errorf("filed under b: %v", got)
			}
		})
	}
	if stoppedAt < 7 {
		t.Errorf("the move was stopped at %d steps only", stoppedAt)
	}
}

// TestStoppedMoveHidesNoNewRecord: A's queue was partly sent, the move stops,
// and nothing is queued at the next start. B's queue then fills whole segments
// before the next send. A's position must not skip lines of them.
func TestStoppedMoveHidesNoNewRecord(t *testing.T) {
	for step := range 12 {
		t.Run(fmt.Sprint(step), func(t *testing.T) {
			q := newOwnedQueue(t)
			q.queueWhileDown("a", "a1", "a2", "a3")
			if err := NewCollector(q.path, nil, 0).writeState(collectorState{Segment: 1, LinesSent: 2}); err != nil {
				t.Fatal(err)
			}
			stopMoveAt(t, step)
			_, _ = q.start("b").Run(context.Background())
			beforeSetAsideStep = func() error { return nil }
			q.run("b")

			small := NewPrivateAuditSpool(q.path, 3000) // segments of 300 bytes
			var want []string
			for i := range 12 {
				id := fmt.Sprintf("b%02d", i)
				want = append(want, id)
				if err := small.Append(EventClassHarnessTool, fmt.Appendf(nil, `{"event_class":"harness_tool","tool_use_id":%q}`, id)); err != nil {
					t.Fatal(err)
				}
			}
			if segs, _ := small.segments(); len(segs) == 0 {
				t.Fatal("no segment rotated")
			}
			q.run("b")
			q.wantFiled("b", want...)
			if got := slices.Sorted(slices.Values(q.aside("a"))); !slices.Equal(got, []string{"a1", "a2", "a3"}) {
				t.Errorf("set aside: %v", got)
			}
		})
	}
}

// TestInstallationChangesBehindTheToken: a collector that asks before every
// send notices it; one that cannot reach whoami keeps the last answer.
func TestInstallationChangesBehindTheToken(t *testing.T) {
	q := newOwnedQueue(t)
	installation, fail := "a", error(nil)
	c := q.start("b")
	c.Owner.AskBeforeEverySend()
	c.Owner.whoami = func(context.Context) (*Identity, error) { return &Identity{ID: installation}, fail }
	q.append("x1")
	c.HarnessAuditClient = installationClient{q.plane, "a"}
	if _, err := c.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	q.append("x2")
	installation = "b"
	c.HarnessAuditClient = installationClient{q.plane, "b"}
	if _, err := c.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	fail = errors.New("connection refused")
	q.append("x3")
	if _, err := c.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	q.wantFiled("a", "x1")
	q.wantFiled("b", "x3")
	if got := q.aside("a"); !slices.Equal(got, []string{"x2"}) {
		t.Errorf("set aside: %v", got)
	}
}

// TestRecordOwnerWaitsForNoLock and never replaces an owner.
func TestRecordOwnerWaitsForNoLock(t *testing.T) {
	q := newOwnedQueue(t)
	q.append("a1")
	policy := filepath.Join(q.state, "policy", "state.json")
	if err := os.MkdirAll(filepath.Dir(policy), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := NewPrivateAuditSpool(q.path, 0).withLock(func() error {
		for _, id := range []string{"a", "b"} {
			if err := os.WriteFile(policy, fmt.Appendf(nil, `{"audience":{"installation_id":%q}}`, id), 0o600); err != nil {
				return err
			}
			done := make(chan struct{})
			go func() { RecordQueueOwner(q.path, q.state); close(done) }()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Error("waited for the queue's lock")
				return nil
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(q.path + ".owner"); !strings.Contains(string(data), `"a"`) {
		t.Errorf("owner = %s, want a", data)
	}
}

// TestRecordOwnerWithoutHardLinks: some disks have none. The owner is still
// recorded, and a recorded one is still not replaced.
func TestRecordOwnerWithoutHardLinks(t *testing.T) {
	linkFile = func(string, string) error { return errors.ErrUnsupported }
	t.Cleanup(func() { linkFile = os.Link })
	q := newOwnedQueue(t)
	q.append("a1")
	if err := os.MkdirAll(filepath.Join(q.state, "policy"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(q.state, "policy", "state.json"), []byte(`{"audience":{"installation_id":"a"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	RecordQueueOwner(q.path, q.state)
	o := &QueueOwner{spool: NewAuditSpool(q.path, 0)}
	if got, err := o.read(); got != "a" || err != nil {
		t.Fatalf("owner = %q, %v, want a", got, err)
	}
	if err := o.writeFirst("b"); err != nil {
		t.Errorf("an owner that is already there: %v", err)
	}
	if got, _ := o.read(); got != "a" {
		t.Errorf("the owner was replaced by %q", got)
	}
	if files, _ := filepath.Glob(q.path + ".owner.*"); len(files) > 0 {
		t.Errorf("left behind: %v", files)
	}
	if lines := q.logs.lines("owner not recorded"); len(lines) > 0 {
		t.Errorf("warned: %v", lines)
	}
}

// TestHalfWrittenOwnerIsDamaged: without hard links a process can die while it
// writes the owner. Cut anywhere, the file names no installation.
func TestHalfWrittenOwnerIsDamaged(t *testing.T) {
	q := newOwnedQueue(t)
	q.append("x1")
	o := &QueueOwner{spool: NewAuditSpool(q.path, 0)}
	if err := o.write("installation-1"); err != nil {
		t.Fatal(err)
	}
	whole, err := os.ReadFile(o.path())
	if err != nil {
		t.Fatal(err)
	}
	for n := range whole {
		if err := os.WriteFile(o.path(), whole[:n], 0o600); err != nil {
			t.Fatal(err)
		}
		if got, err := o.read(); got != unknownInstallation || err != nil {
			t.Errorf("%q names %q, %v", whole[:n], got, err)
		}
	}
	q.run("installation-1") // the last cut is still there
	q.wantFiled("installation-1")
	if got := q.aside(unknownInstallation); !slices.Equal(got, []string{"x1"}) {
		t.Errorf("set aside: %v", got)
	}
}

// TestSetAsideRecordsCanBeSentAgain runs the commands of docs/architecture.md.
// The set-aside queue was partly sent, and the new queue already has segments.
func TestSetAsideRecordsCanBeSentAgain(t *testing.T) {
	doc, err := os.ReadFile("../docs/architecture.md")
	if err != nil {
		t.Fatal(err)
	}
	_, script, ok := strings.Cut(string(doc), "<!-- set-aside-recovery -->\n```sh\n")
	if !ok {
		t.Fatal("the commands are not in the docs")
	}
	script, _, _ = strings.Cut(script, "```")
	if strings.Contains(script, "#") {
		t.Error("the block has comments, which an interactive zsh runs as commands")
	}
	for _, newQueuePartlySent := range []bool{false, true} {
		t.Run(fmt.Sprint("new queue partly sent: ", newQueuePartlySent), func(t *testing.T) {
			q := newOwnedQueue(t)
			q.queueWhileDown("b", "b1", "b2") // sealed
			if err := NewCollector(q.path, nil, 0).writeState(collectorState{Segment: 1, LinesSent: 1}); err != nil {
				t.Fatal(err)
			}
			q.append("b3") // active
			if err := os.WriteFile(q.path+".owner", []byte("{"), 0o600); err != nil {
				t.Fatal(err)
			}
			q.run("b")
			q.wantFiled("b")
			q.queueWhileDown("b", "b4", "b5")
			want := []string{"b2", "b3", "b4", "b5", "b6"}
			if newQueuePartlySent {
				segs, _ := NewPrivateAuditSpool(q.path, 0).segments()
				if err := NewCollector(q.path, nil, 0).writeState(collectorState{Segment: segs[0].seq, LinesSent: 1}); err != nil {
					t.Fatal(err)
				}
				// Only one position is kept: records already sent go twice,
				// none is skipped.
				want = []string{"b1", "b2", "b3", "b4", "b5", "b6"}
			}
			q.append("b6")
			folders, _ := filepath.Glob(q.path + ".set-aside/*")
			cmd := exec.Command("sh", "-eu", "-c", script)
			cmd.Env = append(os.Environ(), "QUEUE="+q.path, "FOLDER="+folders[0])
			if out, err := cmd.CombinedOutput(); err != nil || len(out) > 0 {
				t.Fatalf("%v: %s", err, out)
			}
			q.run("b")
			q.wantFiled("b", want...)
			if got := q.aside(unknownInstallation); len(got) > 0 {
				t.Errorf("still set aside: %v", got)
			}
		})
	}
}

// TestHooksWriteDuringTheMove: hooks append while two processes of B start at
// once. Every record is in exactly one place and the queue is moved once.
func TestHooksWriteDuringTheMove(t *testing.T) {
	q := newOwnedQueue(t)
	q.queueWhileDown("a", "a1")
	const hooks, each = 4, 25
	var wg sync.WaitGroup
	for h := range hooks {
		wg.Go(func() {
			spool := NewPrivateAuditSpool(q.path, 0)
			for i := range each {
				if err := spool.Append(EventClassHarnessTool, fmt.Appendf(nil, `{"event_class":"harness_tool","tool_use_id":"h%d-%d"}`, h, i)); err != nil {
					t.Error(err)
				}
			}
		})
	}
	for range 2 {
		wg.Go(func() {
			if ok, err := q.start("b").Owner.ready(context.Background()); err != nil || !ok {
				t.Errorf("ready = %v, %v", ok, err)
			}
		})
	}
	wg.Wait()
	q.run("b")
	if n := len(q.logs.lines(setAsideLog)); n != 1 {
		t.Errorf("moved %d times, want once", n)
	}
	all := append(q.aside("a"), q.plane.filed["b"]...)
	slices.Sort(all)
	if len(all) != 1+hooks*each || len(slices.Compact(all)) != 1+hooks*each {
		t.Errorf("%d records, want %d without duplicates", len(all), 1+hooks*each)
	}
	if slices.Contains(q.plane.filed["b"], "a1") {
		t.Error("A's record was filed under B")
	}
}

// TestLatePositionOfTheOldSender: a process of A that was still sending saves
// its position after the move. It must not hide records of the new queue.
func TestLatePositionOfTheOldSender(t *testing.T) {
	q := newOwnedQueue(t)
	q.queueWhileDown("a", "a1", "a2")
	q.run("b")                        // moves A's
	q.queueWhileDown("b", "b1", "b2") // seals its own
	if err := NewCollector(q.path, nil, 0).writeState(collectorState{Segment: 1, LinesSent: 2}); err != nil {
		t.Fatal(err)
	}
	q.append("b3")
	q.run("b")
	q.wantFiled("b", "b1", "b2", "b3")
}

// TestInstallationUnknown: nothing is sent while whoami fails, each attempt
// says so, and sending starts once it answers. An empty queue is not an error.
func TestInstallationUnknown(t *testing.T) {
	q := newOwnedQueue(t)
	fail := errors.New("whoami returned status 404")
	c := q.start("b")
	c.Owner.whoami = func(context.Context) (*Identity, error) {
		if fail != nil {
			return nil, fail
		}
		return &Identity{ID: "b"}, nil
	}
	if _, err := c.Run(context.Background()); err != nil {
		t.Errorf("no queue: %v", err)
	}
	q.append("b1")
	_, err := c.Run(context.Background())
	if !errors.Is(err, errInstallationUnknown) || !errors.Is(err, fail) {
		t.Errorf("err = %v, want the reason", err)
	}
	q.wantFiled("b")
	fail = nil
	if _, err := c.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	q.wantFiled("b", "b1")
	fail = errors.New("connection refused")
	c.Owner.Confirm("") // as in a new process
	if _, err := c.Run(context.Background()); err != nil {
		t.Errorf("an empty queue: %v", err)
	}
}

// TestUnknownInstallationKeepsLogging: an outage of a day is logged again and
// again, with what is waiting, and ends by itself.
func TestUnknownInstallationKeepsLogging(t *testing.T) {
	q := newOwnedQueue(t)
	q.append("b1")
	synctest.Test(t, func(t *testing.T) {
		began := time.Now()
		c := q.start("b")
		c.Owner.whoami = func(context.Context) (*Identity, error) {
			if time.Since(began) < 24*time.Hour {
				return nil, errors.New("connection refused")
			}
			return &Identity{ID: "b"}, nil
		}
		c.logger = slog.Default()
		ctx, cancel := context.WithTimeout(t.Context(), 25*time.Hour)
		defer cancel()
		_ = c.RunPolling(ctx, time.Minute)
	})
	lines := q.logs.lines("has not confirmed this runtime's installation")
	if len(lines) < 24*3 {
		t.Errorf("%d log lines in a day, want at least three an hour", len(lines))
	}
	if len(lines) > 0 && (!strings.Contains(lines[0], "level=ERROR") || !strings.Contains(lines[0], "pending_files=1") || !strings.Contains(lines[0], "connection refused")) {
		t.Errorf("the line does not say what waits and why: %s", lines[0])
	}
	q.wantFiled("b", "b1")
}

// TestUnreadableOwner: a damaged owner file never lets records through.
func TestUnreadableOwner(t *testing.T) {
	q := newOwnedQueue(t)
	q.append("x1")
	if err := os.WriteFile(q.path+".owner", []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	q.run("b")
	q.wantFiled("b")
	if got := q.aside(unknownInstallation); !slices.Equal(got, []string{"x1"}) {
		t.Errorf("set aside: %v", got)
	}
}

// TestOwnerFromPolicySurvivesARestart: the owner taken from the policy is
// written at once, so it still holds after B's policy replaced A's and the
// process died before whoami answered.
func TestOwnerFromPolicySurvivesARestart(t *testing.T) {
	q := newOwnedQueue(t)
	q.append("a1")
	policy := filepath.Join(q.state, "policy", "state.json")
	if err := os.MkdirAll(filepath.Dir(policy), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"a", "b"} {
		if err := os.WriteFile(policy, fmt.Appendf(nil, `{"audience":{"installation_id":%q}}`, id), 0o600); err != nil {
			t.Fatal(err)
		}
		q.start("b") // never sends
	}
	q.run("b")
	q.wantFiled("b")
	if got := q.aside("a"); !slices.Equal(got, []string{"a1"}) {
		t.Errorf("set aside: %v", got)
	}
}

// TestRollback: the last release has no owner check. It must ignore the new
// files, and the current release must work again after it.
func TestRollback(t *testing.T) {
	q := newOwnedQueue(t)
	q.queueWhileDown("a", "a1")
	q.run("b")
	q.append("b1")
	old := NewCollector(q.path, nil, 0)
	old.HarnessAuditClient = installationClient{q.plane, "b"}
	if _, err := old.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	q.append("b2")
	q.run("b")
	q.wantFiled("b", "b1", "b2")
	if got := q.aside("a"); !slices.Equal(got, []string{"a1"}) {
		t.Errorf("set aside: %v", got)
	}
}
