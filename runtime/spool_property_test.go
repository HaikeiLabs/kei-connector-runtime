package runtime

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"pgregory.net/rapid"
)

// The audit spool under random appends of every class and size, partial
// deliveries and writers that die, all in one plan. The checks compare the files before and after
// each step, so they do not repeat how the spool decides.

// spooled is one line in the spool.
type spooled struct {
	id, text string
	size     int64
	decision bool
	passed   bool // before the collector's saved position
}

type spoolView struct {
	lines []spooled // oldest first
	total int64
	loss  spoolLoss
}

func viewSpool(t *rapid.T, s *AuditSpool) spoolView {
	segs, err := s.segments()
	if err != nil {
		t.Fatal(err)
	}
	st, err := readCollectorState(s.collectorPath())
	if err != nil {
		t.Fatal(err)
	}
	v := spoolView{loss: s.readMeta().Loss}
	for _, seg := range append(segs, spoolSegment{path: s.path}) {
		data, err := os.ReadFile(seg.path)
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		// The next writer or collector ends a cut line first.
		if len(data) > 0 && data[len(data)-1] != '\n' {
			data = append(data, '\n')
		}
		v.total += int64(len(data))
		for i, line := range strings.SplitAfter(string(data), "\n") {
			if line != "" {
				_, id, _ := strings.Cut(line, `"span_id":"`)
				id, _, _ = strings.Cut(id, `"`)
				v.lines = append(v.lines, spooled{
					id: id, text: strings.TrimSpace(line), size: int64(len(line)),
					decision: !strings.Contains(line, `"event_class"`) && json.Valid([]byte(line)),
					passed:   seg.seq != 0 && seg.seq == st.Segment && i < st.LinesSent,
				})
			}
		}
	}
	return v
}

func texts(lines []spooled) []string {
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = l.text
	}
	return out
}

type spoolMachine struct {
	spool *AuditSpool
	next  int
	sent  map[string]bool // records a delivery has dealt with, by ID
	trace []string
}

func (m *spoolMachine) unsent(lines []spooled) int64 {
	n := int64(0)
	for _, l := range lines {
		if !m.sent[l.id] {
			n++
		}
	}
	return n
}

func (m *spoolMachine) fatalf(t *rapid.T, format string, args ...any) {
	t.Helper()
	t.Fatalf("%s\ncap %d, after:\n  %s", fmt.Sprintf(format, args...), m.spool.maxBytes, strings.Join(m.trace, "\n  "))
}

// record builds a record whose line has size bytes, or a little more when that
// is too short to hold its fields.
func (m *spoolMachine) record(class string, size int) []byte {
	m.next++
	fields := fmt.Sprintf(`"span_id":"r%d"`, m.next)
	if class != EventClassDecision {
		fields = fmt.Sprintf(`"event_class":%q,`, class) + fields
	}
	pad := max(0, size-1-len(fields)-len(`{,"pad":""}`))
	return []byte(fmt.Sprintf(`{%s,"pad":"%s"}`, fields, strings.Repeat("x", pad)))
}

func (m *spoolMachine) append(t *rapid.T, class string, size int) {
	record := m.record(class, size)
	n := int64(len(record) + 1)
	before := viewSpool(t, m.spool)
	err := m.spool.Append(class, record)
	after := viewSpool(t, m.spool)
	m.trace = append(m.trace, fmt.Sprintf("append %s r%d, %d bytes: %v", class, m.next, n, err))

	want := before.loss
	switch {
	case class != EventClassDecision && before.total+n > m.spool.maxBytes*90/100: // only decisions may use the last tenth
		switch class {
		case EventClassLifecycle:
			want.LifecycleRefused++
		case EventClassHarnessTool:
			want.HarnessToolRefused++
		case EventClassCredential:
			want.CredentialRefused++
		}
		if !errors.Is(err, errLifecycleBudget) {
			m.fatalf(t, "a %s record above the shared ceiling: %v, want it refused", class, err)
		}
	case n > m.spool.maxBytes:
		want.OversizeRefused++
		if !errors.Is(err, errRecordTooLarge) {
			m.fatalf(t, "a record larger than the cap: %v, want it refused", err)
		}
	default:
		if err != nil {
			m.fatalf(t, "append failed: %v", err)
		}
		if after.total > m.spool.maxBytes {
			m.fatalf(t, "the spool has %d bytes", after.total)
		}
		// The oldest lines may go, and the new one is last.
		kept := len(after.lines) - 1
		if kept < 0 || kept > len(before.lines) || after.lines[kept].text != string(record) ||
			!slices.Equal(texts(after.lines[:kept]), texts(before.lines[len(before.lines)-kept:])) {
			m.fatalf(t, "the spool holds %d lines, want the newest of the old ones and the new record", len(after.lines))
		}
		gone := before.lines[:len(before.lines)-kept]
		if len(gone) > 0 && (class != EventClassDecision || before.total+n <= m.spool.maxBytes) {
			m.fatalf(t, "a %s record removed %d lines although it fits", class, len(gone))
		}
		want.EvictedRecords += m.unsent(gone)
		for _, l := range gone {
			want.EvictedBytes += l.size
		}
		want.EvictedSegments = after.loss.EvictedSegments
		if (after.loss.EvictedSegments > before.loss.EvictedSegments) != (len(gone) > 0) {
			m.fatalf(t, "%d lines removed, evicted segments %d, before %d", len(gone), after.loss.EvictedSegments, before.loss.EvictedSegments)
		}
	}
	if after.loss != want {
		m.fatalf(t, "loss counters %+v, want %+v", after.loss, want)
	}
	if err != nil && !slices.Equal(texts(after.lines), texts(before.lines)) {
		m.fatalf(t, "a refused record changed the spool")
	}
}

// ship runs a collector that stops after some batches.
func (m *spoolMachine) ship(t *rapid.T, batches, batchSize int) {
	before := viewSpool(t, m.spool)
	client := &failAfterFlushClient{okBatches: batches}
	c := NewCollector(m.spool.path, client, batchSize)
	c.logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	_, err := c.Run(context.Background())
	m.trace = append(m.trace, fmt.Sprintf("ship %d batches of %d: %v", batches, batchSize, err))
	after := viewSpool(t, m.spool)

	gone := len(before.lines) - len(after.lines)
	if gone < 0 || !slices.Equal(texts(after.lines), texts(before.lines[gone:])) {
		m.fatalf(t, "a delivery did not remove the oldest lines only")
	}
	if after.loss != before.loss {
		m.fatalf(t, "a delivery changed the loss counters: %+v, before %+v", after.loss, before.loss)
	}
	// A record is dealt with when it is gone or before the saved position. If it
	// is a decision, the control plane has it.
	delivered := client.spans()
	for i, l := range before.lines {
		if m.sent[l.id] || i >= gone && !after.lines[i-gone].passed {
			continue
		}
		if l.decision && !slices.Contains(delivered, l.id) {
			m.fatalf(t, "decision %s was passed over, but not delivered", l.id)
		}
		m.sent[l.id] = true
	}
}

// stopWriter leaves the spool as a writer does that dies in an append: after it
// saved the counts and the next number, after it sealed the active file, or in
// the middle of its line. The first two are the steps of appendLocked, in its
// order.
func (m *spoolMachine) stopWriter(t *rapid.T, at string) {
	m.trace = append(m.trace, "a writer dies "+at)
	if at == "in its line" {
		record := m.record(EventClassDecision, 0)
		m.write(t, record[:len(record)-1])
		return
	}
	err := m.spool.withLock(func() error {
		size, err := m.spool.endCutLine()
		if err != nil || size == 0 {
			return err
		}
		segs, err := m.spool.segments()
		if err != nil {
			return err
		}
		meta := m.spool.readMeta()
		seq := m.spool.takeSeq(&meta, segs)
		if len(segs) > 0 {
			m.spool.countEvicted(&meta, segs[0])
		}
		if err := m.spool.writeMeta(meta); err != nil || at == "after the counts" {
			return err
		}
		_, err = m.spool.sealAs(seq)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

// write adds bytes to the active file as they are.
func (m *spoolMachine) write(t *rapid.T, data []byte) {
	if _, err := m.spool.endCutLine(); err != nil {
		t.Fatal(err)
	}
	if v := viewSpool(t, m.spool); v.total+int64(len(data))+1 > m.spool.maxBytes {
		t.Skip("no room")
	}
	f, err := os.OpenFile(m.spool.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if _, err := f.Write(data); err != nil {
		t.Fatal(err)
	}
}

// shortRun sets the number of random cases of a property for a pull request,
// where every append waits for the disk. An explicit -rapid.checks wins.
func shortRun(t *testing.T, checks int) {
	t.Helper()
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "rapid.checks" {
			checks = 0
		}
	})
	if checks == 0 {
		return
	}
	value := flag.Lookup("rapid.checks").Value
	old := value.String()
	if err := value.Set(strconv.Itoa(checks)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = value.Set(old) })
}

func TestSpoolProperties(t *testing.T) {
	classes := []string{EventClassDecision, EventClassDecision, EventClassLifecycle, EventClassHarnessTool, EventClassCredential}
	root := t.TempDir()
	shortRun(t, 50)
	rapid.Check(t, func(t *rapid.T) {
		dir, err := os.MkdirTemp(root, "case-")
		if err != nil {
			t.Fatal(err)
		}
		limit := rapid.SampledFrom([]int64{400, 1000, 3000}).Draw(t, "cap")
		m := &spoolMachine{spool: NewAuditSpool(filepath.Join(dir, "audit.jsonl"), limit), sent: map[string]bool{}}
		t.Repeat(map[string]func(*rapid.T){
			"append": func(t *rapid.T) {
				percent := rapid.SampledFrom([]int{3, 5, 9, 10, 11, 20, 45, 89, 90, 91, 100, 101}).Draw(t, "percent of the cap")
				m.append(t, rapid.SampledFrom(classes).Draw(t, "class"), int(limit)*percent/100)
			},
			"append small": func(t *rapid.T) {
				m.append(t, rapid.SampledFrom(classes).Draw(t, "class"), 0)
			},
			"ship": func(t *rapid.T) {
				m.ship(t, rapid.SampledFrom([]int{1, 1, 2, 0, -1}).Draw(t, "batches"), rapid.IntRange(1, 3).Draw(t, "batch size"))
				// Often enough, a full spool then evicts a partly delivered segment.
				if rapid.Bool().Draw(t, "fill the spool") {
					m.append(t, EventClassDecision, int(m.spool.maxBytes))
				}
			},
			"stop a writer": func(t *rapid.T) {
				m.stopWriter(t, rapid.SampledFrom([]string{"after the counts", "after sealing", "in its line"}).Draw(t, "when"))
			},
		})
	})
}

// TestSpoolSurvivesKilledWriters kills real writer processes at random moments.
// The spool stays within its cap, every line but a cut one is a whole record,
// the newest records are kept in order, and every loss is counted: exactly, or
// too high by what one append can remove for each kill.
func TestSpoolSurvivesKilledWriters(t *testing.T) {
	if testing.Short() {
		t.Skip("starts processes")
	}
	rounds := 8
	if n, err := strconv.Atoi(os.Getenv("KEI_SPOOL_KILL_ROUNDS")); err == nil {
		rounds = n
	}
	const limit = 3000
	// The largest record has 180 bytes, the smallest 60, and a segment 300: an
	// append removes at most two segments of five records.
	const mostEvicted = 10
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	s := NewAuditSpool(path, limit)
	written := 0 // the last record that is known to be written
	for round := range rounds {
		cmd := exec.Command(os.Args[0], "-test.run=^TestSpoolKilledWriterProcess$")
		cmd.Env = append(os.Environ(), "KEI_SPOOL_KILLED_PATH="+path, "KEI_SPOOL_KILLED_FROM="+strconv.Itoa(written+1))
		out, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		lines := bufio.NewScanner(out)
		acknowledged := func() bool {
			if !lines.Scan() {
				return false
			}
			n, err := strconv.Atoi(lines.Text())
			if err != nil {
				t.Errorf("writer said %q", lines.Text())
				return false
			}
			written = n
			return true
		}
		// Enough appends to seal and evict, then a kill at any moment.
		for range 40 {
			if !acknowledged() {
				t.Fatalf("round %d: the writer stopped by itself", round)
			}
		}
		time.AfterFunc(time.Duration(rand.IntN(20_000))*time.Microsecond, func() { _ = cmd.Process.Kill() })
		for acknowledged() {
		}
		_ = cmd.Wait()

		if total := spoolTotal(t, s); total > limit {
			t.Fatalf("round %d: the spool has %d bytes, cap %d", round, total, limit)
		}
		var kept []int
		for _, line := range spoolLines(t, s) {
			var e DecisionEvent
			if err := json.Unmarshal([]byte(line), &e); err != nil {
				t.Fatalf("round %d: %q is not a whole record: %v", round, line, err)
			}
			n, _ := strconv.Atoi(e.SpanID)
			if len(kept) > 0 && n != kept[len(kept)-1]+1 {
				t.Fatalf("round %d: record %d follows %d", round, n, kept[len(kept)-1])
			}
			kept = append(kept, n)
		}
		// The last append may be on disk without having been acknowledged.
		last := kept[len(kept)-1]
		if last != written && last != written+1 {
			t.Fatalf("round %d: the newest record is %d, want %d", round, last, written)
		}
		written = last
		lost, counted := int64(written-len(kept)), s.readMeta().Loss.EvictedRecords
		if most := lost + int64(round+1)*mostEvicted; counted < lost || counted > most {
			t.Fatalf("round %d: %d records counted as lost, %d are gone", round, counted, lost)
		}
	}
}

// TestSpoolKilledWriterProcess is the writer of the test above. It appends
// until it is killed, and prints the number of each record after its append.
func TestSpoolKilledWriterProcess(t *testing.T) {
	path := os.Getenv("KEI_SPOOL_KILLED_PATH")
	if path == "" {
		t.Skip("helper process only")
	}
	from, err := strconv.Atoi(os.Getenv("KEI_SPOOL_KILLED_FROM"))
	if err != nil {
		t.Fatal(err)
	}
	s := NewAuditSpool(path, 3000)
	for n := from; ; n++ {
		if err := s.Append(EventClassDecision, decisionRecord(t, strconv.Itoa(n), 60+n%7*20)); err != nil {
			t.Fatal(err)
		}
		fmt.Println(n)
	}
}

// TestSpoolDefaultCapHolds: a cap that is not positive means 100 MiB, not no
// cap. The files are sparse, so the test writes little.
func TestSpoolDefaultCapHolds(t *testing.T) {
	const want = 100 << 20
	for _, configured := range []int64{0, -1, math.MinInt64} {
		t.Run(strconv.FormatInt(configured, 10), func(t *testing.T) {
			s := NewAuditSpool(filepath.Join(t.TempDir(), "audit.jsonl"), configured)
			for seq := range uint64(10) {
				if err := os.WriteFile(s.segmentPath(seq+1), nil, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Truncate(s.segmentPath(seq+1), want/10); err != nil {
					t.Fatal(err)
				}
			}
			if err := s.Append(EventClassHarnessTool, harnessToolRecord(t, 50)); !errors.Is(err, errLifecycleBudget) {
				t.Errorf("harness_tool append on a full spool = %v, want errLifecycleBudget", err)
			}
			if err := s.Append(EventClassDecision, decisionRecord(t, "new", 50)); err != nil {
				t.Fatal(err)
			}
			if total := spoolTotal(t, s); total != want-want/10+50 {
				t.Errorf("the spool has %d bytes, want one segment of %d replaced by the new record", total, want/10)
			}
			if loss := s.readMeta().Loss; loss.EvictedSegments != 1 || loss.HarnessToolRefused != 1 {
				t.Errorf("loss = %+v, want one evicted segment and one refused record", loss)
			}
		})
	}
}
