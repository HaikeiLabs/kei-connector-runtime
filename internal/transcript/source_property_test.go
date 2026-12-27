package transcript

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/HaikeiLabs/kei-connector-runtime/transcripts"
	"pgregory.net/rapid"
)

// The real sources, cursor file, normalizer and chunker, with a small reader
// and store around them. The harness writes, the reader may stop at any step,
// and its cursor may get lost. All transcripts are invented.

// writtenLine is one record of the harness and what must be stored for it.
type writtenLine struct {
	n         int
	run, text string
	dropped   bool  // reasoning is not kept
	truncated int64 // the record is replaced by a marker
}

// generation is one content of the transcript file: a rotation or a
// truncation starts another one.
type generation struct {
	id    string // the source ID, once the reader has saved it
	lines []writtenLine
}

type storedChunk struct {
	digest string
	plain  []byte
}

type fixedLocator struct{ kind, path string }

func (l fixedLocator) Kind() string                                   { return l.kind }
func (l fixedLocator) Locate(context.Context, string) (string, error) { return l.path, nil }

type sourceMachine struct {
	dir, kind, path string
	source          transcripts.Source
	cursors         string
	current         string // the source ID of the saved cursor

	gen       *generation
	ids       map[string]*generation
	lastN     int
	unwritten string       // the rest of a line that is half written
	finishing *writtenLine // the line that it completes
	moved     int

	follower transcripts.SourceCursor // of a reader that never stops
	followed []transcripts.NativeRecord

	chunks map[string]storedChunk // by source, session, run and number
	order  map[string][]string    // the keys of a source, by number
	tails  map[string]Chunk
}

func newSourceMachine(t *rapid.T, dir, kind string) *sourceMachine {
	m := &sourceMachine{
		dir: dir, kind: kind, path: filepath.Join(dir, "session.jsonl"), cursors: filepath.Join(dir, "state", "cursors.json"),
		gen: &generation{}, ids: map[string]*generation{},
		chunks: map[string]storedChunk{}, order: map[string][]string{}, tails: map[string]Chunk{},
	}
	m.source = newSource(t, kind, m.path)
	m.write(t, "", true)
	return m
}

func newSource(t *rapid.T, kind, path string) transcripts.Source {
	source, err := transcripts.NewSource(kind, transcripts.SourceConfig{Locator: fixedLocator{kind, path}, SessionID: "session_1"})
	if err != nil {
		t.Fatal(err)
	}
	return source
}

func (m *sourceMachine) write(t *rapid.T, text string, fresh bool) {
	mode := os.O_CREATE | os.O_WRONLY | os.O_APPEND
	if fresh {
		mode = os.O_CREATE | os.O_WRONLY | os.O_TRUNC
	}
	f, err := os.OpenFile(m.path, mode, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(text); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// line builds a native record in the form of the harness.
func (m *sourceMachine) line(t *rapid.T, l writtenLine) string {
	native := map[string]any{"n": l.n, "run": l.run, "text": strings.ReplaceAll(l.text, "[REDACTED:generic_secret]", "inventedvalue1")}
	message := map[string]any{"role": "user", "content": "invented"}
	switch m.kind {
	case "claude":
		native["type"], native["message"] = "user", message
	case "pi":
		native["type"], native["message"] = "message", message
	case "codex":
		payload := map[string]any{"type": "message", "role": "user"}
		if l.dropped {
			payload = map[string]any{"type": "reasoning", "summary": "invented"}
		}
		native["type"], native["payload"] = "response_item", payload
	case "opencode":
		native["info"], native["parts"] = map[string]any{"id": fmt.Sprint("m", l.n), "role": "user"}, []any{}
	}
	encoded, err := json.Marshal(native)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded) + "\n"
}

// finish completes a line that is half written.
func (m *sourceMachine) finish(t *rapid.T) {
	if m.unwritten != "" {
		m.write(t, m.unwritten, false)
	}
	if m.finishing != nil {
		m.gen.lines = append(m.gen.lines, *m.finishing)
	}
	m.unwritten, m.finishing = "", nil
}

func (m *sourceMachine) nextLine(t *rapid.T, run string) writtenLine {
	m.lastN++
	l := writtenLine{n: m.lastN, run: run, text: plannedTexts[m.lastN%len(plannedTexts)][1]}
	l.dropped = m.kind == "codex" && m.lastN%5 == 0
	return l
}

func (m *sourceMachine) appendLines(t *rapid.T, count int) {
	m.finish(t)
	run := fmt.Sprint("run_", rapid.IntRange(1, 3).Draw(t, "run"))
	var text strings.Builder
	for range count {
		l := m.nextLine(t, run)
		text.WriteString(m.line(t, l))
		m.gen.lines = append(m.gen.lines, l)
	}
	text.WriteString(rapid.SampledFrom([]string{"", "", "\n", "  \n"}).Draw(t, "blank line"))
	m.write(t, text.String(), false)
}

// appendHalf leaves the last line unfinished, or finished without its newline.
func (m *sourceMachine) appendHalf(t *rapid.T) {
	m.finish(t)
	l := m.nextLine(t, "run_1")
	text := m.line(t, l)
	cut := rapid.IntRange(1, len(text)-1).Draw(t, "written bytes")
	if rapid.Bool().Draw(t, "all but the newline") {
		cut = len(text) - 1
	}
	m.write(t, text[:cut], false)
	m.unwritten = text[cut:]
	if cut == len(text)-1 {
		m.gen.lines = append(m.gen.lines, l)
	} else {
		m.finishing = &l
	}
}

func (m *sourceMachine) appendLarge(t *rapid.T) {
	m.finish(t)
	l := m.nextLine(t, "run_1")
	l.dropped = false
	l.text = strings.Repeat("x", 2<<20)
	text := m.line(t, l)
	l.run, l.truncated = "run_large", int64(len(text)-2<<20)
	m.gen.lines = append(m.gen.lines, l)
	m.write(t, text, false)
}

// cursorAfter is the cursor of a read that ends with this record.
func (m *sourceMachine) cursorAfter(t *rapid.T, read transcripts.SourceCursor, native transcripts.NativeRecord) transcripts.SourceCursor {
	if m.kind == "opencode" {
		return transcripts.SourceCursor{SourceID: read.SourceID, MessageID: native.MessageID}
	}
	data, err := os.ReadFile(m.path)
	if err != nil {
		t.Fatal(err)
	}
	copied := filepath.Join(m.dir, "copy.jsonl")
	if err := os.WriteFile(copied, data[:native.EndOffset], 0o600); err != nil {
		t.Fatal(err)
	}
	batch, err := newSource(t, m.kind, copied).Read(context.Background(), transcripts.SourceCursor{})
	if err != nil {
		t.Fatal(err)
	}
	return transcripts.SourceCursor{SourceID: read.SourceID, FileIdentity: read.FileIdentity, Offset: native.EndOffset, BoundaryFingerprint: batch.Cursor.BoundaryFingerprint}
}

// poll reads from the saved cursor, stores what is sealed, and saves the
// cursor after each chunk. It stops as if killed after the given number of
// writes to the store or the cursor file; negative means it does not stop.
func (m *sourceMachine) poll(t *rapid.T, writes int) {
	step := func() bool { writes--; return writes != -1 }
	store := transcripts.NewFileCursorStore(m.cursors) // a new process
	var cursor transcripts.SourceCursor
	if m.current != "" {
		saved, ok, err := store.Load(m.current)
		if err != nil || !ok {
			t.Fatalf("the saved cursor is gone: %v", err)
		}
		cursor = saved
	}
	batch, err := m.source.Read(context.Background(), cursor)
	if err != nil {
		if m.finishing != nil {
			return // half a line; the next poll tries again
		}
		t.Fatalf("read: %v", err)
	}
	save := func(c transcripts.SourceCursor) {
		if err := store.Save(c); err != nil {
			t.Fatal(err)
		}
		m.current = c.SourceID
	}

	if known := m.ids[batch.SourceID]; known != nil && known != m.gen {
		t.Fatalf("new content has the source ID of old content")
	} else if known == nil && m.gen.id != "" {
		t.Fatalf("the same content got a second source ID")
	}
	if batch.SourceID != cursor.SourceID {
		// Keep the identity before anything is stored under it.
		if !step() {
			return
		}
		cursor = transcripts.SourceCursor{SourceID: batch.SourceID, FileIdentity: batch.Cursor.FileIdentity, NextRecordSeq: 1}
		save(cursor)
		m.gen.id, m.ids[batch.SourceID] = batch.SourceID, m.gen
	}

	var in []Record
	natives := map[uint64]transcripts.NativeRecord{}
	for i, native := range batch.Records {
		run := struct{ Run string }{"run_large"}
		if err := json.Unmarshal(native.Raw, &run); err != nil {
			t.Fatal(err)
		}
		seq := cursor.NextRecordSeq + uint64(i)
		trace := json.RawMessage(fmt.Sprintf(`{"trace_session_id":"session_1","agent_run_id":%q}`, run.Run))
		record, keep, err := transcripts.HarnessNormalizer{}.Normalize(m.source.Harness(), batch.SourceID, seq, native, transcripts.NormalizeContext{Trace: trace})
		if err != nil {
			t.Fatal(err)
		}
		if keep {
			in, natives[seq] = append(in, Record(record)), native
		}
	}
	number := cursor.NextChunkSeq
	for _, c := range mustChunk(t, in) {
		if !step() {
			return
		}
		if c.Tail {
			if old, ok := m.tails[c.SourceID]; !ok || c.LastRecordSeq > old.LastRecordSeq {
				m.tails[c.SourceID] = c
			}
			continue
		}
		m.put(t, c, number)
		number++
		if !step() {
			return
		}
		next := m.cursorAfter(t, batch.Cursor, natives[c.LastRecordSeq])
		next.NextRecordSeq, next.NextChunkSeq, next.LastSealedRecordSeq = c.LastRecordSeq+1, number, c.LastRecordSeq
		save(next)
	}
}

// follow reads on from the end of its last read. It then has every record.
func (m *sourceMachine) follow(t *rapid.T) {
	batch, err := m.source.Read(context.Background(), m.follower)
	if err != nil {
		if m.finishing != nil {
			return
		}
		t.Fatalf("read on: %v", err)
	}
	if batch.SourceID != m.follower.SourceID {
		m.followed = nil
	}
	m.follower, m.followed = batch.Cursor, append(m.followed, batch.Records...)
	if len(m.followed) != len(m.gen.lines) {
		t.Fatalf("reading on gave %d records of %d", len(m.followed), len(m.gen.lines))
	}
	for i, l := range m.gen.lines {
		var native struct{ N int }
		if err := json.Unmarshal(m.followed[i].Raw, &native); err != nil {
			t.Fatal(err)
		}
		if l.truncated > 0 {
			native.N = l.n // the marker has no number
		}
		if native.N != l.n || m.followed[i].TruncatedBytes != l.truncated {
			t.Fatalf("reading on gave number %d in place %d, want %d", native.N, i+1, l.n)
		}
	}
}

// put stores a chunk once. The same place must always get the same content.
func (m *sourceMachine) put(t *rapid.T, c Chunk, number uint64) {
	key := fmt.Sprintf("%s/%s/%s/%d", c.SourceID, c.TraceSessionID, c.AgentRunID, number)
	if old, ok := m.chunks[key]; ok {
		if old.digest != c.ContentDigest || !bytes.Equal(old.plain, c.Plaintext) {
			t.Fatalf("chunk %d was cut differently the second time", number)
		}
		return
	}
	if int(number) != len(m.order[c.SourceID]) {
		t.Fatalf("chunk %d stored after %d chunks", number, len(m.order[c.SourceID]))
	}
	m.chunks[key] = storedChunk{c.ContentDigest, c.Plaintext}
	m.order[c.SourceID] = append(m.order[c.SourceID], key)
}

// check compares what is stored for a generation with what was written: the
// sealed chunks and then the tail hold a beginning of it, each record once.
func (m *sourceMachine) check(t *rapid.T, g *generation, complete bool) {
	var plain []byte
	sealed := uint64(0)
	for _, key := range m.order[g.id] {
		plain = append(plain, m.chunks[key].plain...)
	}
	decode := func(data []byte) []Record {
		var out []Record
		for line := range strings.Lines(string(data)) {
			var r Record
			if err := json.Unmarshal([]byte(line), &r); err != nil {
				t.Fatal(err)
			}
			out = append(out, r)
		}
		return out
	}
	got := decode(plain)
	if len(got) > 0 {
		sealed = got[len(got)-1].RecordSeq
	}
	if tail, ok := m.tails[g.id]; ok {
		for _, r := range decode(tail.Plaintext) {
			if r.RecordSeq > sealed {
				got = append(got, r)
			}
		}
	}
	at := 0
	for i, l := range g.lines {
		if l.dropped {
			continue
		}
		if at == len(got) {
			if complete {
				t.Fatalf("record %d of %d is in no chunk", i+1, len(g.lines))
			}
			return
		}
		r := got[at]
		at++
		var native struct {
			N    int
			Run  string
			Text string
		}
		var trace traceRef
		if json.Unmarshal(r.Native, &native) != nil || json.Unmarshal(r.Trace, &trace) != nil {
			t.Fatalf("record %d is stored as %s", i+1, r.Native)
		}
		if l.truncated > 0 {
			native.N, native.Text = l.n, l.text // the marker has neither
		}
		if r.RecordSeq != uint64(i+1) || native.N != l.n || native.Text != l.text || trace.AgentRunID != l.run || r.TruncatedBytes != l.truncated {
			t.Fatalf("place %d has record %d, number %d of run %s, %d bytes cut; want %d, %d, %s, %d", at, r.RecordSeq, native.N, trace.AgentRunID, r.TruncatedBytes, i+1, l.n, l.run, l.truncated)
		}
	}
	if at != len(got) {
		t.Fatalf("%d records are stored that were not written", len(got)-at)
	}
}

func (m *sourceMachine) loseCursor(t *rapid.T) {
	if err := os.Remove(m.cursors); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	m.current = ""
}

func (m *sourceMachine) rotate(t *rapid.T) {
	m.moved++
	if err := os.Rename(m.path, fmt.Sprintf("%s.%d", m.path, m.moved)); err != nil {
		t.Fatal(err)
	}
	m.write(t, "", true)
	m.gen, m.unwritten, m.finishing = &generation{}, "", nil
}

func (m *sourceMachine) savedOffset(t *rapid.T) int64 {
	if m.current == "" || m.current != m.gen.id {
		return 0
	}
	c, _, err := transcripts.NewFileCursorStore(m.cursors).Load(m.current)
	if err != nil {
		t.Fatal(err)
	}
	return c.Offset
}

func TestSourcesLoseNoRecord(t *testing.T) {
	longRun := setChecks(t, "60")
	root := t.TempDir()
	plans := 0
	rapid.Check(t, func(t *rapid.T) {
		plans++
		dir := filepath.Join(root, fmt.Sprint(plans))
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(dir)
		kind := rapid.SampledFrom([]string{"claude", "codex", "pi", "opencode"}).Draw(t, "harness")
		m := newSourceMachine(t, dir, kind)
		many := longRun && rapid.IntRange(0, 5).Draw(t, "a long stretch") == 0
		large := rapid.IntRange(0, 5).Draw(t, "a large record") == 0
		cuts := kind != "opencode" && rapid.Bool().Draw(t, "cut the file")
		uncut := cuts

		actions := map[string]func(*rapid.T){
			"append": func(t *rapid.T) { m.appendLines(t, rapid.IntRange(1, 4).Draw(t, "lines")) },
			"append many": func(t *rapid.T) {
				if !many {
					t.Skip("one at most")
				}
				many = false
				m.appendLines(t, rapid.SampledFrom([]int{1999, 2000, 2001}).Draw(t, "lines"))
			},
			"append large": func(t *rapid.T) {
				if !large {
					t.Skip("one at most")
				}
				large = false
				m.appendLarge(t)
			},
			"append half a line": m.appendHalf,
			"follow":             m.follow,
			"poll":               func(t *rapid.T) { m.poll(t, -1) },
			"stop during a poll": func(t *rapid.T) { m.poll(t, rapid.IntRange(0, 5).Draw(t, "after writes")) },
			"": func(t *rapid.T) {
				if m.gen.id != "" {
					m.check(t, m.gen, false)
				}
			},
		}
		if kind != "opencode" { // one export per session, no file to rotate
			actions["rotate"] = m.rotate
		}
		if cuts {
			actions["truncate"] = func(t *rapid.T) {
				if !uncut || m.savedOffset(t) == 0 {
					t.Skip("one at most")
				}
				uncut = false
				m.write(t, "", true)
				m.gen, m.unwritten, m.finishing = &generation{}, "", nil
				m.appendLines(t, rapid.IntRange(1, 4).Draw(t, "lines"))
			}
		} else {
			actions["lose the cursor"] = m.loseCursor
		}
		t.Repeat(actions)

		m.finish(t)
		m.follow(t)
		m.poll(t, -1)
		m.check(t, m.gen, true)
		// The other contents were stored up to where the reader got.
		for _, id := range slices.Sorted(maps.Keys(m.ids)) {
			m.check(t, m.ids[id], m.ids[id] == m.gen)
		}
		// With no cursor, everything is a duplicate of what is stored.
		if !cuts {
			before := len(m.chunks)
			m.loseCursor(t)
			m.poll(t, -1)
			if len(m.chunks) != before {
				t.Fatalf("reading again stored %d more chunks", len(m.chunks)-before)
			}
			m.check(t, m.gen, true)
		}
	})
}
