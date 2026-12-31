package transcript

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// ChunkRecords against a small reference: a chunk ends at 2,000 records or
// where the session, run or source changes. All records are invented.

var propertyKey = []byte("an invented digest key for tests")

// setChecks keeps the pull request run short: the race detector makes the
// redactor many times slower. An explicit -rapid.checks wins, and reports true.
func setChecks(t *testing.T, checks string) bool {
	t.Helper()
	explicit := false
	flag.Visit(func(f *flag.Flag) { explicit = explicit || f.Name == "rapid.checks" })
	if explicit {
		return true
	}
	value := flag.Lookup("rapid.checks").Value
	before := value.String()
	if err := value.Set(checks); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = value.Set(before) })
	return false
}

// planned is a record and what must become of it.
type planned struct {
	seq                  uint64
	session, run, source string
	text, want           string // before and after redaction
	observed             *string
}

func (p planned) record(t *rapid.T) Record {
	native, err := json.Marshal(map[string]string{"text": p.text})
	if err != nil {
		t.Fatal(err)
	}
	return Record{
		V: 1, Trace: json.RawMessage(fmt.Sprintf(`{"trace_session_id":%q,"agent_run_id":%q}`, p.session, p.run)),
		SourceID: p.source, RecordSeq: p.seq, ObservedAt: p.observed,
		HarnessKind: "codex", Role: "agent", Kind: "message", Native: native,
	}
}

var plannedTexts = [][2]string{
	{"plain", "plain"},
	{"", ""},
	{"<a href=\"x\">&amp;</a>", "<a href=\"x\">&amp;</a>"},
	{"line one\nline two\u2028line three", "line one\nline two\u2028line three"},
	{"password=inventedvalue1", "password=[REDACTED:generic_secret]"},
	{"déjà vu 🙂", "déjà vu 🙂"},
}

// drawPlan draws stretches of records that share a session, run and source.
// Each stretch changes at most one of them. In a long run, one of them can
// reach the record limit; for pull requests an example test covers that limit.
func drawPlan(t *rapid.T, longRun bool) []planned {
	stretches := rapid.IntRange(1, 6).Draw(t, "stretches")
	long := -1
	if longRun {
		long = rapid.IntRange(0, 11).Draw(t, "long stretch")
	}
	names := map[string]int{"session": 1, "run": 1, "source": 1}
	observed := "2026-12-16T18:04:11.532Z"
	var plan []planned
	seq := uint64(0)
	for i := range stretches {
		if i > 0 {
			if change := rapid.SampledFrom([]string{"none", "session", "run", "source"}).Draw(t, "change"); change != "none" {
				names[change] = rapid.IntRange(1, 3).Draw(t, "to")
			}
		}
		count := rapid.IntRange(1, 4).Draw(t, "records")
		if i == long {
			count = rapid.SampledFrom([]int{1998, 1999, 2000, 2001, 3999, 4000, 4001}).Draw(t, "many records")
		}
		first := rapid.IntRange(0, len(plannedTexts)-1).Draw(t, "first text")
		gap := uint64(rapid.SampledFrom([]int{1, 1, 5}).Draw(t, "step"))
		for j := range count {
			seq += gap
			text := plannedTexts[(first+j)%len(plannedTexts)]
			p := planned{
				seq: seq, session: fmt.Sprint("session_", names["session"]), run: fmt.Sprint("run_", names["run"]),
				source: fmt.Sprint("source_", names["source"]), text: text[0], want: text[1],
			}
			if j%2 == 0 {
				p.observed = &observed
			}
			plan = append(plan, p)
		}
	}
	return plan
}

// chunkEnds is the reference: the index after the last record of each chunk.
func chunkEnds(plan []planned) []int {
	var ends []int
	start := 0
	for i := range plan {
		last := i == len(plan)-1
		if last || i+1-start == 2000 || plan[i+1].session != plan[i].session || plan[i+1].run != plan[i].run || plan[i+1].source != plan[i].source {
			ends = append(ends, i+1)
			start = i + 1
		}
	}
	return ends
}

func records(t *rapid.T, plan []planned) []Record {
	out := make([]Record, len(plan))
	for i, p := range plan {
		out[i] = p.record(t)
	}
	return out
}

func mustChunk(t *rapid.T, in []Record) []Chunk {
	chunks, err := ChunkRecords(in, propertyKey, "dk_1")
	if err != nil {
		t.Fatalf("chunking %d records: %v", len(in), err)
	}
	return chunks
}

// sameChunks compares everything that ends up in storage.
func sameChunks(t *rapid.T, what string, got, want []Chunk) {
	if len(got) != len(want) {
		t.Fatalf("%s: %d chunks, want %d", what, len(got), len(want))
	}
	for i := range got {
		g, w := got[i], want[i]
		if !bytes.Equal(g.Plaintext, w.Plaintext) || g.ContentDigest != w.ContentDigest || g.Tail != w.Tail ||
			g.FirstRecordSeq != w.FirstRecordSeq || g.LastRecordSeq != w.LastRecordSeq ||
			g.TraceSessionID != w.TraceSessionID || g.AgentRunID != w.AgentRunID || g.SourceID != w.SourceID {
			t.Fatalf("%s: chunk %d differs", what, i)
		}
	}
}

func checkChunk(t *rapid.T, i int, c Chunk, want []planned) {
	lines := strings.SplitAfter(string(c.Plaintext), "\n")
	if lines[len(lines)-1] != "" {
		t.Fatalf("chunk %d does not end with a newline", i)
	}
	lines = lines[:len(lines)-1]
	if len(lines) != len(want) || len(c.Records) != len(want) {
		t.Fatalf("chunk %d has %d lines and %d records, want %d", i, len(lines), len(c.Records), len(want))
	}
	for j, line := range lines {
		var got struct {
			Trace struct {
				Session string `json:"trace_session_id"`
				Run     string `json:"agent_run_id"`
			} `json:"trace"`
			Source   string                `json:"source_id"`
			Seq      uint64                `json:"record_seq"`
			Observed *string               `json:"observed_at"`
			Native   struct{ Text string } `json:"native"`
		}
		if err := json.Unmarshal([]byte(line), &got); err != nil {
			t.Fatalf("chunk %d line %d: %v", i, j, err)
		}
		w := want[j]
		if got.Seq != w.seq || got.Native.Text != w.want || got.Source != w.source || got.Trace.Session != w.session || got.Trace.Run != w.run {
			t.Fatalf("chunk %d line %d is %s, want %+v", i, j, line, w)
		}
		if (got.Observed == nil) != (w.observed == nil) || got.Observed != nil && *got.Observed != *w.observed {
			t.Fatalf("chunk %d line %d: the time of the record changed", i, j)
		}
		if c.Records[j].RecordSeq != w.seq {
			t.Fatalf("chunk %d: record %d is %d, want %d", i, j, c.Records[j].RecordSeq, w.seq)
		}
	}
	first, last := want[0], want[len(want)-1]
	if c.FirstRecordSeq != first.seq || c.LastRecordSeq != last.seq || c.TraceSessionID != first.session || c.AgentRunID != first.run || c.SourceID != first.source {
		t.Fatalf("chunk %d is labelled %d-%d %s %s %s", i, c.FirstRecordSeq, c.LastRecordSeq, c.TraceSessionID, c.AgentRunID, c.SourceID)
	}
	mac := hmac.New(sha256.New, propertyKey)
	mac.Write(c.Plaintext)
	if c.ContentDigest != "hmac-sha256:dk_1:"+hex.EncodeToString(mac.Sum(nil)) {
		t.Fatalf("chunk %d has digest %s", i, c.ContentDigest)
	}
}

func TestEveryRecordIsInOneChunk(t *testing.T) {
	longRun := setChecks(t, "100")
	rapid.Check(t, func(t *rapid.T) {
		plan := drawPlan(t, longRun)
		in := records(t, plan)
		chunks := mustChunk(t, in)

		ends := chunkEnds(plan)
		if len(chunks) != len(ends) {
			t.Fatalf("%d chunks, want %d", len(chunks), len(ends))
		}
		start := 0
		for i, end := range ends {
			checkChunk(t, i, chunks[i], plan[start:end])
			if tail := i == len(ends)-1 && end-start < 2000; chunks[i].Tail != tail {
				t.Fatalf("chunk %d of %d with %d records: tail %v, want %v", i, len(ends), end-start, chunks[i].Tail, tail)
			}
			start = end
		}
		sameChunks(t, "the same records again", mustChunk(t, in), chunks)
	})
}

// A reader sees a growing source. What it sealed early must be what it would
// seal later, or a second read would not match the first.
func TestSealedChunksDoNotDependOnLaterRecords(t *testing.T) {
	longRun := setChecks(t, "100")
	rapid.Check(t, func(t *rapid.T) {
		plan := drawPlan(t, longRun)
		in := records(t, plan)
		all := mustChunk(t, in)

		seen := len(plan)
		if rapid.Bool().Draw(t, "stop near a chunk end") {
			seen = rapid.SampledFrom(chunkEnds(plan)).Draw(t, "end") + rapid.IntRange(-1, 1).Draw(t, "off by")
			seen = min(max(seen, 1), len(plan))
		} else {
			seen = rapid.IntRange(1, len(plan)).Draw(t, "records seen")
		}
		early := mustChunk(t, in[:seen])
		sealed, used := 0, 0
		for _, c := range early {
			if !c.Tail {
				sealed++
				used += len(c.Records)
			}
		}
		if sealed > len(all) {
			t.Fatalf("%d chunks sealed early, %d in all", sealed, len(all))
		}
		sameChunks(t, "sealed early", early[:sealed], all[:sealed])
		sameChunks(t, "the rest", mustChunk(t, in[used:]), all[sealed:])
	})
}

// The bound is checked before encoding, so it must never be too low.
func TestRecordBoundCoversTheEncodedRecord(t *testing.T) {
	setChecks(t, "300")
	piece := rapid.SampledFrom([]string{"x", "<", ">", "&", "\"", "\\", "\n", "\x00", "\x7f", "\u2028", "\u2029", "é", "🙂", "\xff"})
	field := rapid.Custom(func(t *rapid.T) string {
		return strings.Repeat(piece.Draw(t, "piece"), rapid.IntRange(0, 40).Draw(t, "times")) + piece.Draw(t, "end")
	})
	rapid.Check(t, func(t *rapid.T) {
		p := planned{seq: rapid.Uint64Min(1).Draw(t, "seq"), session: "session_1", run: "run_1", source: field.Draw(t, "source"), text: field.Draw(t, "text")}
		observed := field.Draw(t, "observed")
		p.observed = &observed
		r := p.record(t)
		// Characters that the encoder escapes, but that are raw in the input.
		r.Native = json.RawMessage(`{"text":"` + strings.Repeat(rapid.SampledFrom([]string{"<", "&", "\u2028", "\u2029", "é", "x"}).Draw(t, "raw"), rapid.IntRange(0, 400).Draw(t, "raw times")) + `"}`)
		r.HarnessKind, r.Role, r.Kind = field.Draw(t, "harness"), field.Draw(t, "role"), field.Draw(t, "kind")
		r.ToolName, r.ToolUseID = field.Draw(t, "tool"), field.Draw(t, "tool use")
		r.TruncatedBytes = rapid.Int64Min(0).Draw(t, "truncated")
		encoded, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		if bound := recordInputBound(r); len(encoded)+1 > bound {
			t.Fatalf("%d bytes with a bound of %d", len(encoded)+1, bound)
		}
	})
}

func TestChunkLimitsHoldAtTheEdge(t *testing.T) {
	longRun := setChecks(t, "1")
	chunk := func(in []Record) ([]Chunk, error) { return ChunkRecords(in, propertyKey, "dk_1") }

	t.Run("record", func(t *testing.T) {
		padded := record(1, "run_1", nil, 0)
		room := MaxRecordInputBytes - recordInputBound(padded)
		for over := range 2 {
			chunks, err := chunk([]Record{record(1, "run_1", nil, 1), record(2, "run_1", nil, room+over)})
			if over == 0 && (err != nil || len(chunks) != 1 || len(chunks[0].Records) != 2) {
				t.Errorf("a record at the limit: %d chunks, %v", len(chunks), err)
			}
			if over == 1 && (err == nil || chunks != nil) {
				t.Errorf("a record over the limit: %d chunks, %v", len(chunks), err)
			}
		}
	})

	t.Run("records in a batch", func(t *testing.T) {
		if !longRun {
			t.Skip("only in the nightly run, with -rapid.checks")
		}
		in := make([]Record, 15_001)
		for i := range in {
			in[i] = record(uint64(i+1), "run_1", nil, 1)
		}
		chunks, err := chunk(in[:15_000])
		if err != nil || len(chunks) != 8 || !chunks[7].Tail || len(chunks[7].Records) != 1000 {
			t.Errorf("a batch at the limit: %d chunks, %v", len(chunks), err)
		}
		if chunks, err := chunk(in); err == nil || chunks != nil {
			t.Errorf("a batch over the limit: %d chunks, %v", len(chunks), err)
		}
	})

	t.Run("bytes in a batch", func(t *testing.T) {
		if !longRun {
			t.Skip("only in the nightly run, with -rapid.checks")
		}
		const limit = 4 << 20
		var in []Record
		size := 0
		for i := range 8 {
			r := record(uint64(i+1), "run_1", nil, 500_000)
			line, err := json.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			in, size = append(in, r), size+len(line)+1
		}
		last := record(9, "run_1", nil, 0)
		line, err := json.Marshal(last)
		if err != nil {
			t.Fatal(err)
		}
		room := limit - size - len(line) - 1
		for _, over := range []int{-1, 0, 1} {
			chunks, err := chunk(append(in[:8:8], record(9, "run_1", nil, room+over)))
			if over > 0 {
				if err == nil || chunks != nil {
					t.Errorf("a batch over the limit: %d chunks, %v", len(chunks), err)
				}
				continue
			}
			if err != nil || len(chunks) != 1 || len(chunks[0].Records) != 9 || len(chunks[0].Plaintext) != limit+over {
				t.Errorf("a batch of %d bytes: %d chunks, %v", limit+over, len(chunks), err)
			} else if chunks[0].Tail != (over < 0) {
				t.Errorf("a chunk of %d bytes: tail %v", limit+over, chunks[0].Tail)
			}
		}
	})
}
