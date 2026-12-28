package sessionid

import (
	"bytes"
	"encoding/json"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"pgregory.net/rapid"
)

// modelSession and modelMap are a small second version of the rules in
// Resolver, written from the documentation: which sessions are known, which
// may still be taken over, and what a file keeps of them.
type modelSession struct {
	id     uuid.UUID
	source string
	name   sessionName // the harness session the file names
	keyed  bool        // a harness session uses it
	mark   bool        // it may be taken over
	stale  bool        // it may not, but the file could still say so
	last   time.Time
}

type modelMap struct {
	byID    map[uuid.UUID]*modelSession
	tokens  map[string]uuid.UUID
	harness map[sessionName]uuid.UUID
}

func newModelMap() *modelMap {
	return &modelMap{byID: map[uuid.UUID]*modelSession{}, tokens: map[string]uuid.UUID{}, harness: map[sessionName]uuid.UUID{}}
}

func (m *modelMap) live(id uuid.UUID, now time.Time) *modelSession {
	if s := m.byID[id]; s != nil && now.Sub(s.last) <= day {
		return s
	}
	return nil
}

// saved is what a new process knows after m was saved at now.
func (m *modelMap) saved(now time.Time) *modelMap {
	f := newModelMap()
	for id, s := range m.byID {
		if m.live(id, now) == nil {
			delete(m.byID, id)
		} else if s.source != SourcePIDFallback {
			c := *s
			c.keyed = c.source == SourceHarness
			f.byID[id] = &c
			// After an expiry a harness session can have two entries, both its
			// own. The one used last counts.
			if c.keyed && (f.byID[f.harness[c.name]] == nil || c.last.After(f.byID[f.harness[c.name]].last)) {
				f.harness[c.name] = id
			}
		}
	}
	maps.DeleteFunc(m.tokens, func(_ string, id uuid.UUID) bool { return m.byID[id] == nil })
	maps.DeleteFunc(m.harness, func(_ sessionName, id uuid.UUID) bool { return m.byID[id] == nil })
	named := map[uuid.UUID]int{}
	for tok, id := range m.tokens {
		if f.byID[id] != nil {
			f.tokens[tok] = id
			named[id]++
		}
	}
	for id, s := range f.byID {
		s.mark = s.mark && named[id] == 1 // only a token leads to a takeover
		s.stale = false
	}
	return f
}

func (m *modelMap) clone() *modelMap {
	c := &modelMap{byID: map[uuid.UUID]*modelSession{}, tokens: maps.Clone(m.tokens), harness: maps.Clone(m.harness)}
	for id, s := range m.byID {
		v := *s
		c.byID[id] = &v
	}
	return c
}

// adopt is an answer: from is to. The file must not offer either ID when the
// answer takes effect.
func (d *modelDir) adopt(from, to uuid.UUID, sdk bool) {
	m := d.mem
	s := m.byID[from]
	if s == nil || from == to {
		return
	}
	named := []*modelSession{s}
	if into := m.byID[to]; into != nil {
		named = append(named, into)
	}
	if slices.ContainsFunc(named, func(s *modelSession) bool { return s.mark || s.stale }) {
		for _, s := range named {
			s.stale, s.mark = s.mark || s.stale, false
		}
		d.saveModel()
		if d.readOnly {
			return
		}
		for _, s := range named {
			s.stale = false
		}
	}
	if sdk && s.keyed || m.byID[from] == nil {
		return
	}
	delete(m.byID, from)
	into := m.byID[to]
	if into == nil {
		into = s
		into.id = to
		m.byID[to] = into
	} else {
		into.keyed = into.keyed || s.keyed
		if s.last.After(into.last) {
			into.last = s.last
		}
		if s.source == SourceHarness && into.source != SourceHarness {
			into.source, into.name = s.source, s.name
		}
	}
	into.mark = false
	for k, id := range m.tokens {
		if id == from {
			m.tokens[k] = to
		}
	}
	for k, id := range m.harness {
		if id == from {
			m.harness[k] = to
		}
	}
}

// modelDir is one state directory in the model, beside the real one.
type modelDir struct {
	*stateDir
	mem, disk *modelMap
}

func (d *modelDir) saveModel() {
	s := d.mem.saved(d.clk.now())
	if !d.readOnly {
		d.disk = s
	}
}

func (d *modelDir) restart() {
	d.start()
	d.mem = newModelMap()
	if d.disk != nil {
		// Loading drops what has expired since the file was written.
		d.mem = d.disk.clone().saved(d.clk.now())
	}
}

// want returns the session that req must get. nil means a new ID.
func (d *modelDir) want(req Request) *modelSession {
	m, now := d.mem, d.clk.now()
	tok := m.live(m.tokens[req.KSToken], now)
	if req.HarnessSessionID == "" {
		return tok
	}
	if s := m.live(m.harness[sessionName{req.HarnessKind, req.HarnessSessionID}], now); s != nil {
		return s
	}
	if req.PIDFallback || tok == nil || tok.keyed || !tok.mark {
		return nil
	}
	if tok.mark = false; d.readOnly {
		tok.stale, tok.last = true, now
		d.saveModel()
		return nil
	}
	// The file has the takeover before anyone uses it.
	tok.source, tok.keyed, tok.last = SourceHarness, true, now
	tok.name = sessionName{req.HarnessKind, req.HarnessSessionID}
	d.saveModel()
	return tok
}

func (d *modelDir) resolved(req Request, s *modelSession, id uuid.UUID) {
	m, now := d.mem, d.clk.now()
	name := sessionName{req.HarnessKind, req.HarnessSessionID}
	isNew := s == nil
	if isNew {
		s = &modelSession{id: id}
		m.byID[id] = s
	}
	tok := m.live(m.tokens[req.KSToken], now)
	s.last = now
	if name.id == "" {
		if isNew {
			s.source, s.mark = SourceKS, true
			m.tokens[req.KSToken] = id
		}
		return
	}
	if isNew || !s.keyed {
		s.source, s.name, s.keyed = SourceHarness, name, true
		if req.PIDFallback {
			s.source = SourcePIDFallback
		}
	}
	m.harness[name] = id
	if req.KSToken != "" && (tok == nil || !tok.keyed) {
		m.tokens[req.KSToken] = id
	}
}

type pendingAnswer struct {
	dir        *modelDir
	req        Request
	sent, kept uuid.UUID
}

// TestSessionMapFollowsTheModel runs random plans: SDK sessions, harness
// sessions and sessions known by their process ID, with two tokens and two
// state directories, answers that come late, twice or never, and everything
// that can happen to a process and to its file. Every ID must be the one the
// model expects, and no harness session may be sent with the trace session of
// another one.
func TestSessionMapFollowsTheModel(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		c, clk := newTestCatalog(), newClock()
		var dirs []*modelDir
		for range 2 {
			dirs = append(dirs, &modelDir{stateDir: newStateDir(clk), mem: newModelMap()})
		}
		tokens := []string{sharedToken, "ks_other"}
		seen := map[uuid.UUID]bool{}
		runs := map[uuid.UUID]sessionName{} // the harness session of a root run
		harnessIDs := map[uuid.UUID]bool{}
		var pending []pendingAnswer
		pick := func(rt *rapid.T) *modelDir { return dirs[rapid.IntRange(0, 1).Draw(rt, "directory")] }

		tick := func() { clk.set(clk.now().Add(time.Millisecond)) } // no two uses at one time

		send := func(rt *rapid.T, req Request) {
			d := pick(rt)
			tick()
			want := d.want(req)
			got, err := d.r.Resolve(req)
			if err != nil {
				rt.Fatal(err)
			}
			id := got.TraceSessionID
			switch {
			case want != nil && want.id != id:
				rt.Fatalf("%+v got %s, want the known session %s", req, id, want.id)
			case want == nil && seen[id]:
				rt.Fatalf("%+v got %s, which was used before; want a new ID", req, id)
			}
			seen[id] = true
			d.resolved(req, want, id)
			run, err := d.r.RunID(id, RootRun)
			if err != nil {
				rt.Fatal(err)
			}
			if req.HarnessSessionID != "" {
				name := sessionName{req.HarnessKind, req.HarnessSessionID}
				if other, ok := runs[run]; ok && other != name {
					rt.Fatalf("%v and %v have the root run %s", other, name, run)
				}
				runs[run] = name
				harnessIDs[id] = true
				if rapid.Bool().Draw(rt, "subagent") {
					if sub, err := d.r.RunID(id, "subagent-1"); err != nil || sub == run {
						rt.Fatalf("subagent run %s, %v", sub, err)
					}
				}
			}
			pending = append(pending, pendingAnswer{d, req, id, c.record(req, id)})
		}
		deliver := func(rt *rapid.T, keep bool) {
			if len(pending) == 0 {
				rt.Skip("no answer")
			}
			i := rapid.IntRange(0, len(pending)-1).Draw(rt, "answer")
			a := pending[i]
			if !keep {
				pending = append(pending[:i:i], pending[i+1:]...)
			}
			answer(a.dir.r, a.req, a.sent, a.kept)
			a.dir.adopt(a.sent, a.kept, a.req.HarnessSessionID == "")
		}
		harness := func(id string, pid bool) func(*rapid.T) {
			return func(rt *rapid.T) {
				req := Request{HarnessKind: "claude", HarnessSessionID: id, PIDFallback: pid}
				if rapid.IntRange(0, 5).Draw(rt, "has a token") > 0 {
					req.KSToken = rapid.SampledFrom(tokens).Draw(rt, "token")
				}
				send(rt, req)
			}
		}
		sdk := func(rt *rapid.T) { send(rt, Request{KSToken: rapid.SampledFrom(tokens).Draw(rt, "token")}) }

		rt.Repeat(map[string]func(*rapid.T){
			"SDK": sdk, "SDK again": sdk,
			"harness A": harness("a", false), "harness B": harness("b", false), "harness C": harness("c", false),
			"process ID":     harness("4242", true),
			"answer":         func(rt *rapid.T) { deliver(rt, false) },
			"another answer": func(rt *rapid.T) { deliver(rt, false) },
			"answer twice":   func(rt *rapid.T) { deliver(rt, true) },
			"spawned harness": func(rt *rapid.T) {
				// It names the parent's trace session, so it resolves no key.
				d := pick(rt)
				for _, id := range slices.SortedFunc(maps.Keys(d.mem.byID), func(a, b uuid.UUID) int { return bytes.Compare(a[:], b[:]) }) {
					tick()
					if d.mem.live(id, clk.now()) != nil {
						if _, err := d.r.SpawnedRunID(id, "spawned:x"); err != nil {
							rt.Fatal(err)
						}
						d.mem.byID[id].last = clk.now()
					}
				}
			},
			"save":          func(rt *rapid.T) { d := pick(rt); d.save(); d.saveModel() },
			"crash":         func(rt *rapid.T) { pick(rt).restart() },
			"clean restart": func(rt *rapid.T) { d := pick(rt); d.save(); d.saveModel(); d.restart() },
			"file lost":     func(rt *rapid.T) { d := pick(rt); d.file, d.disk = nil, nil },
			"file damaged": func(rt *rapid.T) {
				d := pick(rt)
				if len(d.file) > 0 {
					d.file = d.file[:rapid.IntRange(0, len(d.file)-1).Draw(rt, "cut")]
				}
				d.disk = nil
			},
			"read-only or not": func(rt *rapid.T) { d := pick(rt); d.readOnly = !d.readOnly },
			"older runtime": func(rt *rapid.T) {
				d := pick(rt)
				if d.disk == nil {
					rt.Skip("no file")
				}
				d.file = throughOldRuntime(t, d.file)
				for _, s := range d.disk.byID {
					s.mark = false
				}
			},
			"time passes": func(rt *rapid.T) {
				clk.set(clk.now().Add(rapid.SampledFrom([]time.Duration{time.Minute, day / 2, day, day + 1}).Draw(rt, "time")))
			},
			"": func(rt *rapid.T) {
				if len(c.shared) > 0 {
					rt.Fatalf("harness sessions %v were sent with another one's trace session", c.shared)
				}
				for _, d := range dirs {
					if d.disk == nil {
						continue
					}
					var m fileMap
					if err := json.Unmarshal(d.file, &m); err != nil {
						rt.Fatal(err)
					}
					for _, s := range m.Sessions {
						if s.MintedHere && harnessIDs[s.TraceSessionID] {
							rt.Fatalf("the file offers %s, which a harness session has", s.TraceSessionID)
						}
					}
				}
			},
		})
	})
}
