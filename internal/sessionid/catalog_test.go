package sessionid

import (
	"testing"

	"github.com/google/uuid"
)

// sessionName is a session as the control plane knows it.
type sessionName struct{ kind, id string }

// testCatalog answers records the way the control plane does: the first trace
// session of a conversation wins, a harness session outranks an SDK session,
// and a trace session belongs to one harness session.
type testCatalog struct {
	owns     map[sessionName]uuid.UUID
	ownedBy  map[uuid.UUID]sessionName
	aliases  map[uuid.UUID]uuid.UUID
	released map[sessionName]uuid.UUID // SDK sessions that live in a harness session's trace
	// shared has the harness sessions that sent another one's trace session.
	shared []sessionName
}

func newTestCatalog() *testCatalog {
	return &testCatalog{
		owns: map[sessionName]uuid.UUID{}, ownedBy: map[uuid.UUID]sessionName{},
		aliases: map[uuid.UUID]uuid.UUID{}, released: map[sessionName]uuid.UUID{},
	}
}

// harnessOwns reports whether a harness session owns id.
func (c *testCatalog) harnessOwns(id uuid.UUID) bool {
	owner, ok := c.ownedBy[id]
	return ok && owner.kind != kindCustom
}

// record takes one record that was sent with sent, and returns the trace
// session the control plane keeps for it.
func (c *testCatalog) record(req Request, sent uuid.UUID) uuid.UUID {
	if req.HarnessSessionID != "" {
		return c.harness(sessionName{req.HarnessKind, req.HarnessSessionID}, sent)
	}
	return c.sdk(sessionName{kindCustom, KSRef(req.KSToken)}, sent)
}

func (c *testCatalog) harness(name sessionName, sent uuid.UUID) uuid.UUID {
	own, known := c.owns[name]
	if !known {
		if c.harnessOwns(sent) {
			c.shared = append(c.shared, name)
			return sent
		}
		if sdk, ok := c.ownedBy[sent]; ok {
			delete(c.owns, sdk)
			c.released[sdk] = sent
		}
		c.owns[name], c.ownedBy[sent] = sent, name
		delete(c.aliases, sent)
		return sent
	}
	if own != sent {
		if c.harnessOwns(sent) {
			c.shared = append(c.shared, name)
			return sent // not answered: the ID is another session's
		}
		c.aliases[sent] = own
	}
	return own
}

func (c *testCatalog) sdk(name sessionName, sent uuid.UUID) uuid.UUID {
	id := c.resolve(sent)
	if at, ok := c.released[name]; ok {
		id = c.resolve(at)
	} else if _, taken := c.ownedBy[id]; taken && c.ownedBy[id] != name {
		c.released[name] = id
	} else if own, ok := c.owns[name]; ok {
		id = c.resolve(own)
	} else {
		c.owns[name], c.ownedBy[id] = id, name
	}
	if id != sent && !c.harnessOwns(sent) {
		c.aliases[sent] = id
	}
	return id
}

func (c *testCatalog) resolve(id uuid.UUID) uuid.UUID {
	if to, ok := c.aliases[id]; ok && !c.harnessOwns(id) {
		return to
	}
	return id
}

// answer gives the runtime the answer to a record, as the collector does.
func answer(r *Resolver, req Request, sent, kept uuid.UUID) {
	if req.HarnessSessionID != "" {
		r.AdoptSession(sent, kept)
	} else {
		r.AdoptSDKSession(sent, kept)
	}
}

// send resolves req, sends it and returns what it was sent with.
func (c *testCatalog) send(t *testing.T, r *Resolver, req Request) uuid.UUID {
	t.Helper()
	sent := mustResolve(t, r, req).TraceSessionID
	answer(r, req, sent, c.record(req, sent))
	return sent
}

func (c *testCatalog) wantApart(t *testing.T) {
	t.Helper()
	if len(c.shared) > 0 {
		t.Errorf("harness sessions %v were sent with a trace session that another harness session owns", c.shared)
	}
}
