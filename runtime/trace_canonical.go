package runtime

import (
	"log/slog"

	"github.com/google/uuid"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/traceref"
)

// CanonicalID pairs a trace ID the runtime submitted with the ID the catalog
// kept for the same conversation or run (first wins, ADR-054 §2). It is the
// element of canonical_sessions and canonical_runs in the audit:flush
// response (kei-policy-catalog AuditFlushResponse).
type CanonicalID struct {
	Submitted string `json:"submitted"`
	Canonical string `json:"canonical"`
}

// CanonicalIDs is the canonical part of an audit:flush response. A catalog
// without trace_ref_v1 sends neither list.
type CanonicalIDs struct {
	Sessions []CanonicalID `json:"canonical_sessions,omitempty"`
	Runs     []CanonicalID `json:"canonical_runs,omitempty"`
}

func (c *CanonicalIDs) add(more CanonicalIDs) {
	c.Sessions = append(c.Sessions, more.Sessions...)
	c.Runs = append(c.Runs, more.Runs...)
}

// adopt makes the session map use the catalog's canonical IDs, so records
// stamped after this flush carry them (I6). Sessions go first, so a run is
// found under its session's canonical ID. A pair that breaks the §1 wire
// rule is skipped. A nil stamper, or one without a resolver, adopts nothing.
func (s *TraceStamper) adopt(ids CanonicalIDs) {
	if s == nil || s.sessions == nil || len(ids.Sessions)+len(ids.Runs) == 0 {
		return
	}
	for _, p := range ids.Sessions {
		if submitted, canonical, ok := parseCanonical(p); ok {
			s.sessions.AdoptSession(submitted, canonical)
		}
	}
	for _, p := range ids.Runs {
		if submitted, canonical, ok := parseCanonical(p); ok {
			s.sessions.AdoptRun(submitted, canonical)
		}
	}
}

func parseCanonical(p CanonicalID) (submitted, canonical uuid.UUID, ok bool) {
	sub, err := traceref.ParseID(p.Submitted)
	if err != nil {
		slog.Warn("audit collector ignored a canonical ID pair that breaks the wire rule", "field", "submitted")
		return submitted, canonical, false
	}
	can, err := traceref.ParseID(p.Canonical)
	if err != nil {
		slog.Warn("audit collector ignored a canonical ID pair that breaks the wire rule", "field", "canonical")
		return submitted, canonical, false
	}
	return sub, can, true
}
