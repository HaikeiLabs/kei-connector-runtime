package policybundle

import (
	"errors"
	"log/slog"
	"os"
)

// savedAgent is the installation's default agent (and full assigned set) kept
// next to the policy state so that a start without the control plane can seed
// an identity that policy decisions accept. It is bound to one bundle audience
// and honoured only together with the bundle it belongs to.
type savedAgent struct {
	Audience       Audience `json:"audience"`
	DefaultAgentID string   `json:"default_agent_id"`
	AgentIDs       []string `json:"agent_ids,omitempty"`
}

// SaveDefaultAgent persists the installation's default agent next to the
// policy state, bound to aud. It is written to its own file, not to the
// policy state file, so an older runtime that does not know the file still
// reads the policy state (which is decoded strictly).
func (s *Store) SaveDefaultAgent(aud Audience, defaultAgentID string, agentIDs []string) error {
	return s.withLock(func() error {
		return writeAtomic(s.agentPath, savedAgent{Audience: aud, DefaultAgentID: defaultAgentID, AgentIDs: agentIDs})
	})
}

// ClearSavedAgent removes the saved default agent, so no later start seeds it.
// Removing an absent file is not an error. Callers clear whenever the control
// plane reports that the installation has no default agent (or a revocation),
// so the saved file never outlives what the control plane last said.
func (s *Store) ClearSavedAgent() error {
	return s.withLock(func() error {
		if err := os.Remove(s.agentPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	})
}

// SavedAgentForBundle returns the default agent (and assigned set) persisted
// for aud. ok is false when nothing is saved, the saved record belongs to a
// different audience, the default agent id is empty, or the file cannot be
// read or parsed. In every false case the caller must leave the request
// denied until the control plane resolves the identity again.
func (s *Store) SavedAgentForBundle(aud Audience) (defaultAgentID string, agentIDs []string, ok bool) {
	_ = s.withLock(func() error {
		var rec savedAgent
		if err := readSecureFile(s.agentPath, &rec); err != nil {
			// A missing file (an older runtime, or no whoami yet) and an
			// unreadable or corrupt file alike leave the agent unavailable.
			if !errors.Is(err, os.ErrNotExist) {
				slog.Warn("saved default agent unreadable; the seeded identity stays agentless", "error", err)
			}
			return nil
		}
		if rec.DefaultAgentID == "" || rec.Audience != aud {
			return nil
		}
		defaultAgentID = rec.DefaultAgentID
		agentIDs = append([]string(nil), rec.AgentIDs...)
		ok = true
		return nil
	})
	return defaultAgentID, agentIDs, ok
}
