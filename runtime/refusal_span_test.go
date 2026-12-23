package runtime

import (
	"encoding/json"
	"testing"

	"github.com/google/uuid"

	"github.com/HaikeiLabs/kei-connector-runtime/pkg/pdp"
)

// Only a refusal because the session is gone gets its own span. Every other
// decision keeps the caller's.
func TestWhichDecisionsKeepTheCallersSpan(t *testing.T) {
	l := &LocalPDP{Sessions: pdp.NewSessions()}
	for _, tc := range []struct {
		name string
		d    pdp.Decision
		keep bool
	}{
		{"session not found", pdp.Decision{ReasonCode: pdp.ReasonSessionNotFound}, false},
		{"session too old", pdp.Decision{ReasonCode: pdp.ReasonSessionRevalidationRequired}, false},
		{"allow", pdp.Decision{Allow: true, PolicyID: "pol-1"}, true},
		{"policy deny", pdp.Decision{ReasonCode: "no_matching_policy", PolicyID: "pol-2"}, true},
		{"no session named", pdp.Decision{ReasonCode: pdp.ReasonSessionRequired}, true},
		{"no bundle", pdp.Decision{ReasonCode: pdp.ReasonPolicyBundleMissing}, true},
		{"subject unlinked", pdp.Decision{ReasonCode: pdp.ReasonSubjectUnlinked}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var rec struct {
				SpanID string `json:"span_id"`
			}
			line := l.decisionEventJSON(socketAuthorizeRequest{Schema: authorizeRequestSchema, Tool: "web_search", SpanID: "span-of-the-call"}, "ks_1", tc.d, "")
			if err := json.Unmarshal(line, &rec); err != nil {
				t.Fatal(err)
			}
			if tc.keep && rec.SpanID != "span-of-the-call" {
				t.Errorf("span = %q, want the caller's", rec.SpanID)
			}
			if !tc.keep && (rec.SpanID == "span-of-the-call" || uuid.Validate(rec.SpanID) != nil) {
				t.Errorf("span = %q, want a new one", rec.SpanID)
			}
		})
	}
}
