package runtime

import (
	"bytes"
	"net/http"
	"testing"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/sessionid"
)

// TestOutcomeV1CatalogGetsOutcome: a catalog that advertises outcome_v1
// gets outcome, error_category, error_code and duration_ms on the audit
// flush, one row per docs/outcome-vocabulary.md mapping, and never any raw
// error text. It is checked with and without trace_ref_v1: the two features
// are independent.
func TestOutcomeV1CatalogGetsOutcome(t *testing.T) {
	for _, features := range [][]string{
		{FeatureOutcomeV1},
		{FeatureTraceRefV1, FeatureOutcomeV1, FeatureSubagentFieldsV1},
	} {
		catalog := &strictCatalog{features: features}
		runTraceCollector(t, catalog, features, sessionid.New())
		for i, status := range catalog.statuses {
			if status != http.StatusOK {
				t.Fatalf("%v: request %d got %d: %s", features, i, status, catalog.bodies[i])
			}
		}
		cases := []struct {
			name, key, value string
			want             wireOutcome
		}{
			{"harness deny", "harness_session_id", "sess-out-deny", wireOutcome{`"denied"`, `"policy"`, "", ""}},
			{"socket deny", "span_id", "span-sdk", wireOutcome{`"denied"`, `"policy"`, "", ""}},
			{"success", "harness_session_id", "sess-out-ok", wireOutcome{`"success"`, "", "", "12"}},
			{"non-zero exit", "harness_session_id", "sess-out-exit", wireOutcome{`"error"`, `"tool"`, `"execution_failed"`, "40"}},
			{"timeout", "harness_session_id", "sess-out-timeout", wireOutcome{`"error"`, `"timeout"`, `"timeout"`, "120000"}},
			{"cancel", "harness_session_id", "sess-out-cancel", wireOutcome{`"cancelled"`, "", `"cancelled"`, ""}},
			{"unknown error", "harness_session_id", "sess-out-unknown", wireOutcome{`"error"`, `"internal"`, `"unknown"`, ""}},
			{"no result: opencode post", "harness_session_id", "sess-out-open", wireOutcome{}},
			{"no completion: pre", "harness_session_id", "sess-claude-1", wireOutcome{}},
			{"no completion: socket allow", "span_id", "span-shared", wireOutcome{}},
		}
		for _, tc := range cases {
			rec := auditRecordByKey(t, catalog.audit, tc.key, tc.value)
			got := wireOutcome{string(rec["outcome"]), string(rec["error_category"]), string(rec["error_code"]), string(rec["duration_ms"])}
			if got != tc.want {
				t.Errorf("%v %s: got %+v, want %+v", features, tc.name, got, tc.want)
			}
		}
		for _, body := range catalog.bodies {
			if bytes.Contains(body, []byte("secret-raw-error")) || bytes.Contains(body, []byte("Exit code")) || bytes.Contains(body, []byte(`"result"`)) {
				t.Fatalf("a request carries raw error text or the spool result: %s", body)
			}
		}
	}
}
