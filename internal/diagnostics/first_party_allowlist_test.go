package diagnostics

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/otlp/logs/v1"

	"github.com/HaikeiLabs/kei-connector-runtime/docs/contracts"
)

// captureFirstPartyBodies returns an exporter plus a reader for the raw OTLP/JSON
// request bodies it attempted to send.
func captureFirstPartyBodies(t *testing.T) (*FirstPartyExporter, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var bodies []string
	e := testFirstParty(func(r *http.Request) (*http.Response, error) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, string(body))
		mu.Unlock()
		return response(200), nil
	})
	return e, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return bodies
	}
}

// decodeFirstPartyBatch parses one captured OTLP/JSON request body.
func decodeFirstPartyBatch(t *testing.T, raw string) struct {
	ResourceLogs []struct {
		Resource struct {
			Attributes []struct {
				Key string `json:"key"`
			} `json:"attributes"`
		} `json:"resource"`
		ScopeLogs []struct {
			Scope struct {
				Name string `json:"name"`
			} `json:"scope"`
			LogRecords []struct {
				Body struct {
					StringValue string `json:"stringValue"`
				} `json:"body"`
				SeverityText string `json:"severityText"`
				Attributes   []struct {
					Key   string `json:"key"`
					Value struct {
						StringValue string `json:"stringValue"`
						IntValue    string `json:"intValue"`
					} `json:"value"`
				} `json:"attributes"`
			} `json:"logRecords"`
		} `json:"scopeLogs"`
	} `json:"resourceLogs"`
} {
	t.Helper()
	var wire struct {
		ResourceLogs []struct {
			Resource struct {
				Attributes []struct {
					Key string `json:"key"`
				} `json:"attributes"`
			} `json:"resource"`
			ScopeLogs []struct {
				Scope struct {
					Name string `json:"name"`
				} `json:"scope"`
				LogRecords []struct {
					Body struct {
						StringValue string `json:"stringValue"`
					} `json:"body"`
					SeverityText string `json:"severityText"`
					Attributes   []struct {
						Key   string `json:"key"`
						Value struct {
							StringValue string `json:"stringValue"`
							IntValue    string `json:"intValue"`
						} `json:"value"`
					} `json:"attributes"`
				} `json:"logRecords"`
			} `json:"scopeLogs"`
		} `json:"resourceLogs"`
	}
	if err := json.Unmarshal([]byte(raw), &wire); err != nil {
		t.Fatalf("wire body does not parse: %v", err)
	}
	return wire
}

func readAllowlist(t *testing.T) (resource, record, events map[string]bool) {
	t.Helper()
	var allowlist struct {
		ResourceAttributeKeys []string `json:"resource_attribute_keys"`
		RecordAttributeKeys   []string `json:"record_attribute_keys"`
		EventNames            []string `json:"event_names"`
	}
	if err := json.Unmarshal(contracts.DiagnosticsAllowlist, &allowlist); err != nil {
		t.Fatalf("embedded diagnostics allowlist does not parse: %v", err)
	}
	set := func(keys []string) map[string]bool {
		out := map[string]bool{}
		for _, key := range keys {
			if out[key] {
				t.Errorf("allowlist lists %q more than once", key)
			}
			out[key] = true
		}
		return out
	}
	return set(allowlist.ResourceAttributeKeys), set(allowlist.RecordAttributeKeys), set(allowlist.EventNames)
}

// TestFirstPartyEmittedKeysAreAllowlisted pins the embedded allowlist to the
// exact set of resource and record attribute keys and event names the exporter
// emits today: nothing emitted may be missing from the allowlist, and the
// allowlist may not list anything the exporter never sends.
func TestFirstPartyEmittedKeysAreAllowlisted(t *testing.T) {
	resourceAllowed, recordAllowed, eventsAllowed := readAllowlist(t)
	e, bodies := captureFirstPartyBodies(t)
	events := []ToolOutcome{
		{Harness: HarnessClaudeCode, ToolName: "shell", Outcome: OutcomeSuccess},
		{Harness: HarnessClaudeCode, ToolName: "shell", Outcome: OutcomeError, ErrorCode: ErrorExecutionFailed},
		{Harness: HarnessCodex, ToolName: "shell", Outcome: OutcomeSuccess},
		{Harness: HarnessOpenCode, ToolName: "shell", Outcome: OutcomeUnknown},
		{Harness: HarnessPi, ToolName: "shell", Outcome: OutcomeSuccess},
		{Harness: HarnessPi, ToolName: "shell", Outcome: OutcomeError, ErrorCode: ErrorExecutionFailed},
		{Harness: HarnessPi, ToolName: "shell", Outcome: OutcomeUnknown},
	}
	for _, event := range events {
		if !e.RecordToolOutcomeLog(event, TraceRef{}) {
			t.Fatalf("valid event was not queued: %+v", event)
		}
		e.sendBatch(context.Background(), <-e.queue)
	}
	// One traced record exercises the trace attribute keys so the exact-set
	// property covers them: the daemon emits them only for sessions the
	// resolver already knows.
	traced := events[0]
	if !e.RecordToolOutcomeLog(traced, TraceRef{
		SessionID:        "0195ff2e-7a1b-7cc2-9c34-6f2a1d4e8b90",
		AgentRunID:       "0195ff2e-7a1b-7cc2-9c34-6f2a1d4e8b91",
		ParentAgentRunID: "0195ff2e-7a1b-7cc2-9c34-6f2a1d4e8b92",
	}) {
		t.Fatal("traced event was not queued")
	}
	e.sendBatch(context.Background(), <-e.queue)
	// One decision and one check-error per harness exercise the policy event
	// names and keys so the exact-set property covers them.
	for _, harness := range []Harness{HarnessClaudeCode, HarnessCodex, HarnessOpenCode, HarnessPi} {
		if !e.RecordDecisionLog(FirstPartyDecision{Harness: harness, ToolName: "shell", Decision: "deny", ReasonCode: "policy_deny", DenySource: "policy", SyntaxCode: "command_substitution"}) {
			t.Fatalf("decision was not queued for %s", harness)
		}
		e.sendBatch(context.Background(), <-e.queue)
		if !e.RecordPolicyCheckErrorLog(harness, "shell") {
			t.Fatalf("check error was not queued for %s", harness)
		}
		e.sendBatch(context.Background(), <-e.queue)
	}
	// Lifecycle events exercise their names and the transcript count key so
	// the exact-set property covers them.
	if !e.RecordHeartbeatFailedLog() {
		t.Fatal("heartbeat_failed was not queued")
	}
	e.sendBatch(context.Background(), <-e.queue)
	if !e.RecordBundleStaleLog() {
		t.Fatal("bundle_stale was not queued")
	}
	e.sendBatch(context.Background(), <-e.queue)
	if !e.RecordTranscriptCaptureDropsLog(2) {
		t.Fatal("transcript_capture_drops was not queued")
	}
	e.sendBatch(context.Background(), <-e.queue)
	sent := bodies()
	if len(sent) != len(events)+1+8+3 {
		t.Fatalf("sent %d batches for %d events", len(sent), len(events)+1+8+3)
	}
	emittedResource := map[string]bool{}
	emittedRecord := map[string]bool{}
	emittedEvents := map[string]bool{}
	for _, raw := range sent {
		var wire struct {
			ResourceLogs []struct {
				Resource struct {
					Attributes []struct {
						Key string `json:"key"`
					} `json:"attributes"`
				} `json:"resource"`
				ScopeLogs []struct {
					LogRecords []struct {
						Body struct {
							StringValue string `json:"stringValue"`
						} `json:"body"`
						Attributes []struct {
							Key   string `json:"key"`
							Value struct {
								StringValue string `json:"stringValue"`
							} `json:"value"`
						} `json:"attributes"`
					} `json:"logRecords"`
				} `json:"scopeLogs"`
			} `json:"resourceLogs"`
		}
		if err := json.Unmarshal([]byte(raw), &wire); err != nil {
			t.Fatalf("wire body does not parse: %v", err)
		}
		for _, logs := range wire.ResourceLogs {
			for _, attr := range logs.Resource.Attributes {
				emittedResource[attr.Key] = true
			}
			for _, scope := range logs.ScopeLogs {
				for _, record := range scope.LogRecords {
					emittedEvents[record.Body.StringValue] = true
					for _, attr := range record.Attributes {
						emittedRecord[attr.Key] = true
						if attr.Key == "event.name" {
							emittedEvents[attr.Value.StringValue] = true
						}
					}
				}
			}
		}
	}
	for key := range emittedResource {
		if !resourceAllowed[key] {
			t.Errorf("emitted resource attribute key %q is not in the allowlist", key)
		}
	}
	for key := range emittedRecord {
		if !recordAllowed[key] {
			t.Errorf("emitted record attribute key %q is not in the allowlist", key)
		}
	}
	for name := range emittedEvents {
		if !eventsAllowed[name] {
			t.Errorf("emitted event name %q is not in the allowlist", name)
		}
	}
	if len(emittedResource) != len(resourceAllowed) {
		t.Errorf("resource attribute allowlist is not the exact emitted set: emitted %v, allowlist %v", keys(emittedResource), keys(resourceAllowed))
	}
	if len(emittedRecord) != len(recordAllowed) {
		t.Errorf("record attribute allowlist is not the exact emitted set: emitted %v, allowlist %v", keys(emittedRecord), keys(recordAllowed))
	}
	if len(emittedEvents) != len(eventsAllowed) {
		t.Errorf("event-name allowlist is not the exact emitted set: emitted %v, allowlist %v", keys(emittedEvents), keys(eventsAllowed))
	}
}

// TestFirstPartyDropsIdentityFieldsAndEmailValues sends a record that carries
// forbidden identity attribute keys and an email-shaped value in an allowlisted
// field: the forbidden keys and the email must never reach the wire, while the
// clean attributes of the same record still ship.
func TestFirstPartyDropsIdentityFieldsAndEmailValues(t *testing.T) {
	e, bodies := captureFirstPartyBodies(t)
	poisoned := &logspb.LogRecord{
		TimeUnixNano:   uint64(1),
		SeverityNumber: logspb.SeverityNumber_SEVERITY_NUMBER_INFO,
		SeverityText:   "INFO",
		Body:           stringValue("claude-code.tool_execution_end"),
		Attributes: append(
			[]*commonpb.KeyValue{
				stringKeyValue("event.name", "tool_execution_end"),
				stringKeyValue("kei.harness.name", "claude-code"),
				stringKeyValue("operation.outcome", "success"),
			},
			stringKeyValue("kei.tool.name", "admin@example.com"),
			stringKeyValue("subject_id", "subject-123"),
			stringKeyValue("user_id", "user-456"),
			stringKeyValue("user.id", "user-789"),
			stringKeyValue("enduser.id", "enduser-000"),
		),
	}
	e.sendBatch(context.Background(), poisoned)
	sent := bodies()
	if len(sent) != 1 {
		t.Fatalf("allowlisted record was not sent: %d bodies", len(sent))
	}
	for _, forbidden := range []string{"subject_id", "user_id", "user.id", "enduser.id", "admin@example.com", "@"} {
		if strings.Contains(sent[0], forbidden) {
			t.Fatalf("forbidden %q reached the wire: %s", forbidden, sent[0])
		}
	}
	if !strings.Contains(sent[0], "kei.harness.name") || !strings.Contains(sent[0], "operation.outcome") {
		t.Fatalf("clean attributes did not ship: %s", sent[0])
	}
	if status := e.DeliveryStatus(); status.RecordsAccepted != 1 || status.RecordsDropped != 0 {
		t.Fatalf("attribute-level filtering must not count as a record drop: %+v", status)
	}
}

// TestFirstPartyDropsUnknownEventNameAndCountsIt sends a record whose event
// name is not allowlisted: the whole record must be dropped before send and
// counted in delivery status under reason "not_allowlisted".
func TestFirstPartyDropsUnknownEventNameAndCountsIt(t *testing.T) {
	e, bodies := captureFirstPartyBodies(t)
	unknown := &logspb.LogRecord{
		TimeUnixNano:   uint64(1),
		SeverityNumber: logspb.SeverityNumber_SEVERITY_NUMBER_INFO,
		SeverityText:   "INFO",
		Body:           stringValue("claude-code.tool_execution_start"),
		Attributes: []*commonpb.KeyValue{
			stringKeyValue("event.name", "tool_execution_start"),
			stringKeyValue("kei.harness.name", "claude-code"),
			stringKeyValue("kei.tool.name", "shell"),
			stringKeyValue("operation.outcome", "success"),
		},
	}
	e.sendBatch(context.Background(), unknown)
	if sent := bodies(); len(sent) != 0 {
		t.Fatalf("unknown event name reached the wire: %s", strings.Join(sent, "\n"))
	}
	status := e.DeliveryStatus()
	if status.RecordsDropped != 1 || status.LastResult != "not_allowlisted" {
		t.Fatalf("delivery status = %+v, want one drop with reason not_allowlisted", status)
	}
}

func keys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for key := range set {
		out = append(out, key)
	}
	return out
}
