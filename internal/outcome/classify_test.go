package outcome

import "testing"

// TestNewConstantValues pins the audit wire spellings added for ADR-054.
func TestNewConstantValues(t *testing.T) {
	cases := map[string]string{
		string(OutcomeDenied):     "denied",
		string(OutcomeCancelled):  "cancelled",
		string(CategoryPolicy):    "policy",
		string(CategoryTool):      "tool",
		string(CategoryTransport): "transport",
		string(CategoryTimeout):   "timeout",
		string(CategoryInternal):  "internal",
	}
	for got, want := range cases {
		if got != want {
			t.Errorf("constant = %q, want %q", got, want)
		}
	}
}

func TestOutcomeValid(t *testing.T) {
	for _, value := range []Outcome{OutcomeSuccess, OutcomeError, OutcomeDenied, OutcomeCancelled, OutcomeUnknown} {
		if !value.Valid() {
			t.Errorf("Outcome(%q).Valid() = false, want true", value)
		}
	}
	for _, value := range []Outcome{"", "other", "SUCCESS", "deny"} {
		if value.Valid() {
			t.Errorf("Outcome(%q).Valid() = true, want false", value)
		}
	}
}

func TestErrorCategoryValid(t *testing.T) {
	for _, value := range []ErrorCategory{CategoryPolicy, CategoryTool, CategoryTransport, CategoryTimeout, CategoryInternal} {
		if !value.Valid() {
			t.Errorf("ErrorCategory(%q).Valid() = false, want true", value)
		}
	}
	for _, value := range []ErrorCategory{"", "other", "tool_execution", "Policy"} {
		if value.Valid() {
			t.Errorf("ErrorCategory(%q).Valid() = true, want false", value)
		}
	}
}

func TestErrorCodeValid(t *testing.T) {
	for _, value := range []ErrorCode{ErrorTimeout, ErrorCancelled, ErrorExecutionFailed, ErrorUnavailable, ErrorUnknown} {
		if !value.Valid() {
			t.Errorf("ErrorCode(%q).Valid() = false, want true", value)
		}
	}
	for _, value := range []ErrorCode{"", "other", "denied", "Timeout"} {
		if value.Valid() {
			t.Errorf("ErrorCode(%q).Valid() = true, want false", value)
		}
	}
}

// TestClassify covers every row of the mapping in docs/outcome-vocabulary.md,
// plus the precedence between rows when more than one signal is set.
func TestClassify(t *testing.T) {
	tests := []struct {
		name         string
		observed     Observation
		wantOutcome  Outcome
		wantCategory ErrorCategory
		wantCode     ErrorCode
	}{
		{"deny", Observation{Denied: true}, OutcomeDenied, CategoryPolicy, ""},
		{"non-zero exit", Observation{Completed: true, ExitCode: 2}, OutcomeError, CategoryTool, ErrorExecutionFailed},
		{"negative exit", Observation{Completed: true, ExitCode: -1}, OutcomeError, CategoryTool, ErrorExecutionFailed},
		{"timeout", Observation{TimedOut: true}, OutcomeError, CategoryTimeout, ErrorTimeout},
		{"cancel", Observation{Cancelled: true}, OutcomeCancelled, "", ErrorCancelled},
		{"transport failure", Observation{TransportFailed: true}, OutcomeError, CategoryTransport, ErrorUnavailable},
		{"unrecognised error", Observation{UnrecognizedError: true}, OutcomeError, CategoryInternal, ErrorUnknown},
		{"unrecognised error after completion", Observation{Completed: true, UnrecognizedError: true}, OutcomeError, CategoryInternal, ErrorUnknown},
		{"success", Observation{Completed: true}, OutcomeSuccess, "", ""},
		{"no completion observed", Observation{}, OutcomeUnknown, "", ""},

		// Precedence: deny, cancel, timeout, transport, exit, other error.
		{"deny wins over everything", Observation{Denied: true, Cancelled: true, TimedOut: true, TransportFailed: true, Completed: true, ExitCode: 1, UnrecognizedError: true}, OutcomeDenied, CategoryPolicy, ""},
		{"cancel wins over timeout", Observation{Cancelled: true, TimedOut: true}, OutcomeCancelled, "", ErrorCancelled},
		{"timeout wins over transport", Observation{TimedOut: true, TransportFailed: true}, OutcomeError, CategoryTimeout, ErrorTimeout},
		{"transport wins over exit", Observation{TransportFailed: true, Completed: true, ExitCode: 1}, OutcomeError, CategoryTransport, ErrorUnavailable},
		{"exit wins over unrecognised error", Observation{Completed: true, ExitCode: 1, UnrecognizedError: true}, OutcomeError, CategoryTool, ErrorExecutionFailed},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotOutcome, gotCategory, gotCode := Classify(tc.observed)
			if gotOutcome != tc.wantOutcome || gotCategory != tc.wantCategory || gotCode != tc.wantCode {
				t.Fatalf("Classify(%+v) = (%q, %q, %q), want (%q, %q, %q)",
					tc.observed, gotOutcome, gotCategory, gotCode, tc.wantOutcome, tc.wantCategory, tc.wantCode)
			}
			if !gotOutcome.Valid() {
				t.Errorf("Classify returned invalid outcome %q", gotOutcome)
			}
			if gotCategory != "" && !gotCategory.Valid() {
				t.Errorf("Classify returned invalid category %q", gotCategory)
			}
			if gotCode != "" && !gotCode.Valid() {
				t.Errorf("Classify returned invalid code %q", gotCode)
			}
		})
	}
}

var sinkOutcome Outcome

func BenchmarkClassify(b *testing.B) {
	observations := []Observation{
		{Denied: true},
		{Completed: true},
		{Completed: true, ExitCode: 1},
		{UnrecognizedError: true},
		{},
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		sinkOutcome, _, _ = Classify(observations[i%len(observations)])
	}
}
