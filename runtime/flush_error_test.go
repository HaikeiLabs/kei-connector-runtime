package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// TestFlushErrorsNameTheRouteAndTheAnswer: what the log says when the control
// plane refuses a request, for each kind of record.
func TestFlushErrorsNameTheRouteAndTheAnswer(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "7")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `{"error":{"status":"RESOURCE_EXHAUSTED","message":"slow\ndown"}}`)
	}))
	defer server.Close()
	cfg := fakeCollectorConfig{token: "tok", controlPlane: server.URL}
	ctx, line := context.Background(), []json.RawMessage{json.RawMessage(spoolHarnessLine)}
	for want, flush := range map[string]func() error{
		"flush returned status 429: RESOURCE_EXHAUSTED: slowdown": func() error {
			_, err := NewABACFlushClientFromConfig(cfg, time.Second).Flush(ctx, []DecisionEvent{{SpanID: "s"}})
			return err
		},
		"harness_tool flush returned status 429: RESOURCE_EXHAUSTED: slowdown": func() error {
			_, err := NewHarnessToolFlushClientFromConfig(cfg, time.Second).FlushHarnessTool(ctx, line)
			return err
		},
		"harness_tool audit flush returned status 429: RESOURCE_EXHAUSTED: slowdown": func() error {
			_, err := NewHarnessAuditFlushClientFromConfig(cfg, time.Second).FlushHarnessAudit(ctx, line)
			return err
		},
		"credential flush returned status 429: RESOURCE_EXHAUSTED: slowdown": func() error {
			_, err := NewCredentialFlushClientFromConfig(cfg, time.Second).FlushCredential(ctx, []json.RawMessage{json.RawMessage(`{"event_class":"credential","observed_at":"2026-10-06T12:00:00Z"}`)})
			return err
		},
	} {
		err := flush()
		if err == nil || err.Error() != want {
			t.Errorf("error %q, want %q", err, want)
		}
		if delay, ok := lifecycleRetryDelay(err); !ok || delay != 7*time.Second {
			t.Errorf("%s: wait %v, %v; want the 7 s of the answer", want, delay, ok)
		}
	}
}

// TestFlushErrorClasses: what each answer says about the records.
func TestFlushErrorClasses(t *testing.T) {
	for status, want := range map[int][3]bool{ // refused records, too large, invalid request
		400: {true, false, true}, 413: {true, true, false}, 422: {true, false, false},
		401: {}, 403: {}, 404: {}, 409: {}, 429: {}, 500: {}, 503: {},
	} {
		err := fmt.Errorf("harness_tool %w", &flushHTTPError{statusCode: status})
		got := [3]bool{errors.Is(err, errRecordsRefused), errors.Is(err, errTooLarge), errors.Is(err, errInvalidRequest)}
		if got != want {
			t.Errorf("%d: %v, want %v", status, got, want)
		}
	}
}
