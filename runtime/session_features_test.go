package runtime_test

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// TestSessionResponsesAdvertiseTrace: every response that returns the session
// object matches its golden, including features, so an SDK can tell that this
// runtime accepts trace before it sends one.
func TestSessionResponsesAdvertiseTrace(t *testing.T) {
	const agentID, principalID = "20000000-0000-0000-0000-000000000006", "sp-bug-intake"
	_, users := multiSessionPDP(t, &perSubjectI11{}, nil)
	_, principals := principalSessionHandler(t, principalBundle(t, agentID, principalID, time.Now().Add(time.Hour)), agentID, nil)
	for _, tc := range []struct {
		golden, body string
		handler      http.Handler
	}{
		{"session_response_user.json", `{"schema":"kei.session/v2","source":"discord","external_id":"ext-alice"}`, users},
		{"session_response_service_principal.json", `{"schema":"kei.session/v2","service_principal_id":"` + principalID + `"}`, principals},
	} {
		t.Run(tc.golden, func(t *testing.T) {
			put := putSession(t, tc.handler, tc.body)
			if put.Code != http.StatusCreated {
				t.Fatalf("PUT = %d %s", put.Code, put.Body.String())
			}
			id := matchSessionGolden(t, "PUT", tc.golden, put.Body.Bytes())
			get := sessionRequest(tc.handler, http.MethodGet, "/v1/session", id, "")
			if get.Code != http.StatusOK {
				t.Fatalf("GET = %d %s", get.Code, get.Body.String())
			}
			matchSessionGolden(t, "GET", tc.golden, get.Body.Bytes())
		})
	}
}

// TestAdvertisedTraceIsAccepted ties the signal to what it promises: both
// routes take the trace object without calling the request malformed.
func TestAdvertisedTraceIsAccepted(t *testing.T) {
	_, h := multiSessionPDP(t, &perSubjectI11{}, nil)
	id := createSession(t, h, "ext-alice")
	const trace = `"trace":{"agent_run_id":"` + sdkRootRun + `","linkage":"none"}`
	for path, body := range map[string]string{
		"/v1/authorize":           `{"schema":"kei.authorize-request/v1","tool":"web_search",` + trace + `}`,
		"/v1/credentials:release": `{"schema":"kei.credential-release-request/v1","connector":{"connector_id":"c","capability":"read"},"resource":"r",` + trace + `}`,
	} {
		if rec := sessionRequest(h, http.MethodPost, path, id, body); rec.Code != http.StatusOK {
			t.Errorf("%s with trace = %d %s, want 200", path, rec.Code, rec.Body.String())
		}
	}
}

// matchSessionGolden compares a session response with its golden, with the
// minted session ID replaced, and returns that ID.
func matchSessionGolden(t *testing.T, method, golden string, body []byte) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", golden))
	if err != nil {
		t.Fatal(err)
	}
	var got, want map[string]any
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	id, _ := got["session_id"].(string)
	if !strings.HasPrefix(id, "ks_") {
		t.Fatalf("%s session_id = %q", method, id)
	}
	got["session_id"] = "ks_<session>"
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s response does not match %s\n got %v\nwant %v", method, golden, got, want)
	}
	return id
}
