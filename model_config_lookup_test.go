package connectorruntime

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	keiruntime "github.com/HaikeiLabs/kei-connector-runtime/runtime"
)

// The control plane says "no profile" with a 404. When it fails or cannot be
// reached, the harness must hear that, not that no profile is assigned.
func TestModelRoutesTellAFailedLookupFromNoProfile(t *testing.T) {
	const (
		agentID   = "00000000-0000-4000-8000-0000000c0002"
		profileID = "00000000-0000-4000-8000-0000000c0001"
	)
	var status atomic.Int64
	var body atomic.Value
	controlPlane := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(int(status.Load()))
		_, _ = w.Write([]byte(body.Load().(string)))
	}))
	defer controlPlane.Close()
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()

	active := `{"profile_id":"` + profileID + `","agent_id":"` + agentID + `","endpoint":"https://model.example/v1","default_model":"m","auth_type":"none","status":"active"}`
	for _, tc := range []struct {
		name       string
		url        string
		status     int
		body       string
		wantFailed bool
	}{
		{"internal error", controlPlane.URL, 500, "", true},
		{"unavailable", controlPlane.URL, 503, "", true},
		{"rate limited", controlPlane.URL, 429, "", true},
		{"request timeout", controlPlane.URL, 408, "", true},
		{"too early", controlPlane.URL, 425, "", true},
		{"bad request", controlPlane.URL, 400, "", true},
		{"redirect that is not followed", controlPlane.URL, 302, "", true},
		{"unreadable answer", controlPlane.URL, 200, "{", true},
		{"unreachable", closed.URL, 0, "", true},
		{"not assigned", controlPlane.URL, 404, "", false},
		{"not ready", controlPlane.URL, 409, "", false},
		{"token refused", controlPlane.URL, 401, "", false},
		{"forbidden", controlPlane.URL, 403, "", false},
	} {
		for _, query := range []string{"", "?agent_id=" + agentID, "?profile_id=" + profileID, "?agent_id=" + agentID + "&profile_id=" + profileID} {
			t.Run(tc.name+query, func(t *testing.T) {
				status.Store(int64(tc.status))
				body.Store(tc.body)
				h := newRuntimeHTTPHandler(Config{RuntimeToken: "kh_live_12345678901234567890", RuntimeControlPlaneURL: tc.url}, nil)

				config := getModelRoute(t, h, "/v1/model-config"+query)
				models := getModelRoute(t, h, "/v1/models"+query)
				if tc.wantFailed {
					config.want(t, http.StatusBadGateway, "", "model_profiles_unavailable")
					models.want(t, http.StatusBadGateway, "", "model_profiles_unavailable")
				} else {
					config.want(t, http.StatusOK, "no_profile", "")
					models.want(t, http.StatusNotFound, "", "model_not_assigned")
				}

				if tc.url == controlPlane.URL {
					status.Store(http.StatusOK)
					body.Store(active)
					getModelRoute(t, h, "/v1/model-config"+query).want(t, http.StatusOK, "", "")
				}
			})
		}
	}

	h := newRuntimeHTTPHandler(Config{RuntimeToken: "kh_live_12345678901234567890", RuntimeControlPlaneURL: closed.URL}, nil)
	getModelRoute(t, h, "/v1/model-config?agent_id=not-a-uuid").want(t, http.StatusOK, "no_profile", "")
}

type modelRouteAnswer struct {
	path   string
	code   int
	Status string `json:"status"`
	Error  struct {
		Code string `json:"code"`
	} `json:"error"`
}

func getModelRoute(t *testing.T, h http.Handler, path string) modelRouteAnswer {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("Authorization", "Bearer kh_live_12345678901234567890")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	answer := modelRouteAnswer{path: path, code: rec.Code}
	if err := json.Unmarshal(rec.Body.Bytes(), &answer); err != nil {
		t.Fatalf("GET %s: %v: %s", path, err, rec.Body)
	}
	return answer
}

func (a modelRouteAnswer) want(t *testing.T, code int, status, errorCode string) {
	t.Helper()
	if a.code != code || a.Status != status || a.Error.Code != errorCode {
		t.Errorf("GET %s = %d status %q error %q, want %d status %q error %q", a.path, a.code, a.Status, a.Error.Code, code, status, errorCode)
	}
}

// With an OpenShell placeholder as the token the client does not follow
// redirects, so the redirect itself is the answer it gets.
func TestModelProfileLookupRedirectWithPlaceholderIsAFailedLookup(t *testing.T) {
	controlPlane := httptest.NewServer(http.RedirectHandler("/elsewhere", http.StatusFound))
	defer controlPlane.Close()
	client := NewControlPlaneModelProfileClient(controlPlane.URL, openshellPlaceholder, 5*time.Second)
	if _, err := client.GetRuntimeAssignedModelProfile(t.Context()); !errors.Is(err, keiruntime.ErrModelProfileLookupFailed) {
		t.Fatalf("err = %v, want ErrModelProfileLookupFailed", err)
	}
}
