package connectorruntime

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	keiruntime "github.com/HaikeiLabs/kei-connector-runtime/runtime"
)

// TestBothServicesSendArgsStatus: serve and the heartbeat service each send why
// a record's arguments are incomplete while the control plane advertises the
// field, and leave it out once a heartbeat no longer does.
func TestBothServicesSendArgsStatus(t *testing.T) {
	const cutShort = `{"hook_event_name":"PreToolUse","session_id":"sess-1","tool_use_id":"tu-1","tool_name":"Bash","tool_input":{"command":"da`
	services := map[string]func(*testing.T, Config) (stop func()){
		"heartbeat": func(t *testing.T, cfg Config) func() { return startHeartbeatService(t, cfg) },
		"serve": func(t *testing.T, cfg Config) func() {
			d := startServe(t, cfg)
			return func() { d.cancel(); d.exit(t) }
		},
	}
	schemaVersion := map[string]int{"heartbeat": 0, "serve": 2}
	for name, start := range services {
		for _, advertises := range []bool{true, false} {
			t.Run(name+map[bool]string{true: ", advertised", false: ", rolled back"}[advertises], func(t *testing.T) {
				catalog, _ := newTraceCatalog(t)
				if !advertises {
					catalog.setRolledBack()
				}
				features := []string{keiruntime.FeatureArgsStatusV1}
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch {
					case r.URL.Path == "/api/v1/runtime/whoami":
						_ = json.NewEncoder(w).Encode(RuntimeIdentity{ID: "installation-1", OrgID: "org-1", WorkspaceID: strPtr("workspace-1"),
							Platform: "local", Status: "active", BindingStatus: "verified", ContractFeatures: features})
					case r.URL.Path == "/api/v1/runtime:heartbeat" && advertises:
						catalog.ServeHTTP(httptest.NewRecorder(), r) // counts it
						_ = json.NewEncoder(w).Encode(keiruntime.HeartbeatResponse{ContractFeatures: features})
					default:
						catalog.ServeHTTP(w, r)
					}
				}))
				defer server.Close()
				dir := t.TempDir()
				stop := start(t, supervisedServeConfig(server.URL, dir))
				catalog.waitForBeats(t, schemaVersion[name], 2)
				claudeHook(t, dir, cutShort)
				stop()
				records := catalog.records("phase", "pre")
				if len(records) != 1 {
					t.Fatalf("%d records arrived, want 1", len(records))
				}
				want := ""
				if advertises {
					want = `"input_unreadable"`
				}
				if got := string(records[0]["args_status"]); got != want {
					t.Errorf("args_status %s, want %s", got, want)
				}
			})
		}
	}
}

// TestCollectorCommandsSendArgsStatus: the same for the commands that send a
// queue without a daemon. They have the features from whoami.
func TestCollectorCommandsSendArgsStatus(t *testing.T) {
	for _, command := range [][]string{{}, {"--drain"}} {
		for _, features := range [][]string{{keiruntime.FeatureArgsStatusV1}, nil} {
			t.Run(fmt.Sprint(command, features), func(t *testing.T) {
				catalog, _ := newTraceCatalog(t)
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path != "/api/v1/runtime/whoami" {
						catalog.ServeHTTP(w, r)
						return
					}
					_ = json.NewEncoder(w).Encode(RuntimeIdentity{ID: "installation-1", OrgID: "org-1", WorkspaceID: strPtr("workspace-1"),
						Platform: "local", Status: "active", BindingStatus: "verified", ContractFeatures: features})
				}))
				defer server.Close()
				dir := t.TempDir()
				t.Setenv("KEI_RUNTIME_STATE_DIR", dir)
				t.Setenv("KEI_PROXY_AUDIT", "")
				t.Setenv("KEI_RUNTIME_TOKEN", heartbeatTestToken)
				t.Setenv("KEI_RUNTIME_CONTROL_PLANE_URL", server.URL)
				claudeHook(t, dir, `{"hook_event_name":"PreToolUse","tool_use_id":"tu-1","tool_name":"Bash","tool_input":{"command":"da`)
				if code := runCollector(command); code != 0 {
					t.Fatalf("exit code %d", code)
				}
				records := catalog.records("phase", "pre")
				if len(records) != 1 {
					t.Fatalf("%d records arrived, want 1", len(records))
				}
				want := ""
				if features != nil {
					want = `"input_unreadable"`
				}
				if got := string(records[0]["args_status"]); got != want {
					t.Errorf("args_status %s, want %s", got, want)
				}
			})
		}
	}
}
