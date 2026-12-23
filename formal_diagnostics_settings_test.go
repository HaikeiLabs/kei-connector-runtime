package connectorruntime

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/diagnostics"
)

// Property: first-party diagnostics leave the machine only when the admin
// settings cover the installation and no local opt-out is set.
//
// The rules, from the decision record:
//
//   - An organization is "enabled" or "opt_in". "enabled" covers all agents and
//     installations.
//   - Under "opt_in" an agent opt-in covers all its installations, and an
//     installation opt-in covers only that installation. The two are additive.
//   - KEI_DIAGNOSTICS_FIRST_PARTY_DISABLED=true disables first-party
//     diagnostics for that process or environment, whatever the admin settings.
//   - Local configuration cannot enable diagnostics against the admin policy.
//
// The runtime never sees the three admin settings: the control plane resolves
// them and answers with one flag. adminCovers is that answer. It is written by
// hand here, as is every expected cell; the control plane's own half of the
// table is tested where that code lives.

// localSettings are the values of the opt-out variable, in the order of the
// cells below. Two processes read it: the hook and the daemon.
var localSettings = []struct {
	name string
	env  []string
}{
	{"unset", nil},
	{"false", []string{diagnostics.FirstPartyDisabledEnv + "=false"}},
	{"true", []string{diagnostics.FirstPartyDisabledEnv + "=true"}},
}

type diagnosticsRow struct {
	org                 string
	agent, installation bool // explicit opt-ins
	adminCovers         bool
	// One group for each daemon setting (unset, false, true); in a group, one
	// letter for each hook setting (unset, false, true). S: sent. -: not sent.
	expected string
}

var diagnosticsTable = []diagnosticsRow{
	{"enabled", false, false, true, "SS- SS- ---"},
	{"enabled", false, true, true, "SS- SS- ---"},
	{"enabled", true, false, true, "SS- SS- ---"},
	{"enabled", true, true, true, "SS- SS- ---"},
	{"opt_in", false, false, false, "--- --- ---"},
	{"opt_in", false, true, true, "SS- SS- ---"},
	{"opt_in", true, false, true, "SS- SS- ---"},
	{"opt_in", true, true, true, "SS- SS- ---"},
}

func (r diagnosticsRow) String() string {
	return fmt.Sprintf("org=%s agent=%v installation=%v", r.org, r.agent, r.installation)
}

func (r diagnosticsRow) sent(daemon, hook int) bool {
	return strings.Fields(r.expected)[daemon][hook] == 'S'
}

// diagnosticsMismatches compares what was sent with the table.
func diagnosticsMismatches(row diagnosticsRow, sent func(daemon, hook int) bool) []string {
	var out []string
	for d := range localSettings {
		for h := range localSettings {
			if got, want := sent(d, h), row.sent(d, h); got != want {
				out = append(out, fmt.Sprintf("%s, opt-out %s in the daemon and %s in the hook: sent = %v, want %v",
					row, localSettings[d].name, localSettings[h].name, got, want))
			}
		}
	}
	return out
}

func TestDiagnosticsTableIsComplete(t *testing.T) {
	seen := map[string]bool{}
	for _, row := range diagnosticsTable {
		seen[row.String()] = true
		groups := strings.Fields(row.expected)
		if len(groups) != len(localSettings) {
			t.Fatalf("%s has %d daemon settings", row, len(groups))
		}
		for _, g := range groups {
			if len(g) != len(localSettings) || strings.Trim(g, "S-") != "" {
				t.Fatalf("%s has a bad group %q", row, g)
			}
		}
	}
	for _, org := range []string{"enabled", "opt_in"} {
		for _, agent := range []bool{false, true} {
			for _, installation := range []bool{false, true} {
				if row := (diagnosticsRow{org: org, agent: agent, installation: installation}); !seen[row.String()] {
					t.Errorf("no row for %s", row)
				}
			}
		}
	}
	if len(diagnosticsTable) != 8 {
		t.Errorf("%d rows, want 8", len(diagnosticsTable))
	}
}

// TestDiagnosticsFollowTheSettings compares all 72 cells with what real
// processes send. The admin settings reach the runtime as one flag, so it can
// tell only six daemons apart: two answers times three opt-out settings. Each
// runs once, with one hook for each hook setting that reports a finished call.
func TestDiagnosticsFollowTheSettings(t *testing.T) {
	if testing.Short() {
		t.Skip("runs kei-proxy")
	}
	binary := formalProxyBinary(t)
	var sent [2][3][3]bool // by the control plane's answer, daemon, hook
	t.Run("processes", func(t *testing.T) {
		for answer := range sent {
			for d, setting := range localSettings {
				t.Run(fmt.Sprintf("covered=%v daemon=%s", answer == 1, setting.name), func(t *testing.T) {
					t.Parallel()
					sent[answer][d] = sendsDiagnostics(t, binary, answer == 1, setting.env)
				})
			}
		}
	})
	if t.Failed() {
		return
	}
	for _, row := range diagnosticsTable {
		answer := 0
		if row.adminCovers {
			answer = 1
		}
		for _, problem := range diagnosticsMismatches(row, func(d, h int) bool { return sent[answer][d][h] }) {
			t.Error(problem)
		}
	}
}

// egress is an HTTPS proxy that refuses every tunnel and counts the attempts.
// The control plane is on loopback, which Go never sends to a proxy, so the
// diagnostics endpoint is the only destination that can arrive here.
type egress struct {
	mu       sync.Mutex
	attempts int
}

func (e *egress) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	e.mu.Lock()
	e.attempts++
	e.mu.Unlock()
	w.WriteHeader(http.StatusBadGateway)
}

func (e *egress) count() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.attempts
}

// sendsDiagnostics starts one daemon and reports, for each hook setting,
// whether a hook's event made it leave for the diagnostics endpoint.
func sendsDiagnostics(t *testing.T, binary string, adminCovers bool, daemonEnv []string) (sent [3]bool) {
	t.Helper()
	controlPlane := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/runtime/whoami":
			_ = json.NewEncoder(w).Encode(RuntimeIdentity{ID: "installation-1", OrgID: "org-1", WorkspaceID: strPtr("workspace-1"),
				Platform: "local", Status: "active", BindingStatus: "verified", FirstPartyDiagnosticsEnabled: adminCovers})
		case "/api/v1/runtime:heartbeat":
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer controlPlane.Close()
	out := &egress{}
	proxy := httptest.NewServer(out)
	defer proxy.Close()

	stateDir, socketPath := t.TempDir(), filepath.Join(shortSocketTempDir(t), "runtime.sock")
	process := newProxyProcess(t, binary, controlPlane.URL, stateDir, socketPath, "HTTPS_PROXY="+proxy.URL)
	stop := process.with(daemonEnv...).serve(t, socketPath)
	last := 0
	for h, setting := range localSettings {
		// The hook gives the daemon 100ms and then drops the event, so on a
		// slow machine try again. One that opted out never reports.
		received := telemetryStatus(socketPath).RecordsReceived
		for try := 0; try < 3 && telemetryStatus(socketPath).RecordsReceived == received; try++ {
			code, _, stderr := process.with(setting.env...).run(t,
				`{"hook_event_name":"PostToolUse","session_id":"s-1","tool_use_id":"u-1","tool_name":"Read","tool_input":{}}`, "hook", "claude")
			if code != 0 || stderr != "" {
				t.Fatalf("hook exit %d: %s", code, stderr)
			}
		}
		waitForDelivery(t, socketPath)
		now := out.count()
		sent[h], last = now > last, now
	}
	logs := stop()
	if now := out.count(); now != last {
		t.Errorf("%d late attempts were not counted for any hook\n%s", now-last, logs)
	}
	return sent
}

// waitForDelivery waits until the daemon is done with every event it took.
func waitForDelivery(t *testing.T, socketPath string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		d := telemetryStatus(socketPath).Delivery
		if d.LastResult != "" && d.QueueDepth == 0 && d.RecordsQueued == d.RecordsAccepted+d.RecordsFailed {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the daemon did not finish its deliveries: %+v", d)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestDiagnosticsTableCatchesBrokenVariants checks the table against rules
// that are each wrong in one way.
func TestDiagnosticsTableCatchesBrokenVariants(t *testing.T) {
	const optedOut = 2 // the index of "true" in localSettings
	covers := func(r diagnosticsRow) bool { return r.org == "enabled" || r.agent || r.installation }
	rules := map[string]func(r diagnosticsRow, d, h int) bool{
		"correct":                        func(r diagnosticsRow, d, h int) bool { return covers(r) && d != optedOut && h != optedOut },
		"the daemon ignores its opt-out": func(r diagnosticsRow, _, h int) bool { return covers(r) && h != optedOut },
		"the hook ignores its opt-out":   func(r diagnosticsRow, d, _ int) bool { return covers(r) && d != optedOut },
		"the admin settings are ignored": func(_ diagnosticsRow, d, h int) bool { return d != optedOut && h != optedOut },
		"=false enables locally": func(r diagnosticsRow, d, h int) bool {
			return (covers(r) || d == 1 || h == 1) && d != optedOut && h != optedOut
		},
		"any value opts out": func(r diagnosticsRow, d, h int) bool { return covers(r) && d == 0 && h == 0 },
		"opt-ins are not additive": func(r diagnosticsRow, d, h int) bool {
			return (r.org == "enabled" || r.agent && r.installation) && d != optedOut && h != optedOut
		},
		"enabled needs an opt-in too": func(r diagnosticsRow, d, h int) bool {
			return (r.agent || r.installation) && d != optedOut && h != optedOut
		},
	}
	for name, rule := range rules {
		var problems []string
		for _, row := range diagnosticsTable {
			problems = append(problems, diagnosticsMismatches(row, func(d, h int) bool { return rule(row, d, h) })...)
		}
		if caught := len(problems) > 0; caught == (name == "correct") {
			t.Errorf("%s: %d mismatches", name, len(problems))
		}
	}
}
