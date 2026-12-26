package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/credrelease"
	"github.com/HaikeiLabs/kei-connector-runtime/pkg/policybundle"
)

func TestSessionBlockReporterSendsOncePerQuietPeriod(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sent, fail := 0, error(nil)
		r := newSessionBlockReporter(func(context.Context, SessionBlock) error {
			sent++
			return fail
		}, time.Now)
		report := func(connector string, want int) {
			t.Helper()
			r.Report(SessionBlock{UserID: "u", ConnectorID: connector})
			synctest.Wait()
			if sent != want {
				t.Fatalf("sent = %d, want %d", sent, want)
			}
		}
		report("a", 1)
		report("a", 1)
		report("b", 2)
		time.Sleep(sessionBlockQuietPeriod)
		report("a", 3)
		fail = errors.New("down")
		report("c", 4)
		report("c", 5) // a failed report is tried again
		fail = errSessionBlockRefused
		report("d", 6)
		report("d", 6) // a refused one is not
		r.Resolved("other", "d")
		r.Resolved("u", "b")
		report("d", 6) // only the login that works again is new
		report("b", 7)
	})
}

// A report that fails late does not end the quiet period of a newer one.
func TestSessionBlockLateFailureKeepsNewerQuietPeriod(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var sent atomic.Int32
		r := newSessionBlockReporter(func(context.Context, SessionBlock) error {
			if sent.Add(1) == 1 {
				time.Sleep(5 * time.Second)
				return errors.New("down")
			}
			return nil
		}, time.Now)
		block := SessionBlock{UserID: "u", ConnectorID: "a"}
		r.Report(block)
		time.Sleep(time.Second)
		r.Resolved("u", "a")
		r.Report(block)
		time.Sleep(10 * time.Second)
		r.Report(block)
		synctest.Wait()
		if got := sent.Load(); got != 2 {
			t.Fatalf("sent = %d, want 2", got)
		}
	})
}

func TestSessionBlockReportDoesNotWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newSessionBlockReporter(func(ctx context.Context, _ SessionBlock) error {
			<-ctx.Done()
			return ctx.Err()
		}, time.Now)
		start := time.Now()
		r.Report(SessionBlock{UserID: "u", ConnectorID: "a"})
		if waited := time.Since(start); waited != 0 {
			t.Fatalf("Report waited %s", waited)
		}
		time.Sleep(sessionBlockReportTimeout) // the send gives up by itself
	})
}

func TestReportCredentialDenial(t *testing.T) {
	denied := func(reason string) error { return &credrelease.DeniedError{Reason: reason} }
	for _, tc := range []struct {
		name, model, user string
		err               error
		want              string
	}{
		{"not connected", "per_user", "user-alice", denied("NOT_CONNECTED"), "credential_not_connected"},
		{"expired", "per_user", "user-alice", denied("RECONNECT_REQUIRED"), "credential_reconnect_required"},
		{"shared account", "shared", "user-alice", denied("RECONNECT_REQUIRED"), ""},
		{"provider down", "per_user", "user-alice", denied("PROVIDER_UNAVAILABLE"), ""},
		{"no session", "per_user", "user-alice", denied("NO_SESSION"), ""},
		{"no user", "per_user", "", denied("NOT_CONNECTED"), ""},
		{"other error", "per_user", "user-alice", errors.New("x"), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			local, _ := sessionBlockPDP(t, tc.model, "http://127.0.0.1:0")
			got := make(chan SessionBlock, 1)
			local.SetSessionBlockReporter(newSessionBlockReporter(func(_ context.Context, b SessionBlock) error {
				got <- b
				return nil
			}, time.Now))
			local.ReportCredentialResult(tc.user, sessionBlockConnector, "pi", tc.err)
			if tc.want == "" {
				select {
				case b := <-got:
					t.Fatalf("unexpected report %+v", b)
				case <-time.After(20 * time.Millisecond):
				}
				return
			}
			want := SessionBlock{UserID: "user-alice", ConnectorID: sessionBlockConnector, ReasonCode: tc.want, Harness: "pi"}
			if b := <-got; b != want {
				t.Fatalf("report = %+v, want %+v", b, want)
			}
		})
	}
}

// A blocked credentials:release tells the control plane once, sends no
// content, and answers the agent exactly as it does with reports off.
func TestCredentialReleaseReportsMissingLogin(t *testing.T) {
	reports := make(chan string, 4)
	control := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == sessionBlocksPath {
			if r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer runtime-token" {
				t.Errorf("report = %s, authorization ok = false", r.Method)
			}
			body, _ := io.ReadAll(r.Body)
			reports <- string(body)
			return
		}
		failure := map[string]string{"provider": "gmail", "reason": "NOT_CONNECTED"}
		if r.URL.Path == credrelease.ResolvePath {
			_ = json.NewEncoder(w).Encode(map[string]any{"failures": []any{failure}})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"failure": failure})
	}))
	defer control.Close()

	local, release := sessionBlockPDP(t, "per_user", control.URL)
	off := release()
	local.SetSessionBlockReporter(NewSessionBlockReporter(control.URL, "runtime-token"))
	for range 3 {
		if on := release(); on != off {
			t.Fatalf("answer changed with reports on:\n%s\n%s", on, off)
		}
	}
	want := `{"user_id":"user-alice","connector_id":"` + sessionBlockConnector + `","reason_code":"credential_not_connected","harness":"pi"}`
	if got := <-reports; got != want {
		t.Fatalf("report = %s, want %s", got, want)
	}
	select {
	case extra := <-reports:
		t.Fatalf("second report %s", extra)
	case <-time.After(50 * time.Millisecond):
	}
}

// Signing in ends the quiet period, so being blocked again is reported again.
func TestCredentialReleaseReportsNewBlockAfterLogin(t *testing.T) {
	var connected atomic.Bool
	reports := make(chan struct{}, 4)
	control := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == sessionBlocksPath:
			reports <- struct{}{}
		case connected.Load():
			token := map[string]string{"provider": "gmail", "access_token": "gmail-token", "expires_at": time.Now().Add(time.Hour).Format(time.RFC3339)}
			_ = json.NewEncoder(w).Encode(map[string]any{"credentials": []any{token}, "credential": token})
		default:
			failure := map[string]string{"provider": "gmail", "reason": "NOT_CONNECTED"}
			_ = json.NewEncoder(w).Encode(map[string]any{"failures": []any{failure}, "failure": failure})
		}
	}))
	defer control.Close()

	local, release := sessionBlockPDP(t, "per_user", control.URL)
	local.SetSessionBlockReporter(NewSessionBlockReporter(control.URL, "runtime-token"))
	release()
	<-reports
	connected.Store(true)
	if got := release(); !strings.Contains(got, `"decision":"allow"`) {
		t.Fatalf("after login: %s", got)
	}
	local.ReportCredentialResult("user-alice", sessionBlockConnector, "pi", &credrelease.DeniedError{Reason: "RECONNECT_REQUIRED"})
	select {
	case <-reports:
	case <-time.After(5 * time.Second):
		t.Fatal("the second block was not reported")
	}
}

func TestPostSessionBlockStatuses(t *testing.T) {
	for status, refused := range map[int]bool{400: true, 403: true, 404: true, 429: false, 503: false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }))
		err := postSessionBlock(context.Background(), srv.Client(), srv.URL, "t", SessionBlock{})
		srv.Close()
		if err == nil || errors.Is(err, errSessionBlockRefused) != refused {
			t.Errorf("status %d: error = %v, want refused = %v", status, err, refused)
		}
	}
}

const sessionBlockConnector = "11111111-1111-4111-8111-111111111111"

// sessionBlockPDP is a PDP whose owner session may use one gmail connector,
// and a func that asks for its credential and returns the answer.
func sessionBlockPDP(t *testing.T, accountModel, credentialURL string) (*LocalPDP, func() string) {
	t.Helper()
	policybundle.SetV2SchemaValidator(runtimeV2SchemaValidator(t))
	now := time.Now().UTC()
	const workspaceID = "22222222-2222-4222-8222-222222222222"
	var doc map[string]any
	if err := json.Unmarshal(v2SharedCredentialReleaseBundle(t, now, "users/me"), &doc); err != nil {
		t.Fatal(err)
	}
	doc["subject"] = map[string]any{"user_id": "user-alice", "groups": []string{"mail"}}
	doc["identities"] = []any{map[string]any{"source": "discord", "external_id": "discord-user-1", "user_id": "user-alice", "status": "linked", "groups": []string{"mail"}, "subject_token": "owner-subject-token", "expire_time": now.Add(time.Hour).Format(time.RFC3339Nano)}}
	set := doc["policy_set"].(map[string]any)
	connector := set["connectors"].([]any)[0].(map[string]any)
	connector["provider"], connector["kind"], connector["account_model"] = "gmail", "native", accountModel
	connector["capabilities"] = []any{map[string]any{"name": "gmail.messages.list", "mutating": false}}
	set["tool_policies"].([]any)[0].(map[string]any)["selector"] = map[string]any{"source_principal": "group:mail", "tool": "github.read_repo", "connector_id": "conn-fixture-0001"}
	bundle, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	fixIDs := strings.NewReplacer("conn-fixture-0001", sessionBlockConnector, "ws-fixture-0001", workspaceID)
	cfg := testPolicyConfig{policyStateDir: t.TempDir(), token: "runtime-token"}
	local := NewLocalPDP(cfg, nil)
	t.Cleanup(local.Close)
	local.SetTokenlessOwnerSession(true)
	local.SetCredentialStore(credrelease.NewStore(credrelease.NewClient(credentialURL, "runtime-token", time.Second)))
	identity := &Identity{ID: "inst-fixture-0001", OrgID: "org-fixture-0001", WorkspaceID: strPtr(workspaceID), AgentID: "agent-fixture-0001"}
	local.SetIdentity(identity)
	store, err := policybundle.OpenStore(cfg.PolicyStateDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Activate([]byte(fixIDs.Replace(string(bundle))), identity.ID, identity.OrgID, workspaceID, now); err != nil {
		t.Fatal(err)
	}
	local.AfterSync(nil)
	h := local.NewSocketHandler(http.NotFoundHandler(), func() error { return nil }, func(*http.Request) bool { return false })
	return local, func() string {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/credentials:release", strings.NewReader(fixIDs.Replace(`{"schema":"kei.credential-release-request/v1","tool":"github.read_repo","connector":{"connector_id":"conn-fixture-0001","capability":"gmail.messages.list"},"resource":"users/me","caller":{"harness":"pi"}}`))))
		return rec.Body.String()
	}
}
