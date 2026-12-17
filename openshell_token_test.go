package connectorruntime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/auditcrypto"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/connector/invoke"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/credentials"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/credrelease"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/session"
	"github.com/HaikeiLabs/kei-connector-runtime/pkg/policybundle"
	keiruntime "github.com/HaikeiLabs/kei-connector-runtime/runtime"
)

// openshellPlaceholder is the shape OpenShell 0.1.11 puts in the sandbox. The
// marker is what must not appear outside an Authorization header.
const (
	openshellPlaceholder = "openshell:resolve:env:v7_KEI_RUNTIME_TOKEN"
	openshellMarker      = "openshell:resolve"
)

// recordedRequest is one request a recordingServer saw, apart from its
// Authorization header, which is kept separately.
type recordedRequest struct {
	method, path, auth string
	rest               string // request line, other headers and body
}

type recordingServer struct {
	*httptest.Server
	mu       sync.Mutex
	requests []recordedRequest
}

func newRecordingServer(t *testing.T, next http.HandlerFunc) *recordingServer {
	t.Helper()
	s := &recordingServer{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		headers := r.Header.Clone()
		headers.Del("Authorization")
		s.mu.Lock()
		s.requests = append(s.requests, recordedRequest{r.Method, r.URL.Path, r.Header.Get("Authorization"), fmt.Sprint(r.RequestURI, headers, string(body))})
		s.mu.Unlock()
		next(w, r)
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *recordingServer) seen() []recordedRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]recordedRequest(nil), s.requests...)
}

func (s *recordingServer) saw(path string) bool {
	for _, r := range s.seen() {
		if r.path == path {
			return true
		}
	}
	return false
}

// checkPlaceholderOnlyInHeader fails if any request lacks the placeholder in
// Authorization or carries it anywhere else.
func (s *recordingServer) checkPlaceholderOnlyInHeader(t *testing.T) {
	t.Helper()
	for _, r := range s.seen() {
		if r.auth != "Bearer "+openshellPlaceholder {
			t.Errorf("%s %s Authorization = %q, want the placeholder", r.method, r.path, r.auth)
		}
		if strings.Contains(r.rest, openshellMarker) {
			t.Errorf("%s %s carries the placeholder outside Authorization: %s", r.method, r.path, r.rest)
		}
	}
}

func openshellConfig(t *testing.T, controlPlaneURL string) Config {
	t.Helper()
	return Config{
		RuntimeToken: openshellPlaceholder, RuntimeTokenSource: "openshell",
		RuntimeControlPlaneURL: controlPlaneURL, RuntimeStateDir: t.TempDir(),
		AuditPath: filepath.Join(t.TempDir(), "audit.jsonl"), AuditMaxBytes: defaultAuditMaxBytes,
		CredentialRelease: CredentialReleaseIdentity, TokenlessOwnerSession: true,
		RuntimeHeartbeatInterval: time.Second,
	}
}

func TestConfigValidateRuntimeTokenSource(t *testing.T) {
	const url = "https://kei.example"
	for _, tc := range []struct {
		name string
		cfg  Config
		ok   bool
	}{
		{"default with a live token", Config{RuntimeToken: credTestToken, RuntimeControlPlaneURL: url}, true},
		{"default with a placeholder", Config{RuntimeToken: openshellPlaceholder, RuntimeControlPlaneURL: url}, false},
		{"default with another release host", Config{RuntimeToken: credTestToken, RuntimeControlPlaneURL: url, CredentialReleaseURL: "https://identity.example"}, true},
		{"openshell with a placeholder", Config{RuntimeTokenSource: "openshell", RuntimeToken: openshellPlaceholder, RuntimeControlPlaneURL: url}, true},
		{"openshell with a live token", Config{RuntimeTokenSource: "openshell", RuntimeToken: credTestToken, RuntimeControlPlaneURL: url}, false},
		{"openshell without a control plane", Config{RuntimeTokenSource: "openshell", RuntimeToken: openshellPlaceholder}, false},
		{"openshell with plain HTTP", Config{RuntimeTokenSource: "openshell", RuntimeToken: openshellPlaceholder, RuntimeControlPlaneURL: "http://kei.example"}, false},
		{"openshell with the control plane as release host", Config{RuntimeTokenSource: "openshell", RuntimeToken: openshellPlaceholder, RuntimeControlPlaneURL: url, CredentialReleaseURL: url + "/"}, true},
		{"openshell with another release host", Config{RuntimeTokenSource: "openshell", RuntimeToken: openshellPlaceholder, RuntimeControlPlaneURL: url, CredentialReleaseURL: "https://identity.example"}, false},
		{"unknown source", Config{RuntimeTokenSource: "vault", RuntimeToken: credTestToken, RuntimeControlPlaneURL: url}, false},
		{"unknown source without a token", Config{RuntimeTokenSource: "vault"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.cfg.Validate(); (err == nil) != tc.ok {
				t.Fatalf("Validate = %v, want ok %v", err, tc.ok)
			}
		})
	}
}

func TestTokenlessOwnerSessionDefaultsOnForOpenShell(t *testing.T) {
	t.Setenv("KEI_RUNTIME_TOKEN_SOURCE", "openshell")
	t.Setenv("ENV", "production")
	t.Setenv("KEI_TOKENLESS_OWNER_SESSION", "")
	if !configFromEnv().TokenlessOwnerSession {
		t.Fatal("owner session is off by default, so no socket caller could be served")
	}
	t.Setenv("KEI_TOKENLESS_OWNER_SESSION", "false")
	if configFromEnv().TokenlessOwnerSession {
		t.Fatal("an explicit opt-out was ignored")
	}
}

// Every command that can use the token refuses a bad setting before it sends
// anything, including the commands that never checked the token's form.
func TestMainRefusesBadRuntimeTokenSource(t *testing.T) {
	commands := [][]string{
		{"serve"}, {"runtime", "bootstrap"}, {"runtime", "heartbeat"}, {"policy", "sync"}, {"credential", "sync"},
		{"model", "profile", "--metadata-only"}, {"model", "profiles"}, {"model"}, {"hook", "claude"},
		{"run", "--", "true"}, {"identity", "link"}, {"harness", "tools", "sync"}, {"collector"},
		{"authorize", "--tool", "x"}, {"--user-id", "u", "--tool", "x"},
	}
	for name, env := range map[string][2]string{
		"real token in openshell mode": {"openshell", credTestToken},
		"unknown source":               {"vault", credTestToken},
	} {
		for _, args := range commands {
			t.Run(name+"/"+strings.Join(args, " "), func(t *testing.T) {
				cp := newRecordingServer(t, http.NotFound)
				t.Setenv("KEI_RUNTIME_TOKEN_SOURCE", env[0])
				t.Setenv("KEI_RUNTIME_TOKEN", env[1])
				t.Setenv("KEI_RUNTIME_CONTROL_PLANE_URL", cp.URL)
				t.Setenv("KEI_RUNTIME_STATE_DIR", t.TempDir())
				t.Setenv("KEI_RUNTIME_SOCKET_PATH", filepath.Join(shortSocketTempDir(t), "s"))
				var code int
				stderr := captureStderr(func() { code = Main("test", args) })
				if code == 0 || !strings.Contains(stderr, "KEI_RUNTIME_TOKEN_SOURCE") {
					t.Fatalf("exit %d, stderr %q; want a refusal naming the setting", code, stderr)
				}
				if strings.Contains(stderr, env[1]) {
					t.Fatal("the refusal prints the token")
				}
				if n := len(cp.seen()); n != 0 {
					t.Fatalf("%d requests left the process", n)
				}
			})
		}
	}
	t.Run("version still works", func(t *testing.T) {
		t.Setenv("KEI_RUNTIME_TOKEN_SOURCE", "vault")
		var code int
		captureStdout(func() { code = Main("test", []string{"version"}) })
		if code != 0 {
			t.Fatalf("version exit = %d", code)
		}
	})
}

// `run` would put the token in a request body (legacy) or need a token-only
// socket route (identity), so it is refused in openshell mode.
func TestRunIsRefusedWithAPlaceholder(t *testing.T) {
	for _, release := range []string{CredentialReleaseLegacy, CredentialReleaseIdentity} {
		cp := newRecordingServer(t, http.NotFound)
		t.Setenv("KEI_RUNTIME_TOKEN_SOURCE", "openshell")
		t.Setenv("KEI_RUNTIME_TOKEN", openshellPlaceholder)
		t.Setenv("KEI_RUNTIME_CONTROL_PLANE_URL", cp.URL)
		t.Setenv("KEI_CREDENTIAL_RELEASE", release)
		t.Setenv("GH_TOKEN", "kei://connectors/conn-1/token")
		var code int
		stderr := captureStderr(func() { code = Main("test", []string{"run", "--", "true"}) })
		if code == 0 || !strings.Contains(stderr, "KEI_RUNTIME_TOKEN_SOURCE=openshell") || len(cp.seen()) != 0 {
			t.Fatalf("%s: exit %d, %d requests, stderr %q", release, code, len(cp.seen()), stderr)
		}
	}
}

// The collector's flag must not send the placeholder to a second host.
func TestCollectorRefusesAnotherControlPlaneWithAPlaceholder(t *testing.T) {
	other := newRecordingServer(t, http.NotFound)
	spool := filepath.Join(t.TempDir(), "audit.jsonl")
	if err := os.WriteFile(spool, []byte(harnessToolLine+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KEI_RUNTIME_TOKEN_SOURCE", "openshell")
	t.Setenv("KEI_RUNTIME_TOKEN", openshellPlaceholder)
	t.Setenv("KEI_RUNTIME_CONTROL_PLANE_URL", "http://127.0.0.1:1")
	var code int
	stderr := captureStderr(func() { code = Main("test", []string{"collector", "--jsonl", spool, "--control-plane-url", other.URL}) })
	if code == 0 || !strings.Contains(stderr, "--control-plane-url") || len(other.seen()) != 0 {
		t.Fatalf("exit %d, %d requests to the other host, stderr %q", code, len(other.seen()), stderr)
	}
}

// Child processes do not inherit the placeholder from serve or hook.
func TestHidePlaceholderFromChildren(t *testing.T) {
	t.Setenv("KEI_RUNTIME_TOKEN", openshellPlaceholder)
	hidePlaceholderFromChildren(Config{RuntimeToken: openshellPlaceholder, RuntimeTokenSource: "openshell"})
	if v, ok := os.LookupEnv("KEI_RUNTIME_TOKEN"); ok {
		t.Fatalf("children would inherit KEI_RUNTIME_TOKEN=%q", v)
	}
	t.Setenv("KEI_RUNTIME_TOKEN", credTestToken)
	hidePlaceholderFromChildren(Config{RuntimeToken: credTestToken})
	if os.Getenv("KEI_RUNTIME_TOKEN") != credTestToken {
		t.Fatal("default mode changed the environment")
	}
}

// Each client that sends the token meets a control plane that redirects to
// another port of the same host, where Go would keep Authorization.
func TestPlaceholderNeverFollowsARedirect(t *testing.T) {
	ctx := context.Background()
	const profile = "00000000-0000-4000-8000-0000000c0001"
	ws := "ws-1"
	calls := map[string]func(cfg Config){
		"whoami": func(c Config) {
			_, _ = NewRuntimeClient(c.RuntimeControlPlaneURL, time.Second).WhoAmI(ctx, c.RuntimeToken)
		},
		"heartbeat": func(c Config) {
			_, _ = NewRuntimeClient(c.RuntimeControlPlaneURL, time.Second).Heartbeat(ctx, c.RuntimeToken, HeartbeatReport{})
		},
		"sync key": func(c Config) {
			_ = NewRuntimeClient(c.RuntimeControlPlaneURL, time.Second).RegisterCredentialSyncKey(ctx, c.RuntimeToken, "s", "k", "p")
		},
		"tools": func(c Config) {
			_ = NewRuntimeClient(c.RuntimeControlPlaneURL, time.Second).SyncTools(ctx, c.RuntimeToken, &ToolManifest{Schema: keiruntime.ToolManifestSchemaV3})
		},
		"identity claim": func(c Config) {
			_, _ = NewRuntimeClient(c.RuntimeControlPlaneURL, time.Second).StartIdentityClaim(ctx, c.RuntimeToken, keiruntime.IdentityClaimStartRequest{Platform: "discord", PlatformUserID: "1"})
		},
		"policy bundle": func(c Config) {
			_ = SyncPolicyBundle(ctx, c, &RuntimeIdentity{ID: "i", OrgID: "o", WorkspaceID: &ws}, time.Second)
		},
		"model profiles": func(c Config) {
			_, _ = NewControlPlaneModelProfileClient(c.RuntimeControlPlaneURL, c.RuntimeToken, time.Second).ListRuntimeModelProfiles(ctx, "")
		},
		"model profile": func(c Config) {
			_, _ = NewControlPlaneModelProfileClient(c.RuntimeControlPlaneURL, c.RuntimeToken, time.Second).GetRuntimeModelProfile(ctx, profile)
		},
		"decision audit": func(c Config) {
			_, _ = keiruntime.NewABACFlushClientFromConfig(c, time.Second).Flush(ctx, []keiruntime.DecisionEvent{{SpanID: "s"}})
		},
		"lifecycle audit": func(c Config) {
			_, _ = keiruntime.NewLifecycleFlushClientFromConfig(c, time.Second).FlushLifecycle(ctx, []json.RawMessage{json.RawMessage(`{}`)})
		},
		"harness tool events": func(c Config) {
			_, _ = keiruntime.NewHarnessToolFlushClientFromConfig(c, time.Second).FlushHarnessTool(ctx, []json.RawMessage{json.RawMessage(harnessToolLine)})
		},
		"harness audit": func(c Config) {
			_, _ = keiruntime.NewHarnessAuditFlushClientFromConfig(c, time.Second).FlushHarnessAudit(ctx, []json.RawMessage{json.RawMessage(harnessToolLine)})
		},
		"credential binding": func(c Config) {
			_, _ = keiruntime.NewCredentialBindingClient(c.RuntimeControlPlaneURL, time.Second).Resolve(ctx, c.RuntimeToken, "u", "github")
		},
		"connector locations": func(c Config) {
			_, _, _, _ = invoke.NewConnectorCredentialLocationsClient(c.RuntimeControlPlaneURL, c.RuntimeToken, time.Second).List(ctx, "")
		},
		"audit recipients": func(c Config) { auditcrypto.NewProvider(c.RuntimeControlPlaneURL, c.RuntimeToken).Digest([]byte(`{}`)) },
		"credential release": func(c Config) {
			_ = credrelease.NewStore(credrelease.NewClient(c.RuntimeControlPlaneURL, c.RuntimeToken, time.Second)).Load(ctx, "u", subjectCanary)
		},
		"external refs": func(c Config) {
			_, _ = credentials.ResolveExternalRefs(ctx, credentials.Config{ControlPlaneURL: c.RuntimeControlPlaneURL, RuntimeToken: c.RuntimeToken, Timeout: time.Second}, nil)
		},
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			target := newRecordingServer(t, http.NotFound)
			cp := newRecordingServer(t, func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, target.URL+r.URL.Path, http.StatusTemporaryRedirect)
			})
			call(openshellConfig(t, cp.URL))
			if len(cp.seen()) == 0 {
				t.Fatal("the client sent nothing to the control plane")
			}
			cp.checkPlaceholderOnlyInHeader(t)
			if got := target.seen(); len(got) != 0 {
				t.Fatalf("followed the redirect: %+v", got)
			}
		})
	}
}

const harnessToolLine = `{"schema":"kei.harness-tool-event/v1","event_class":"harness_tool","harness_id":"agent-7","harness_kind":"claude","harness_registered":false,"harness_session_id":"sess-1","tool_use_id":"tu-1","phase":"pre","tool":"shell","skill":"pdf","args_digest":"hmac-sha256:abc","digest_key_id":"dk-1","args_ciphertext":"YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IFgyNTUxOSBk+/=","recipient_key_ids":["rk-1","rk-2"],"native_decision":"allow","argv0":"curl","resources_touched":["shell:curl","cwd:~/project"],"tool_input":{"command":"curl -H token:s3cr3t"},"observed_at":"2026-10-06T12:00:00Z"}`

// The socket helpers of the one-shot commands never send a placeholder to
// the daemon.
func TestSocketClientsDoNotSendThePlaceholder(t *testing.T) {
	var auth []string
	_, path := serveSocketForTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = append(auth, r.Header.Get("Authorization"))
		http.Error(w, "no", http.StatusUnauthorized)
	}))
	for _, token := range []string{openshellPlaceholder, credTestToken} {
		_, _ = authorizeViaDaemon(context.Background(), path, token, "", daemonAuthorizeCall{Tool: "x"})
		_, _ = session.NewSocketSubjectSource(path, token).Subject(context.Background())
	}
	want := []string{"", "", "Bearer " + credTestToken, "Bearer " + credTestToken}
	if fmt.Sprint(auth) != fmt.Sprint(want) {
		t.Fatalf("Authorization on the socket = %q, want %q", auth, want)
	}
}

// listenServeSocket checks the peer's uid only in openshell mode.
func TestServeSocketOwnerCheck(t *testing.T) {
	for _, tc := range []struct {
		name, source string
		owner        int
		served       bool
	}{
		{"openshell owner", "openshell", os.Geteuid(), true},
		{"openshell non-owner", "openshell", os.Geteuid() + 1, false},
		{"default is unchanged", "", os.Geteuid() + 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(shortSocketTempDir(t), "runtime.sock")
			l, err := listenServeSocket(Config{RuntimeTokenSource: tc.source}, path, tc.owner)
			if err != nil {
				t.Fatal(err)
			}
			srv := &http.Server{Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})}
			go func() { _ = srv.Serve(l) }()
			t.Cleanup(func() { _ = srv.Close() })
			if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
				t.Fatalf("socket mode = %v, %v; want 0600", info, err)
			}
			client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", path)
			}}}
			resp, err := client.Get("http://unix/readyz")
			if err == nil {
				resp.Body.Close()
			}
			if (err == nil) != tc.served {
				t.Fatalf("served = %v (%v), want %v", err == nil, err, tc.served)
			}
		})
	}
}

// ownerTestBundle is connectorTestBundle with an installation owner who is
// also the linked user.
func ownerTestBundle(t *testing.T) []byte {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(connectorTestBundle(t), &doc); err != nil {
		t.Fatal(err)
	}
	doc["subject"] = map[string]any{"user_id": "u-canary", "email": "owner@example.test", "groups": []string{"members"}}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// TestServeWithAnOpenShellPlaceholder runs the daemon against a loopback
// control plane: identity, heartbeat, policy sync and credential release work,
// the owner's tokenless calls are decided, and the placeholder authenticates
// nobody and appears only in Authorization headers to the control plane.
func TestServeWithAnOpenShellPlaceholder(t *testing.T) {
	var logs syncBuffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })

	bundle := ownerTestBundle(t)
	cp := newRecordingServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/runtime/whoami":
			_ = json.NewEncoder(w).Encode(RuntimeIdentity{ID: "inst-fixture-0001", OrgID: "org-fixture-0001", WorkspaceID: strPtr("ws-fixture-0001"), AgentID: "agent-fixture-0001", Platform: "cli", Status: "active", BindingStatus: "verified"})
		case "/api/v1/runtime:heartbeat":
			w.WriteHeader(http.StatusNoContent)
		case "/api/v1/runtime/policy-bundles/current":
			w.Header().Set("Content-Type", policybundle.ContentTypeV2)
			w.Header().Set("ETag", fmt.Sprintf(`"sha256:%x"`, sha256.Sum256(bundle)))
			w.Header().Set("Kei-Policy-Bundle-Version", "1")
			_, _ = w.Write(bundle)
		case credrelease.ResolvePath:
			_, _ = io.WriteString(w, `{"credentials":[],"failures":[]}`)
		default:
			http.NotFound(w, r)
		}
	})
	cfg := openshellConfig(t, cp.URL)
	run := startServe(t, cfg)

	do := func(method, path, body, bearer, sessionID string) (int, string) {
		req, err := http.NewRequest(method, "http://localhost"+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		if sessionID != "" {
			req.Header.Set("X-Kei-Session", sessionID)
		}
		resp, err := run.client().Do(req)
		if err != nil {
			return 0, err.Error()
		}
		defer resp.Body.Close()
		data, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(data)
	}
	const authorize = `{"schema":"kei.authorize-request/v1","tool":"github.repository_read"}`
	eventually(t, "a tokenless decision for the owner", func() bool {
		code, body := do(http.MethodPost, "/v1/authorize", authorize, "", "")
		return code == http.StatusOK && strings.Contains(body, `"decision"`)
	})
	eventually(t, "a heartbeat and a credential release", func() bool {
		return cp.saw("/api/v1/runtime:heartbeat") && cp.saw(credrelease.ResolvePath)
	})

	for _, route := range []struct{ method, path, body string }{
		{http.MethodPut, "/v1/session", `{"schema":"kei.session/v2","source":"discord","external_id":"` + linkedExternalID + `"}`},
		{http.MethodGet, "/v1/session", ""},
		{http.MethodDelete, "/v1/session", ""},
		{http.MethodPost, "/v1/session:subjectToken", `{}`},
		{http.MethodPost, "/v1/commands:run", `{}`},
		{http.MethodPost, "/v1/tools:register", `{}`},
		{http.MethodGet, "/v1/model-config", ""},
		{http.MethodGet, "/v1/model-profiles", ""},
		{http.MethodGet, "/v1/models", ""},
		{http.MethodGet, "/v1/agent-config", ""},
		{http.MethodGet, "/v1/policy-bundle/status", ""},
	} {
		for _, bearer := range []string{openshellPlaceholder, ""} {
			if code, body := do(route.method, route.path, route.body, bearer, ""); code != http.StatusUnauthorized {
				t.Errorf("socket %s %s with bearer %q = %d %s, want 401", route.method, route.path, bearer, code, body)
			}
		}
	}
	if code, _ := do(http.MethodPost, "/v1/authorize", authorize, openshellPlaceholder, "ks_other"); code != http.StatusUnauthorized {
		t.Errorf("the placeholder opened a named session: %d", code)
	}

	run.cancel()
	if code := run.exit(t); code != 0 {
		t.Fatalf("serve exit = %d", code)
	}
	cp.checkPlaceholderOnlyInHeader(t)
	if strings.Contains(logs.String(), openshellMarker) {
		t.Error("the placeholder was logged")
	}
	if strings.Contains(readSpool(t, cfg.AuditPath), openshellMarker) {
		t.Error("the placeholder is in the audit spool")
	}
}

// TCP has no owner check, so in openshell mode it serves no protected route.
func TestTCPServesNoProtectedRouteWithAPlaceholder(t *testing.T) {
	cfg := openshellConfig(t, "http://127.0.0.1:1")
	local, err := newServeLocalPDP(cfg, serveSeams{})
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	tcp, _ := newServeHandlers(cfg, local)
	for route, want := range map[string]int{
		"GET /v1/model-config": 401, "GET /v1/model-profiles": 401, "GET /v1/models": 401,
		"POST /v1/authorize": 404, "POST /v1/credentials:release": 404, "POST /v1/mcp-manifests:sync": 404,
		"PUT /v1/session": 404, "POST /v1/session:subjectToken": 404, "POST /v1/commands:run": 404,
		"POST /v1/tools:register": 404, "GET /v1/agent-config": 404, "GET /v1/policy-bundle/status": 404,
		"GET /readyz": 200,
	} {
		method, path, _ := strings.Cut(route, " ")
		for _, bearer := range []string{"", openshellPlaceholder} {
			req := httptest.NewRequest(method, path, strings.NewReader(`{}`))
			if bearer != "" {
				req.Header.Set("Authorization", "Bearer "+bearer)
			}
			rec := httptest.NewRecorder()
			tcp.ServeHTTP(rec, req)
			if rec.Code != want {
				t.Errorf("TCP %s with bearer %q = %d, want %d", route, bearer, rec.Code, want)
			}
		}
	}
}
