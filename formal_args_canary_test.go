package connectorruntime

import (
	"bytes"
	"context"
	cryptorand "crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/age"
	collectlogs "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/auditcrypto"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/session"
	keiruntime "github.com/HaikeiLabs/kei-connector-runtime/runtime"
)

// Property: the arguments of a call appear only inside args_ciphertext. The
// tool, the decision, the IDs and the time stay readable, and with no customer
// key there is no ciphertext and no arguments either.
//
// The test puts a random canary in the arguments of generated calls, runs them
// through the compiled kei-proxy, and searches what it wrote or sent: every file
// it leaves in its state, home, temporary, working and socket directories, with
// the file's name, the output streams and logs, the requests to the control
// plane, the socket traffic to the daemon, and the customer's log exporter.
//
// The first word of a shell command is recorded on purpose (argv0), and so is
// the name of a skill. The generator never puts the canary there.
//
// Every run covers all harnesses and phases with a random choice of tools.
// KEI_FORMAL_ALL_TOOLS=1 runs every tool in each, as the nightly job does. Set
// KEI_FORMAL_SEED to repeat a run; a failure prints its seed.

func formalSeed(t *testing.T) uint64 {
	t.Helper()
	if s := os.Getenv("KEI_FORMAL_SEED"); s != "" {
		seed, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		return seed
	}
	var b [8]byte
	_, _ = cryptorand.Read(b[:])
	return binary.LittleEndian.Uint64(b[:])
}

// argsGenerator makes tool arguments that hold the canary.
type argsGenerator struct {
	r      *rand.Rand
	canary string
}

func newArgsGenerator(seed uint64) *argsGenerator {
	r := rand.New(rand.NewPCG(seed, 1))
	return &argsGenerator{r: r, canary: fmt.Sprintf("canary%016x%016x", r.Uint64(), r.Uint64())}
}

func pick[T any](r *rand.Rand, from []T) T { return from[r.IntN(len(from))] }

// shellCommands name a program and give the canary, as C, to it in some way.
var shellCommands = []string{
	"echo C", "tool --flag=C", "curl -H 'X-Token: C' https://example.invalid/C", "cat <<EOF\nC\nEOF",
	"NAME=C tool", "NAME='a C' OTHER=\"C\" tool", "NAME=$(get C) tool", "env NAME=C tool", "(NAME=C tool)",
	"sh -c 'C'", "cd /tmp/C && ls", "ls;C", "ls|C", "> C tool", "ls # C", "NAME=C", "tool \\\n C", "  \n tool\tC",
}

func (g *argsGenerator) shell() string {
	return strings.ReplaceAll(pick(g.r, shellCommands), "C", g.canary)
}

// document is a random JSON object with the canary in one or more places: a
// value, part of a value, or a key, at any depth.
func (g *argsGenerator) document() map[string]any {
	doc := map[string]any{}
	for range 1 + g.r.IntN(4) {
		doc["k"+strconv.Itoa(g.r.IntN(50))] = g.value(3)
	}
	switch g.r.IntN(4) {
	case 0:
		doc[g.canary] = g.value(1)
	case 1:
		doc["path"] = "/tmp/" + g.canary + "/file.txt"
	case 2:
		doc["nested"] = []any{map[string]any{"deep": []any{g.value(1), g.canary}}}
	default:
		doc["text"] = "line one\n\"" + g.canary + "\" <tag> é"
	}
	return doc
}

func (g *argsGenerator) value(depth int) any {
	switch n := g.r.IntN(7); {
	case n == 0:
		return g.r.IntN(1000)
	case n == 1:
		return g.r.IntN(2) == 0
	case n == 2:
		return nil
	case n == 3 && depth > 0:
		return []any{g.value(depth - 1), g.value(depth - 1)}
	case n == 4 && depth > 0:
		return map[string]any{"a": g.value(depth - 1), "b": g.value(depth - 1)}
	default:
		return "text-" + strconv.Itoa(g.r.IntN(1000))
	}
}

// call is one generated tool call.
type call struct {
	tool string
	args map[string]any
}

func (g *argsGenerator) calls() []call {
	withDocument := func(key string, value any) map[string]any {
		doc := g.document()
		doc[key] = value
		return doc
	}
	return []call{
		{"Bash", map[string]any{"command": g.shell(), "description": g.canary}},
		{"exec_command", map[string]any{"cmd": g.shell()}},
		{"shell", map[string]any{"command": []any{"sh", "-c", g.canary}}},
		{"Write", withDocument("file_path", "/tmp/file")},
		{"skill", withDocument("skill", "review")},
		{"mcp__server__search", g.document()},
	}
}

// hookEvent is one harness callback. Besides the arguments it repeats the
// canary in the fields where a harness echoes them: errors, output, prompts.
func (g *argsGenerator) hookEvent(c call, id string, fields map[string]any) string {
	in := map[string]any{
		"session_id": "harness-session", "tool_use_id": id, "cwd": "/tmp",
		"error":         "Exit code 7\n" + g.canary + "\nCommand timed out after 2m " + g.canary,
		"tool_response": map[string]any{"stdout": g.canary}, "prompt": g.canary, "message": g.canary,
		"last_assistant_message": g.canary, "duration_ms": 12,
	}
	if c.tool != "" {
		in["tool_name"], in["tool_input"] = c.tool, c.args
	}
	maps.Copy(in, fields)
	out, err := json.Marshal(in)
	if err != nil {
		panic(err)
	}
	return string(out)
}

type hookRun struct {
	kind, stdin string
}

// hookRuns are the callbacks of every harness, in an order that reaches each
// phase a record can have.
func (g *argsGenerator) hookRuns(calls []call) []hookRun {
	var runs []hookRun
	n := 0
	named := func(names ...string) (events []map[string]any) {
		for _, name := range names {
			events = append(events, map[string]any{"hook_event_name": name})
		}
		return events
	}
	add := func(kind string, c call, events ...map[string]any) {
		n++
		for _, e := range events {
			in := c
			if name, _ := e["hook_event_name"].(string); slices.Contains([]string{"Stop", "SessionEnd", "SessionStart", "SubagentStart", "SubagentStop", "Notification"}, name) {
				in = call{}
			}
			runs = append(runs, hookRun{kind, g.hookEvent(in, "call-"+strconv.Itoa(n), e)})
		}
	}
	for _, c := range calls {
		add("claude", c, named("PreToolUse", "PostToolUse")...)
		add("claude", c, named("PreToolUse", "PermissionRequest", "PostToolUseFailure")...)
		add("codex", c, named("PreToolUse", "PostToolUse")...)
		for _, outcome := range []string{"success", "error"} {
			add("opencode", c, map[string]any{"phase": "pre", "native_decision": "ask"},
				map[string]any{"phase": "permission_reply", "native_decision": "approved"},
				map[string]any{"phase": "post", "execution_outcome": outcome})
		}
		add("cursor", c, map[string]any{"phase": "pre", "native_decision": "deny"}, map[string]any{"phase": "post"})
		add("pi", c, map[string]any{"phase": "pre", "native_decision": g.canary}, map[string]any{"phase": "post"})
	}
	add("claude", g.calls()[3], named("PreToolUse", "PermissionDenied")...)
	add("claude", g.calls()[0], named("SessionStart", "SubagentStart", "PreToolUse", "SubagentStop", "Notification", "Stop")...)
	add("claude", g.calls()[4], named("PreToolUse", "PermissionRequest", "SessionEnd")...)
	add("codex", call{}, named("SessionStart", "Stop")...)
	add("opencode", call{}, named("SessionEnd")...)

	// Input the hook cannot read in full.
	valid := g.hookEvent(g.calls()[3], "call-bad", map[string]any{"hook_event_name": "PreToolUse"})
	for _, bad := range []string{valid[:len(valid)-1], g.canary, `{"tool_input":"` + g.canary + `"}`, `{"tool_name":["` + g.canary + `"]}`} {
		runs = append(runs, hookRun{"claude", bad}, hookRun{"opencode", bad})
	}
	return runs
}

// authorizeBodies are requests to the daemon's authorize route.
func (g *argsGenerator) authorizeBodies() []string {
	digest := "sha256:" + strings.Repeat("a", 64)
	body := func(fields map[string]any) string {
		req := map[string]any{"schema": "kei.authorize-request/v1", "framework": "pi", "tool_args_digest": digest}
		maps.Copy(req, fields)
		out, _ := json.Marshal(req)
		return string(out)
	}
	return []string{
		body(map[string]any{"tool": "shell", "shell_command": g.shell()}),
		body(map[string]any{"tool": "shell", "shell_command": g.shell(), "tool_args_digest": g.canary[:8]}),
		body(map[string]any{"tool": "web_search", "shell_command": g.shell()}),
		body(map[string]any{"tool": "web_search", "tool_args": g.document()}),
		body(map[string]any{"tool": "web_search", "tool_context": g.document(), "tool_args": g.document()}),
		body(map[string]any{"tool": "web_search", g.canary: true}),
		`{"schema":"kei.authorize-request/v1","tool":"shell","shell_command":"` + g.canary,
		g.canary,
	}
}

// evidence is everything that was written or sent, by where it was seen.
type evidence struct {
	mu   sync.Mutex
	seen map[string][]byte
}

func newEvidence() *evidence { return &evidence{seen: map[string][]byte{}} }

func (e *evidence) add(where string, data []byte) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.seen[where] = append(append(e.seen[where], data...), '\n')
}

// addFiles adds every file under dir, with its path.
func (e *evidence) addFiles(t *testing.T, dir string) {
	t.Helper()
	for path, data := range readTree(t, dir) {
		name, err := filepath.Rel(dir, path)
		if err != nil {
			t.Fatal(err)
		}
		e.add("file "+name, append([]byte(name+"\n"), data...))
	}
}

// leaks names every place that shows the canary, as text or in an encoding
// that anyone can undo.
func (e *evidence) leaks(canary string) []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	forms := map[string]string{"text": canary, "hex": hex.EncodeToString([]byte(canary))}
	for shift := range 3 {
		// Base64 of the canary at each alignment, without the characters that
		// depend on its neighbours.
		enc := base64.RawStdEncoding.EncodeToString([]byte(strings.Repeat("x", shift) + canary))
		forms["base64+"+strconv.Itoa(shift)] = enc[(shift*4+2)/3 : len(enc)-2]
	}
	var out []string
	for _, where := range slices.Sorted(maps.Keys(e.seen)) {
		for name, form := range forms {
			if i := bytes.Index(e.seen[where], []byte(form)); i >= 0 {
				out = append(out, fmt.Sprintf("%s shows the canary as %s: ...%q", where, name, e.seen[where][max(0, i-120):i]))
			}
		}
	}
	return out
}

// recordingPlane is a control plane that keeps every request it gets.
type recordingPlane struct {
	evidence   *evidence
	recipients []auditcrypto.Recipient
	// refuse answers the flush routes with this status and the request itself.
	refuse int
	// tools is how many kinds of tool to run, chosen at random; 0 is all.
	tools int

	mu      sync.Mutex
	records []map[string]any
}

var catalogFeatures = []string{"trace_ref_v1", "subagent_fields_v1", "outcome_v1", "args_status_v1"}

func (p *recordingPlane) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	p.evidence.add("request "+r.URL.Path, []byte(fmt.Sprintf("%s %s %v\n%s", r.Method, r.URL, r.Header, body)))
	switch r.URL.Path {
	case "/api/v1/runtime/whoami":
		_ = json.NewEncoder(w).Encode(RuntimeIdentity{ID: "inst-fixture-0001", OrgID: "org-fixture-0001", WorkspaceID: strPtr("ws-fixture-0001"),
			Platform: "local", Status: "active", BindingStatus: "verified", FirstPartyDiagnosticsEnabled: true,
			ContractFeatures: catalogFeatures})
	case "/api/v1/runtime:heartbeat":
		// As the catalog does: an answer without the features withdraws them.
		_ = json.NewEncoder(w).Encode(keiruntime.HeartbeatResponse{ContractFeatures: catalogFeatures})
	case "/api/v1/runtime/audit-encryption-recipients":
		_ = json.NewEncoder(w).Encode(map[string]any{
			"recipients": p.recipients, "digest_key_id": "digest-key-test",
			"digest_key": base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)),
			"expires_at": time.Now().Add(time.Hour).Format(time.RFC3339),
		})
	case "/api/v1/runtime/audit:flush", "/api/v1/runtime/credential-events:batchCreate", "/api/v1/runtime/harness-tool-events:batchCreate":
		var flush struct {
			Records []map[string]any `json:"records"`
			Events  []map[string]any `json:"events"`
		}
		_ = json.Unmarshal(body, &flush)
		p.mu.Lock()
		p.records = append(append(p.records, flush.Records...), flush.Events...)
		p.mu.Unlock()
		if p.refuse != 0 {
			w.WriteHeader(p.refuse)
			_, _ = w.Write(body)
			return
		}
		n := len(flush.Records)
		_ = json.NewEncoder(w).Encode(map[string]int{"upserted": n, "received": n, "skipped": 0, "created": n})
	default:
		http.NotFound(w, r)
	}
}

// logSink is a customer's OTLP log receiver.
type logSink struct {
	collectlogs.UnimplementedLogsServiceServer
	evidence *evidence
}

func (s *logSink) Export(_ context.Context, req *collectlogs.ExportLogsServiceRequest) (*collectlogs.ExportLogsServiceResponse, error) {
	data, err := protojson.Marshal(req)
	s.evidence.add("log export", data)
	return &collectlogs.ExportLogsServiceResponse{}, err
}

func startLogSink(t *testing.T, e *evidence) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer()
	collectlogs.RegisterLogsServiceServer(server, &logSink{evidence: e})
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	return "http://" + listener.Addr().String()
}

// tapSocket forwards a Unix socket to the daemon's and records what the
// clients send. The daemon's own diagnostics leave over TLS, but they are made
// only from these bytes.
func tapSocket(t *testing.T, e *evidence, daemon string) string {
	t.Helper()
	path := filepath.Join(shortSocketTempDir(t), "tap.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer client.Close()
				upstream, err := net.Dial("unix", daemon)
				if err != nil {
					return
				}
				defer upstream.Close()
				go func() {
					buf := make([]byte, 32<<10)
					for {
						n, err := client.Read(buf)
						e.add("hook to daemon", buf[:n])
						if n > 0 {
							_, _ = upstream.Write(buf[:n])
						}
						if err != nil {
							return
						}
					}
				}()
				_, _ = io.Copy(client, upstream)
			}()
		}
	}()
	return path
}

func TestArgumentsAppearOnlyEncrypted(t *testing.T) {
	if testing.Short() {
		t.Skip("runs kei-proxy")
	}
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	customer := []auditcrypto.Recipient{{KeyID: "customer-1", PublicKey: identity.Recipient().String(), Kind: "customer"}}
	binary, seed := formalProxyBinary(t), formalSeed(t)
	for i, tc := range []struct {
		name       string
		recipients []auditcrypto.Recipient
		refuse     int
		tools      int
	}{
		{"customer key", customer, 0, 2},
		{"no key", nil, 0, 1},
		{"unusable key", []auditcrypto.Recipient{{KeyID: "customer-1", PublicKey: "not-a-key", Kind: "customer"}}, 0, 1},
		{"records refused", customer, http.StatusBadRequest, 1},
		{"control plane down", customer, http.StatusServiceUnavailable, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			g, seen := newArgsGenerator(seed+uint64(i)), newEvidence()
			plane := &recordingPlane{evidence: seen, recipients: tc.recipients, refuse: tc.refuse, tools: tc.tools}
			if os.Getenv("KEI_FORMAL_ALL_TOOLS") != "" {
				plane.tools = 0
			}
			runGeneratedCalls(t, binary, g, seen, plane)
			for _, leak := range seen.leaks(g.canary) {
				t.Errorf("seed %d: %s", seed, leak)
			}
			if tc.refuse != 0 {
				// Not every kind is sent. The unsent records were searched in
				// the files.
				if len(plane.records) == 0 {
					t.Error("no record was sent, so no refusal was tested")
				}
				return
			}
			var key *age.X25519Identity
			if len(tc.recipients) > 0 && tc.recipients[0].PublicKey == identity.Recipient().String() {
				key = identity
			}
			for _, problem := range recordProblems(plane.records, g.canary, key) {
				t.Errorf("seed %d: %s", seed, problem)
			}
		})
	}
}

// runGeneratedCalls runs every path that sees arguments, and adds all that the
// processes wrote or sent to seen.
func runGeneratedCalls(t *testing.T, binary string, g *argsGenerator, seen *evidence, plane *recordingPlane) {
	t.Helper()
	controlPlane := httptest.NewServer(plane)
	defer controlPlane.Close()
	socketPath := filepath.Join(shortSocketTempDir(t), "runtime.sock")
	process := newProxyProcess(t, binary, controlPlane.URL, tapSocket(t, seen, socketPath),
		"KEI_DIAGNOSTICS_OTLP_ENDPOINT="+startLogSink(t, seen), "HTTPS_PROXY=http://127.0.0.1:1")
	do := func(process proxyProcess, stdin string, args ...string) {
		_, stdout, stderr := process.run(t, stdin, args...)
		seen.add("output of "+args[0], []byte(stdout+stderr))
	}

	// With an expired policy and no daemon yet, a call also gets an
	// entries_expired record.
	expired := time.Now().Add(-48 * time.Hour)
	mustActivateTestBundle(t, process.stateDir(), expired)
	for _, kind := range []string{"claude", "codex"} {
		do(process, g.hookEvent(g.calls()[0], "call-expired-"+kind, map[string]any{"hook_event_name": "PreToolUse"}), "hook", kind, "--harness", "agent-1")
	}

	stop := process.with("KEI_RUNTIME_SOCKET_PATH="+socketPath).serve(t, socketPath)
	calls := g.calls()
	if plane.tools > 0 {
		g.r.Shuffle(len(calls), func(i, j int) { calls[i], calls[j] = calls[j], calls[i] })
		calls = calls[:plane.tools]
	}
	for _, run := range g.hookRuns(calls) {
		do(process, run.stdin, "hook", run.kind, "--harness", "agent-1", "--session", "ks_test")
	}
	do(process, g.hookEvent(g.calls()[0], "call-unknown", nil), "hook", "unknown-harness")
	for _, body := range g.authorizeBodies() {
		req, err := http.NewRequest(http.MethodPost, "http://localhost/v1/authorize", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+heartbeatTestToken)
		resp, err := unixClient(socketPath).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		answer, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		seen.add("authorize answer", answer)
	}
	// kei-proxy run records its command line, also when it refuses to run it.
	// It queues that record only with an explicit queue path.
	process = process.with("KEI_PROXY_AUDIT=" + keiruntime.HarnessAuditPath(process.stateDir()))
	reference := "TOOL_TOKEN=kei://connectors/connector-1/token"
	do(process, "", "run", "--", "tool", g.canary)
	do(process.with(reference), "", "run", "--", "tool", "--flag="+g.canary)
	do(process.with(reference), "", "run", "--connector", "connector-2", "--", "tool", g.canary)
	do(process, "", "run", "tool", g.canary)

	seen.add("daemon log", []byte(stop()))
	// A second sender, as in an installation without the daemon.
	do(process, "", "collector")
	seen.addFiles(t, process.root)
	seen.addFiles(t, filepath.Dir(socketPath))
}

// harnessPhases are the phases that hookRuns reaches in each harness.
var harnessPhases = map[string][]string{
	"claude":   {"pre", "post", "decision", "permission_reply", "entries_expired"},
	"codex":    {"pre", "post", "entries_expired"},
	"opencode": {"pre", "post", "permission_reply", "entries_expired"},
	"cursor":   {"pre", "post", "entries_expired"},
	"pi":       {"pre", "post", "entries_expired"},
}

// recordProblems checks the shipped records themselves: each harness has one in
// each of its phases, what must stay readable is, and with a customer key the arguments can be
// recovered from args_ciphertext and nowhere else.
func recordProblems(records []map[string]any, canary string, key *age.X25519Identity) []string {
	var out []string
	missing := map[string]bool{"credential": true, "decision": true, "unreadable claude": true, "unreadable opencode": true}
	for kind, phases := range harnessPhases {
		for _, phase := range phases {
			missing[kind+" "+phase] = true
		}
	}
	for _, record := range records {
		class, _ := record["event_class"].(string)
		marked := false
		readable := []string{"tool", "native_decision", "args_digest", "digest_key_id", "observed_at", "harness_kind", "harness_agent_id", "tool_use_id"}
		switch {
		case class == "harness_tool":
			kind, phase := fmt.Sprint(record["harness_kind"]), fmt.Sprint(record["phase"])
			class = kind + " " + phase
			if !slices.Contains(harnessPhases[kind], phase) {
				out = append(out, class+" is not in harnessPhases; add it, so that it is required")
			}
			if status := record["args_status"]; status != nil {
				// The call's input could not be read, so the record has no
				// arguments, and may not name the call.
				if status != "input_unreadable" || record["args_ciphertext"] != nil {
					out = append(out, fmt.Sprintf("%s record with args_status %v and a ciphertext: %v", class, status, record["args_ciphertext"] != nil))
				}
				class, marked = "unreadable "+kind, true
				readable = slices.DeleteFunc(readable, func(field string) bool { return field == "tool_use_id" })
			}
		case class == "credential":
			readable = []string{"command", "outcome", "args_digest", "digest_key_id", "observed_at"}
		case record["span_id"] != nil:
			class, readable = "decision", []string{"tool_name", "decision", "span_id", "invoked_at", "reason_code"}
		default:
			continue
		}
		delete(missing, class)
		for _, field := range readable {
			if s, _ := record[field].(string); s == "" {
				out = append(out, fmt.Sprintf("%s record without a readable %s: %v", class, field, record))
			}
		}
		ciphertext, _ := record["args_ciphertext"].(string)
		switch {
		case key == nil && (ciphertext != "" || record["recipient_key_ids"] != nil):
			out = append(out, fmt.Sprintf("%s record has a ciphertext without a customer key", class))
		case key != nil && ciphertext != "":
			plain, err := auditcrypto.Decrypt(ciphertext, key)
			if err != nil || !bytes.Contains(plain, []byte(canary)) {
				out = append(out, fmt.Sprintf("%s record: the customer key does not recover the arguments: %v", class, err))
			}
		case key != nil && !marked && class != "decision": // only shell decisions carry arguments
			out = append(out, fmt.Sprintf("%s record without its arguments: %v", class, record))
		}
	}
	for class := range missing {
		out = append(out, "no "+class+" record was shipped, so that path was not tested")
	}
	return out
}

// TestConnectorPlanArgumentsAreNotRecorded covers tool_args, which the daemon
// reads to build the operations of a connector tool. The answer, the record
// and the log must not repeat them, whether or not they fit the plan.
func TestConnectorPlanArgumentsAreNotRecorded(t *testing.T) {
	seed := formalSeed(t)
	g := newArgsGenerator(seed)
	rig := newSocketRigWithBundle(t, connectorPlanBundle(t), nil)
	name := rig.startNamedSession(t)
	// This daemon runs inside the test, so move the test's own directories.
	root := t.TempDir()
	t.Setenv("HOME", root)
	t.Setenv("TMPDIR", root)
	t.Chdir(root)
	seen := newEvidence()
	reasons := map[string]bool{}
	for _, body := range []string{
		`{"tool_args":{"item":"C"},"tool_context":{"repository":"C/C"}}`,
		`{"tool_args":{"item":"C","C":1},"tool_context":{"repository":"C/C"}}`,
		`{"tool_args":{"item":["C"]},"tool_context":{"repository":"C/C"}}`,
		`{"tool_args":{"item":"C"},"tool_context":{"C":"C"}}`,
	} {
		var req map[string]any
		if err := json.Unmarshal([]byte(strings.ReplaceAll(body, "C", g.canary)), &req); err != nil {
			t.Fatal(err)
		}
		req["schema"], req["tool"], req["framework"] = "kei.authorize-request/v1", "tracker.get_item", "pi"
		raw, _ := json.Marshal(req)
		httpReq, _ := http.NewRequest(http.MethodPost, "http://localhost/v1/authorize", bytes.NewReader(raw))
		httpReq.Header.Set("Content-Type", "application/json")
		httpReq.Header.Set("Authorization", "Bearer "+rig.cfg.RuntimeToken)
		httpReq.Header.Set(session.Header, name)
		resp, err := rig.client.Do(httpReq)
		if err != nil {
			t.Fatal(err)
		}
		answer, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		seen.add("authorize answer", answer)
		var decision struct {
			ReasonCode string `json:"reason_code"`
		}
		_ = json.Unmarshal(answer, &decision)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status %d: %s", resp.StatusCode, answer)
		}
		reasons[decision.ReasonCode] = true
	}
	if !reasons["operation_plan_invalid"] || len(reasons) < 2 {
		t.Fatalf("reasons %v: want a refused plan and a decided one", reasons)
	}
	for _, dir := range []string{root, rig.cfg.RuntimeStateDir, filepath.Dir(rig.cfg.AuditPath)} {
		seen.addFiles(t, dir)
	}
	queue, err := os.ReadFile(rig.cfg.AuditPath)
	if err != nil {
		t.Fatal(err)
	}
	if spooled := bytes.Count(queue, []byte(`"tool_name":"tracker.get_item"`)); spooled != 4 {
		t.Fatalf("%d records in the queue, want 4", spooled)
	}
	for _, leak := range seen.leaks(g.canary) {
		t.Errorf("seed %d: %s", seed, leak)
	}
}

// connectorPlanBundle is connectorTestBundle with one connector tool.
func connectorPlanBundle(t *testing.T) []byte {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(connectorTestBundle(t), &doc); err != nil {
		t.Fatal(err)
	}
	object := func(field string) map[string]any {
		return map[string]any{"type": "object", "properties": map[string]any{field: map[string]any{"type": "string"}}, "required": []any{field}, "additionalProperties": false}
	}
	doc["policy_set"].(map[string]any)["tools"] = append(doc["policy_set"].(map[string]any)["tools"].([]any), map[string]any{
		"name": "tracker.get_item", "source": "github", "operation_class": "read",
		"route":                 map[string]any{"connector_binding": map[string]any{"connector_id": githubConnectorID, "resource_template": "repos/{owner}/{repository}", "version": "v0.19.0"}},
		"required_capabilities": []any{"issue.read"},
		"resource_types":        []any{map[string]any{"type": "issue", "parent_type": "repository"}},
		"plan": map[string]any{
			"args_schema": object("item"), "context_schema": object("repository"),
			"operations": []any{map[string]any{
				"id": "get-item", "capability": "issue.read", "provider_resource_template": "repos/{parent.id}/issues/{resource.id}", "provider_input": map[string]any{},
				"resource": map[string]any{
					"type": "issue", "id": map[string]any{"from": "args", "pointer": "/item", "type": "string"},
					"parent": map[string]any{"type": "repository", "id": map[string]any{"from": "context", "field": "repository", "type": "string"}},
				},
			}},
		},
	})
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// TestCanarySearchCatchesBrokenVariants plants the leaks that a careless
// change would cause. The search must find each, and nothing in clean output.
func TestCanarySearchCatchesBrokenVariants(t *testing.T) {
	g := newArgsGenerator(formalSeed(t))
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	var sealed bytes.Buffer
	w, err := age.Encrypt(&sealed, identity.Recipient())
	if err != nil {
		t.Fatal(err)
	}
	args, _ := json.Marshal(g.document())
	_, _ = w.Write(args)
	_ = w.Close()
	record := func(fields map[string]any) []byte {
		rec := map[string]any{"tool": "Write", "args_ciphertext": base64.StdEncoding.EncodeToString(sealed.Bytes())}
		maps.Copy(rec, fields)
		out, _ := json.Marshal(rec)
		return out
	}
	clean := newEvidence()
	clean.add("record", record(nil))
	if leaks := clean.leaks(g.canary); len(leaks) != 0 {
		t.Fatalf("a correct record is reported: %v", leaks)
	}
	for name, data := range map[string][]byte{
		"arguments in a second field":   record(map[string]any{"tool_input": json.RawMessage(args)}),
		"arguments in the error text":   record(map[string]any{"error": "failed: " + g.canary}),
		"encoded but not encrypted":     record(map[string]any{"args_ciphertext": base64.StdEncoding.EncodeToString(args)}),
		"encoded after a prefix":        record(map[string]any{"args_ciphertext": base64.StdEncoding.EncodeToString([]byte("v1" + g.canary))}),
		"arguments in hex":              []byte(hex.EncodeToString([]byte(g.canary))),
		"arguments in a request's path": []byte("GET /items/" + g.canary),
	} {
		e := newEvidence()
		e.add("record", data)
		if len(e.leaks(g.canary)) == 0 {
			t.Errorf("not caught: %s", name)
		}
	}
	// A record that loses its readable fields or its arguments is caught too.
	good := map[string]any{"event_class": "credential", "command": "tool", "outcome": "success", "args_digest": "d", "digest_key_id": "k", "observed_at": "now",
		"args_ciphertext": base64.StdEncoding.EncodeToString(sealed.Bytes())}
	baseline := len(recordProblems([]map[string]any{good}, g.canary, identity))
	for _, field := range []string{"command", "outcome", "observed_at", "args_ciphertext"} {
		broken := maps.Clone(good)
		delete(broken, field)
		if len(recordProblems([]map[string]any{broken}, g.canary, identity)) <= baseline {
			t.Errorf("not caught: a record without %s", field)
		}
	}
}

// TestFileSearchCoversEveryDirectory runs a shell in place of kei-proxy. It
// leaves the canary where a careless change could: under the home, temporary,
// working and state directories, in a file or in its name.
func TestFileSearchCoversEveryDirectory(t *testing.T) {
	g := newArgsGenerator(formalSeed(t))
	for _, script := range []string{
		"true",
		"echo C > $HOME/.x", "mkdir -p $HOME/.cache/a && echo C > $HOME/.cache/a/b", "echo C > $TMPDIR/x",
		"echo C > x", "echo C > $KEI_RUNTIME_STATE_DIR/x", "touch $TMPDIR/C",
	} {
		process, seen := newProxyProcess(t, "/bin/sh", "", ""), newEvidence()
		if code, _, stderr := process.run(t, "", "-c", strings.ReplaceAll(script, "C", g.canary)); code != 0 {
			t.Fatalf("%s: exit %d: %s", script, code, stderr)
		}
		seen.addFiles(t, process.root)
		if found := len(seen.leaks(g.canary)) > 0; found != (script != "true") {
			t.Errorf("%s: found = %v", script, found)
		}
	}
}

// TestRecordCheckRequiresEveryHarnessPhase leaves out one harness's records in
// one phase at a time.
func TestRecordCheckRequiresEveryHarnessPhase(t *testing.T) {
	records := func(skip string) (out []map[string]any) {
		for kind, phases := range harnessPhases {
			for _, phase := range phases {
				if name := kind + " " + phase; name != skip {
					out = append(out, map[string]any{"event_class": "harness_tool", "harness_kind": kind, "phase": phase})
				}
			}
		}
		return out
	}
	report := func(skip string) string { return strings.Join(recordProblems(records(skip), "", nil), "\n") }
	for kind, phases := range harnessPhases {
		for _, phase := range phases {
			name := kind + " " + phase
			if want := "no " + name + " record was shipped"; strings.Contains(report(""), want) || !strings.Contains(report(name), want) {
				t.Errorf("not caught: no %s record", name)
			}
		}
	}
}
