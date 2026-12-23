package harness

import (
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"
)

type captureRecorder struct{ event HarnessToolEvent }

func (r *captureRecorder) RecordHarnessEvent(_ context.Context, e HarnessToolEvent) error {
	r.event = e
	return nil
}

func TestClaudeHookReportsDigestWithoutDecisionOrArguments(t *testing.T) {
	r := &captureRecorder{}
	var out strings.Builder
	err := (ClaudeCodeAdapter{}).Hook(context.Background(), r, Harness{ID: "h-1", Kind: ClaudeCode}, strings.NewReader(`{"tool_name":"Bash","tool_input":{"command":"git status"},"session_id":"s","tool_use_id":"u"}`), &out)
	if err != nil {
		t.Fatal(err)
	}
	if out.Len() != 0 {
		t.Fatalf("hook wrote stdout: %q", out.String())
	}
	if r.event.Schema != "kei.harness-tool-event/v1" || r.event.Tool != "claude_code.bash" || r.event.NativeDecision != "unknown" || r.event.ArgsDigest == "" || r.event.Argv0 != "git" {
		t.Fatalf("event = %#v", r.event)
	}
	b, _ := json.Marshal(r.event)
	if strings.Contains(string(b), "git status") {
		t.Fatalf("raw arguments leaked in event: %s", b)
	}
}

func TestManifestFromDiscoveryUsesV4HarnessRoutes(t *testing.T) {
	m := ManifestFromDiscovery(Discovery{BuiltIns: []Tool{{Name: "codex.read", Service: "harness", Source: "codex", Executor: "codex", Registration: "codex.read", OperationClass: "read"}}, MCP: []Tool{{Name: "codex.mcp.linear.create_issue", Service: "harness", Source: "mcp", Executor: "codex", Registration: "mcp:linear.create_issue", OperationClass: "write"}}})
	if m.Schema != "kei.tool-manifest/v4" || len(m.Tools) != 2 {
		t.Fatalf("manifest = %#v", m)
	}
	for _, tool := range m.Tools {
		if tool.Service != "harness" || tool.Source == "" {
			t.Fatalf("tool missing explicit service/source: %#v", tool)
		}
		if tool.Route.HarnessExecutor.Executor == "" || tool.Route.HarnessExecutor.Registration == "" {
			t.Fatalf("tool missing explicit harness route: %#v", tool)
		}
	}
}

func TestHookDigestKeepsLargeNumbers(t *testing.T) {
	digest := func(args string) string {
		r := &captureRecorder{}
		in := `{"tool_name":"Write","tool_input":` + args + `,"session_id":"s","tool_use_id":"u"}`
		if err := (ClaudeCodeAdapter{}).Hook(context.Background(), r, Harness{ID: "h-1", Kind: ClaudeCode}, strings.NewReader(in), io.Discard); err != nil {
			t.Fatal(err)
		}
		return r.event.ArgsDigest
	}
	if a, b := digest(`{"id":9007199254740992}`), digest(`{"id":9007199254740993}`); a == b {
		t.Errorf("two numbers share the digest %s", a)
	}
	if a, b := digest(`{"b":0,"a":1.0}`), digest(`{"a":1,"b":-0}`); a != b {
		t.Errorf("equal arguments have the digests %s and %s", a, b)
	}
	if digest(`{"n":1e309}`) == "" {
		t.Error("no digest for a number beyond float64")
	}
}
