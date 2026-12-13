package connectorruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestSyncToolManifestUnsupportedSchemaSkips(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	dir := t.TempDir()
	manifestPath := dir + "/manifest.json"
	if err := os.WriteFile(manifestPath, []byte(`{"schema":"kei.tool-manifest/v9","tools":[{"name":"test.tool","service":"test"}]}`), 0644); err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		RuntimeControlPlaneURL: server.URL,
		RuntimeToken:           "test-token",
		ToolManifestPath:       manifestPath,
	}
	var stderr strings.Builder
	syncToolManifest(context.Background(), cfg, time.Second, NewRuntimeClient, &stderr)
	if requests != 0 {
		t.Fatalf("control-plane requests = %d, want 0 (unsupported schema must skip the sync)", requests)
	}
	if !strings.Contains(stderr.String(), "unsupported manifest schema") {
		t.Fatalf("expected unsupported-schema skip on stderr, got %q", stderr.String())
	}
}

func TestLoadToolManifestSchemalessRejected(t *testing.T) {
	path := t.TempDir() + "/schemaless.json"
	if err := os.WriteFile(path, []byte(`{"tools":[{"name":"test.tool","service":"test"}]}`), 0644); err != nil {
		t.Fatal(err)
	}
	_, err := LoadToolManifest(path)
	if err == nil || !strings.Contains(err.Error(), "unsupported manifest schema") {
		t.Fatalf("expected schema-less rejection, got %v", err)
	}
}

func TestLoadToolManifestRejectsUnsupportedVersions(t *testing.T) {
	for _, version := range []string{"kei.tool-manifest/v1", "kei.tool-manifest/v2", "kei.tool-manifest/v5", "garbage"} {
		t.Run(version, func(t *testing.T) {
			path := t.TempDir() + "/manifest.json"
			body := `{"schema":"` + version + `","tools":[]}`
			if err := os.WriteFile(path, []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
			_, err := LoadToolManifest(path)
			if err == nil || !strings.Contains(err.Error(), "supported kei.tool-manifest/v3 and kei.tool-manifest/v4") || !strings.Contains(err.Error(), version) {
				t.Fatalf("LoadToolManifest error = %v, want supported v3 and v4 and received %q", err, version)
			}
		})
	}
}

func TestLoadToolManifestMissingFile(t *testing.T) {
	_, err := LoadToolManifest("testdata/nonexistent.json")
	if err == nil || !strings.Contains(err.Error(), "read tool manifest") {
		t.Fatalf("expected file-not-found error, got %v", err)
	}
}

func TestLoadToolManifestInvalidJSON(t *testing.T) {
	path := t.TempDir() + "/bad.json"
	if err := os.WriteFile(path, []byte(`not json`), 0644); err != nil {
		t.Fatal(err)
	}
	_, err := LoadToolManifest(path)
	if err == nil || !strings.Contains(err.Error(), "decode tool manifest") {
		t.Fatalf("expected decode error, got %v", err)
	}
}

func TestLoadToolManifestEmptyToolsList(t *testing.T) {
	path := t.TempDir() + "/empty.json"
	if err := os.WriteFile(path, []byte(`{"schema":"kei.tool-manifest/v3","tools":[]}`), 0644); err != nil {
		t.Fatal(err)
	}
	m, err := LoadToolManifest(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Tools) != 0 {
		t.Fatalf("tools = %d, want 0", len(m.Tools))
	}
}

func TestLoadToolManifestNullTools(t *testing.T) {
	path := t.TempDir() + "/null-tools.json"
	if err := os.WriteFile(path, []byte(`{"schema":"kei.tool-manifest/v3","tools":null}`), 0644); err != nil {
		t.Fatal(err)
	}
	m, err := LoadToolManifest(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Tools) != 0 {
		t.Fatalf("tools = %d, want 0", len(m.Tools))
	}
}

func TestSyncToolsSendsPUTAndParsesResponse(t *testing.T) {
	routes := make(map[string]int)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut || r.URL.Path != "/api/v1/runtime/tools" {
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer test-token" {
			t.Fatalf("Authorization = %q", got)
		}
		if got := r.Header.Get("Content-Type"); got != "application/json" {
			t.Fatalf("Content-Type = %q", got)
		}
		if got := r.Header.Get("Accept"); got != "application/json, application/vnd.kei.tool-manifest.v4+json" {
			t.Fatalf("Accept = %q, want v4 media type", got)
		}
		var body ToolManifest
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		if body.Schema != ToolManifestSchemaV4 || body.SyncMode != nil {
			t.Fatalf("body = %+v, want schema v4 without sync_mode", body)
		}
		if len(body.Tools) != 1 || body.Tools[0].Name != "test.tool" || body.Tools[0].Route.HarnessExecutor == nil {
			t.Fatalf("unexpected body: %+v", body)
		}
		routes["PUT /api/v1/runtime/tools"]++
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set(ToolManifestProtocolHeader, ToolManifestSchemaV4)
		w.Header().Set(ToolManifestSupportedHeader, ToolManifestSchemaV4)
		json.NewEncoder(w).Encode(ToolSyncResponse{Added: 1, Unchanged: 1})
	}))
	defer server.Close()

	client := NewRuntimeClient(server.URL, time.Second)
	// A v3 harness_executor registration still succeeds and arrives as v4.
	manifest := &ToolManifest{Schema: ToolManifestSchemaV3, Tools: []ToolDefinition{
		{Name: "test.tool", Service: "test", Source: "test", OperationClass: "read", Route: &ToolRoute{HarnessExecutor: &HarnessExecutorRoute{Executor: "test", Registration: "test.tool"}}},
	}}
	if err := client.SyncTools(context.Background(), "test-token", manifest); err != nil {
		t.Fatal(err)
	}
	if routes["PUT /api/v1/runtime/tools"] != 1 {
		t.Fatalf("PUT calls = %d, want 1", routes["PUT /api/v1/runtime/tools"])
	}
}

func TestSyncToolsUpgradedV3RequiresExplicitProtocolAcknowledgment(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Accept"); got != "application/json, application/vnd.kei.tool-manifest.v4+json" {
			t.Fatalf("Accept = %q, want v4 media type", got)
		}
		w.WriteHeader(http.StatusOK) // endpoint did not acknowledge the protocol
	}))
	defer server.Close()
	client := NewRuntimeClient(server.URL, time.Second)
	manifest := &ToolManifest{Schema: ToolManifestSchemaV3, Tools: []ToolDefinition{{
		Name: "local.echo", Service: "harness", Source: "local", OperationClass: "write",
		Route: &ToolRoute{HarnessExecutor: &HarnessExecutorRoute{Executor: "harness", Registration: "echo"}},
	}}}
	if err := client.SyncTools(context.Background(), "test-token", manifest); err == nil || !strings.Contains(err.Error(), "not explicitly negotiated") {
		t.Fatalf("SyncTools error = %v, want missing-ack failure", err)
	}
}

func TestSyncToolsRejectsV3Acknowledgment(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Accept"); got != "application/json, application/vnd.kei.tool-manifest.v4+json" {
			t.Fatalf("Accept = %q, want v4 media type", got)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set(ToolManifestProtocolHeader, ToolManifestSchemaV3)
		w.Header().Set(ToolManifestSupportedHeader, ToolManifestSchemaV3)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	client := NewRuntimeClient(server.URL, time.Second)
	manifest := &ToolManifest{Schema: ToolManifestSchemaV3, Tools: []ToolDefinition{{
		Name: "local.echo", Service: "harness", Source: "local", OperationClass: "write",
		Route: &ToolRoute{HarnessExecutor: &HarnessExecutorRoute{Executor: "harness", Registration: "echo"}},
	}}}
	if err := client.SyncTools(context.Background(), "test-token", manifest); err == nil || !strings.Contains(err.Error(), "acknowledgment mismatch") {
		t.Fatalf("SyncTools error = %v, want v3 acknowledgment mismatch", err)
	}
}

func TestSyncToolsV3ConnectorRouteIsClientSideSyncError(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client := NewRuntimeClient(server.URL, time.Second)
	manifest := &ToolManifest{Schema: ToolManifestSchemaV3, Tools: []ToolDefinition{{
		Name: "github.get_issue", Service: "github", Source: "github", OperationClass: "read",
		RequiredCapabilities: []string{"issue.read"},
		ResourceTypes:        []KeiResourceType{{Type: "issue", ParentType: "repository"}},
		Route:                &ToolRoute{ConnectorBinding: &ConnectorBindingRoute{AgentID: "agent-1", ConnectorID: "connector-1"}},
	}}}
	err := client.SyncTools(context.Background(), "test-token", manifest)
	if err == nil {
		t.Fatal("expected the v3 connector route to fail the sync")
	}
	var syncErr *ToolSyncError
	if !as(err, &syncErr) || syncErr.StatusCode != http.StatusBadRequest {
		t.Fatalf("error = %T %v, want ToolSyncError with HTTP 400", err, err)
	}
	for _, want := range []string{"github.get_issue", ToolManifestSchemaV4, "plan"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error = %q, want containing %q", err.Error(), want)
		}
	}
	if requests != 0 {
		t.Fatalf("catalog requests = %d, want 0 (the upgrade fails before any request)", requests)
	}
}

func TestSyncToolsLogsDeprecatedV3Upgrade(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set(ToolManifestProtocolHeader, ToolManifestSchemaV4)
		w.Header().Set(ToolManifestSupportedHeader, ToolManifestSchemaV4)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(previous)

	client := NewRuntimeClient(server.URL, time.Second)
	v3 := &ToolManifest{Schema: ToolManifestSchemaV3, Tools: []ToolDefinition{{
		Name: "local.echo", Service: "harness", Source: "local", OperationClass: "write",
		Route: &ToolRoute{HarnessExecutor: &HarnessExecutorRoute{Executor: "harness", Registration: "echo"}},
	}}}
	if err := client.SyncTools(context.Background(), "test-token", v3); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(logs.String(), "upgraded"); n != 1 {
		t.Fatalf("deprecated-v3 log lines = %d, want 1: %q", n, logs.String())
	}
	if !strings.Contains(logs.String(), "v3") || !strings.Contains(logs.String(), "v4") {
		t.Fatalf("log line should name both schemas: %q", logs.String())
	}
	if strings.Contains(logs.String(), "test-token") || strings.Contains(logs.String(), "local.echo") {
		t.Fatalf("log line must not carry the token or tool names: %q", logs.String())
	}

	logs.Reset()
	v4 := &ToolManifest{Schema: ToolManifestSchemaV4, Tools: []ToolDefinition{{
		Name: "local.echo", Service: "harness", Source: "local", OperationClass: "write",
		Route: &ToolRoute{HarnessExecutor: &HarnessExecutorRoute{Executor: "harness", Registration: "echo"}},
	}}}
	if err := client.SyncTools(context.Background(), "test-token", v4); err != nil {
		t.Fatal(err)
	}
	if logs.Len() != 0 {
		t.Fatalf("v4 sync must not log an upgrade: %q", logs.String())
	}
}

func TestSyncToolsAcceptsNegotiatedV4Merge(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Accept"); got != "application/json, application/vnd.kei.tool-manifest.v4+json" {
			t.Fatalf("Accept = %q, want v4 media type", got)
		}
		var body ToolManifest
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		if body.Schema != ToolManifestSchemaV4 || string(body.SyncMode) != `"merge"` || len(body.Tools) != 1 || len(body.Tools[0].Plan) == 0 {
			t.Fatalf("v4 manifest not preserved: %+v", body)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set(ToolManifestProtocolHeader, ToolManifestSchemaV4)
		w.Header().Set(ToolManifestSupportedHeader, ToolManifestSchemaV3+", "+ToolManifestSchemaV4)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client := NewRuntimeClient(server.URL, time.Second)
	manifest := &ToolManifest{
		Schema:   ToolManifestSchemaV4,
		SyncMode: json.RawMessage(`"merge"`),
		Tools: []ToolDefinition{{
			Name: "github.get_issue", Service: "github", Source: "github", OperationClass: "read",
			RequiredCapabilities: []string{"issue.read"},
			ResourceTypes:        []KeiResourceType{{Type: "issue", ParentType: "repository"}},
			Route:                &ToolRoute{ConnectorBinding: &ConnectorBindingRoute{AgentID: "agent-1", ConnectorID: "connector-1"}},
			Plan:                 json.RawMessage(`{"args_schema":{},"context_schema":{},"operations":[]}`),
		}},
	}
	if err := client.SyncTools(context.Background(), "test-token", manifest); err != nil {
		t.Fatalf("negotiated v4 sync: %v", err)
	}
}

func TestSyncToolsV4RequiresExplicitProtocolAcknowledgment(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Accept"); got != "application/json, application/vnd.kei.tool-manifest.v4+json" {
			t.Fatalf("Accept = %q, want v4 media type", got)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	client := NewRuntimeClient(server.URL, time.Second)
	manifest := &ToolManifest{Schema: ToolManifestSchemaV4, Tools: []ToolDefinition{}}
	if err := client.SyncTools(context.Background(), "test-token", manifest); err == nil || !strings.Contains(err.Error(), "not explicitly negotiated") {
		t.Fatalf("SyncTools error = %v, want missing-v4-ack failure", err)
	}
}

func TestSyncToolsRejectsUnsupportedLocalProtocol(t *testing.T) {
	client := NewRuntimeClient("http://unused", time.Second)
	if err := client.SyncTools(context.Background(), "token", &ToolManifest{Schema: "kei.tool-manifest/v5"}); err == nil {
		t.Fatal("unsupported local protocol was sent")
	}
}

func TestSyncToolsConflictIsNonFatal(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusConflict)
		json.NewEncoder(w).Encode(map[string]string{"error": "ALREADY_EXISTS", "detail": "tool name conflict"})
	}))
	defer server.Close()

	client := NewRuntimeClient(server.URL, time.Second)
	manifest := &ToolManifest{Schema: ToolManifestSchemaV3, Tools: []ToolDefinition{
		{Name: "conflict.tool", Source: "test", RequiredCapabilities: []string{"r"}, ResourceTypes: []KeiResourceType{{Type: "r"}}, OperationClass: "read"},
	}}
	err := client.SyncTools(context.Background(), "test-token", manifest)
	if err == nil {
		t.Fatal("expected conflict error")
	}
	var syncErr *ToolSyncError
	if !as(err, &syncErr) || !syncErr.Conflict {
		t.Fatalf("unexpected error type: %T %v", err, err)
	}
}

func TestSyncTools500IsNonFatal(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()

	client := NewRuntimeClient(server.URL, time.Second)
	manifest := &ToolManifest{Schema: ToolManifestSchemaV3, Tools: []ToolDefinition{
		{Name: "err.tool", Source: "test", RequiredCapabilities: []string{"r"}, ResourceTypes: []KeiResourceType{{Type: "r"}}, OperationClass: "read"},
	}}
	err := client.SyncTools(context.Background(), "test-token", manifest)
	if err == nil {
		t.Fatal("expected error for 500")
	}
	var syncErr *ToolSyncError
	if !as(err, &syncErr) || syncErr.Conflict {
		t.Fatalf("unexpected error type: %T %v", err, err)
	}
}

func TestSyncTools400SurfacesCatalogBodyMessage(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{"message": "tool 'codex.shell' is missing a route"})
	}))
	defer server.Close()

	client := NewRuntimeClient(server.URL, time.Second)
	manifest := &ToolManifest{Schema: ToolManifestSchemaV3, Tools: []ToolDefinition{
		{Name: "codex.shell", Source: "test", RequiredCapabilities: []string{"r"}, ResourceTypes: []KeiResourceType{{Type: "r"}}, OperationClass: "read"},
	}}
	err := client.SyncTools(context.Background(), "test-token", manifest)
	if err == nil {
		t.Fatal("expected error for 400")
	}
	if !strings.Contains(err.Error(), "tool 'codex.shell' is missing a route") {
		t.Fatalf("400 error does not surface the catalog body message: %q", err.Error())
	}
}

func TestSyncToolsTransportError(t *testing.T) {
	client := NewRuntimeClient("http://127.0.0.1:1", time.Millisecond)
	manifest := &ToolManifest{Schema: ToolManifestSchemaV3, Tools: []ToolDefinition{
		{Name: "t", Source: "s", RequiredCapabilities: []string{"r"}, ResourceTypes: []KeiResourceType{{Type: "r"}}, OperationClass: "read"},
	}}
	err := client.SyncTools(context.Background(), "token", manifest)
	if err == nil || strings.Contains(err.Error(), "non-fatal") {
		t.Fatalf("expected transport error, got %v", err)
	}
}

func TestSyncToolManifestUnsetEnvSkips(t *testing.T) {
	cfg := Config{
		RuntimeControlPlaneURL: "http://control.example",
		RuntimeToken:           "kh_live_runtime_test_token_1234567890",
		ToolManifestPath:       "",
	}
	var stderr strings.Builder
	syncToolManifest(context.Background(), cfg, time.Second, NewRuntimeClient, &stderr)
	if stderr.Len() != 0 {
		t.Fatalf("expected no output when KEI_TOOL_MANIFEST is empty, got %q", stderr.String())
	}
}

func TestSyncToolManifestV4Negotiated(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Accept"); got != "application/json, application/vnd.kei.tool-manifest.v4+json" {
			t.Errorf("Accept = %q, want v4 negotiation", got)
		}
		var body ToolManifest
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode v4 body: %v", err)
		}
		if body.Schema != ToolManifestSchemaV4 || string(body.SyncMode) != `"merge"` || len(body.Tools) != 1 {
			t.Errorf("manifest = %+v, want v4 merge with one tool", body)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set(ToolManifestProtocolHeader, ToolManifestSchemaV4)
		w.Header().Set(ToolManifestSupportedHeader, ToolManifestSchemaV3+", "+ToolManifestSchemaV4)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	manifestPath := t.TempDir() + "/manifest.json"
	manifest := `{"schema":"kei.tool-manifest/v4","sync_mode":"merge","tools":[{"name":"local.echo","source":"local","operation_class":"write","service":"local","route":{"harness_executor":{"executor":"harness","registration":"echo"}}}]}`
	if err := os.WriteFile(manifestPath, []byte(manifest), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{RuntimeControlPlaneURL: server.URL, RuntimeToken: "test-token", ToolManifestPath: manifestPath}
	var stderr strings.Builder
	syncToolManifest(context.Background(), cfg, time.Second, NewRuntimeClient, &stderr)
	if stderr.Len() != 0 {
		t.Fatalf("v4 sync logged an error: %s", stderr.String())
	}
}

func TestSyncToolManifestMissingFile(t *testing.T) {
	cfg := Config{
		RuntimeControlPlaneURL: "http://control.example",
		RuntimeToken:           "kh_live_runtime_test_token_1234567890",
		ToolManifestPath:       "testdata/nonexistent.json",
	}
	var stderr strings.Builder
	syncToolManifest(context.Background(), cfg, time.Second, NewRuntimeClient, &stderr)
	if !strings.Contains(stderr.String(), "tool manifest") {
		t.Fatalf("expected manifest error on stderr, got %q", stderr.String())
	}
}

func TestSyncToolManifestHTTPErrorLoggedNonFatal(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()

	dir := t.TempDir()
	manifestPath := dir + "/manifest.json"
	if err := os.WriteFile(manifestPath, []byte(`{"schema":"kei.tool-manifest/v3","tools":[{"name":"test.tool","service":"test","source":"test","operation_class":"read","route":{"harness_executor":{"executor":"test","registration":"test.tool"}}}]}`), 0644); err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		RuntimeControlPlaneURL: server.URL,
		RuntimeToken:           "test-token",
		ToolManifestPath:       manifestPath,
	}
	var stderr strings.Builder
	syncToolManifest(context.Background(), cfg, time.Second, NewRuntimeClient, &stderr)
	if !strings.Contains(stderr.String(), "tool sync") {
		t.Fatalf("expected tool sync error on stderr, got %q", stderr.String())
	}
}

// as is a convenience wrapper for errors.As used in tests.
func as[T error](err error, target *T) bool {
	return errors.As(err, target)
}
