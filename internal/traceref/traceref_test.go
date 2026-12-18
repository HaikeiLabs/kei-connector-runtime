package traceref

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

const (
	schemaPath = "../../docs/contracts/trace_ref.json"
	goldenPath = "../../docs/contracts/golden/trace_ref.json"
	schemaID   = "https://schemas.haikeilabs.com/kei/trace-ref-v1.schema.json"
)

func compileSchema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	raw, err := os.ReadFile(schemaPath)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("schema is not JSON: %v", err)
	}
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	if err := c.AddResource(schemaID, doc); err != nil {
		t.Fatal(err)
	}
	s, err := c.Compile(schemaID)
	if err != nil {
		t.Fatalf("compile %s: %v", schemaPath, err)
	}
	return s
}

func decodeAny(t *testing.T, raw []byte) any {
	t.Helper()
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("decode %s: %v", raw, err)
	}
	return v
}

func v7(t *testing.T) uuid.UUID {
	t.Helper()
	id, err := uuid.NewV7()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// TestGoldenRoundTrips proves the Go type and the golden file agree field
// for field: decoding the golden and encoding it again gives the same JSON.
func TestGoldenRoundTrips(t *testing.T) {
	raw, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var ref TraceRef
	if err := dec.Decode(&ref); err != nil {
		t.Fatalf("golden does not decode into TraceRef: %v", err)
	}
	if err := ref.Validate(); err != nil {
		t.Fatalf("golden fails Validate: %v", err)
	}
	out, err := json.Marshal(ref)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := decodeAny(t, out), decodeAny(t, raw); !reflect.DeepEqual(got, want) {
		t.Fatalf("round trip differs:\n got %s\nwant %s", out, raw)
	}
}

func TestSchemaAcceptsGoldenAndEncodedRefs(t *testing.T) {
	s := compileSchema(t)
	raw, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Validate(decodeAny(t, raw)); err != nil {
		t.Fatalf("schema rejects the golden: %v", err)
	}
	root, err := json.Marshal(TraceRef{TraceSessionID: v7(t), AgentRunID: v7(t), Linkage: LinkageNone})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Validate(decodeAny(t, root)); err != nil {
		t.Fatalf("schema rejects an encoded root ref %s: %v", root, err)
	}
}

func TestSchemaRejectsWireRuleBreaks(t *testing.T) {
	s := compileSchema(t)
	base := map[string]any{
		"trace_session_id": "0193f6a2-7c1e-7b3a-9d2e-4f8a1c2b3d4e",
		"agent_run_id":     "0193f6a2-7c1f-7d10-8a11-2b3c4d5e6f70",
		"linkage":          "none",
	}
	cases := []struct {
		name  string
		patch map[string]any
		drop  string
	}{
		{name: "uppercase id", patch: map[string]any{"trace_session_id": "0193F6A2-7C1E-7B3A-9D2E-4F8A1C2B3D4E"}},
		{name: "version 4 id", patch: map[string]any{"agent_run_id": "6f1c2b3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"}},
		{name: "braced id", patch: map[string]any{"trace_session_id": "{0193f6a2-7c1e-7b3a-9d2e-4f8a1c2b3d4e}"}},
		{name: "wrong variant", patch: map[string]any{"trace_session_id": "0193f6a2-7c1e-7b3a-cd2e-4f8a1c2b3d4e"}},
		{name: "unknown linkage", patch: map[string]any{"linkage": "timing"}},
		{name: "unknown field", patch: map[string]any{"session_source": "harness"}},
		{name: "missing linkage", drop: "linkage"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := map[string]any{}
			for k, v := range base {
				doc[k] = v
			}
			for k, v := range tc.patch {
				doc[k] = v
			}
			delete(doc, tc.drop)
			raw, _ := json.Marshal(doc)
			if err := s.Validate(decodeAny(t, raw)); err == nil {
				t.Fatalf("schema accepted %s", raw)
			}
		})
	}
}

func TestValidate(t *testing.T) {
	v4 := uuid.New()
	parentV4 := uuid.New()
	parentV7 := v7(t)
	cases := []struct {
		name    string
		ref     TraceRef
		wantErr string
	}{
		{name: "root run", ref: TraceRef{TraceSessionID: v7(t), AgentRunID: v7(t), Linkage: LinkageNone}},
		{name: "subagent run", ref: TraceRef{TraceSessionID: v7(t), AgentRunID: v7(t), ParentAgentRunID: &parentV7, Linkage: LinkageHook}},
		{name: "v4 session id", ref: TraceRef{TraceSessionID: v4, AgentRunID: v7(t), Linkage: LinkageNone}, wantErr: "trace_session_id"},
		{name: "nil run id", ref: TraceRef{TraceSessionID: v7(t), Linkage: LinkageNone}, wantErr: "agent_run_id"},
		{name: "v4 parent", ref: TraceRef{TraceSessionID: v7(t), AgentRunID: v7(t), ParentAgentRunID: &parentV4, Linkage: LinkageSDK}, wantErr: "parent_agent_run_id"},
		{name: "unknown linkage", ref: TraceRef{TraceSessionID: v7(t), AgentRunID: v7(t), Linkage: "timing"}, wantErr: "linkage"},
		{name: "native fields at their limits", ref: TraceRef{TraceSessionID: v7(t), AgentRunID: v7(t), ParentAgentRunID: &parentV7, Linkage: LinkageHook, NativeAgentID: strings.Repeat("a", MaxNativeAgentID), AgentType: strings.Repeat("t", MaxAgentType)}},
		{name: "native_agent_id over the schema limit", ref: TraceRef{TraceSessionID: v7(t), AgentRunID: v7(t), ParentAgentRunID: &parentV7, Linkage: LinkageHook, NativeAgentID: strings.Repeat("a", MaxNativeAgentID+1)}, wantErr: "native_agent_id"},
		{name: "agent_type over the schema limit", ref: TraceRef{TraceSessionID: v7(t), AgentRunID: v7(t), ParentAgentRunID: &parentV7, Linkage: LinkageHook, AgentType: strings.Repeat("t", MaxAgentType+1)}, wantErr: "agent_type"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.ref.Validate()
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("Validate: %v", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Fatalf("Validate error = %v, want one naming %s", err, tc.wantErr)
			}
		})
	}
}

func TestWithoutSubagentFields(t *testing.T) {
	ref := TraceRef{TraceSessionID: v7(t), AgentRunID: v7(t), Linkage: LinkageHook, NativeAgentID: "a1", AgentType: "Explore", Traceparent: "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"}
	got := ref.WithoutSubagentFields()
	if got.NativeAgentID != "" || got.AgentType != "" {
		t.Fatalf("WithoutSubagentFields kept %q/%q", got.NativeAgentID, got.AgentType)
	}
	got.NativeAgentID, got.AgentType = ref.NativeAgentID, ref.AgentType
	if got != ref {
		t.Fatalf("WithoutSubagentFields changed other fields: %+v vs %+v", got, ref)
	}
}

func TestSchemaFileIsTheContractsCopy(t *testing.T) {
	// The schema lives once, in docs/contracts; guard against a second copy
	// drifting inside the package.
	matches, _ := filepath.Glob("*.json")
	if len(matches) != 0 {
		t.Fatalf("schema copies inside internal/traceref: %v", matches)
	}
}

// ParseID applies the §1 wire rule to an ID received from the catalog
// (canonical_sessions, canonical_runs).
func TestParseID(t *testing.T) {
	good := v7(t).String()
	for _, tc := range []struct {
		in string
		ok bool
	}{
		{good, true},
		{strings.ToUpper(good), false},
		{"{" + good + "}", false},
		{"urn:uuid:" + good, false},
		{strings.ReplaceAll(good, "-", ""), false},
		{uuid.NewString(), false},
		{"", false},
		{"not-a-uuid", false},
	} {
		id, err := ParseID(tc.in)
		if tc.ok && (err != nil || id.String() != tc.in) {
			t.Errorf("ParseID(%q) = %v, %v; want it accepted", tc.in, id, err)
		}
		if !tc.ok && err == nil {
			t.Errorf("ParseID(%q) accepted an ID that breaks the wire rule", tc.in)
		}
	}
}
