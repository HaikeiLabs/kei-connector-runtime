package connectorruntime

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/pkg/policybundle"
)

const (
	bundleSchemaFile = "docs/contracts/policy-bundle-v2.schema.json"
	setSchemaFile    = "docs/contracts/policy-set-v2.schema.json"
)

// countingFS counts how often a schema file is opened.
type countingFS struct {
	fs.FS
	opens atomic.Int64
}

func (c *countingFS) Open(name string) (fs.File, error) {
	c.opens.Add(1)
	return c.FS.Open(name)
}

// schemaTestBundles returns a valid bundle and two invalid ones: a field the
// schema doesn't know, and a required field that is missing.
func schemaTestBundles(t *testing.T) (valid, unknownField, missingField []byte) {
	t.Helper()
	valid, err := os.ReadFile(filepath.Join("pkg", "policybundle", "testdata", "catalog-v2-bundle.json"))
	if err != nil {
		t.Fatal(err)
	}
	with := func(change func(map[string]any)) []byte {
		var doc map[string]any
		if err := json.Unmarshal(valid, &doc); err != nil {
			t.Fatal(err)
		}
		change(doc)
		out, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	return valid,
		with(func(doc map[string]any) { doc["surprise"] = true }),
		with(func(doc map[string]any) { delete(doc, "audience") })
}

// Compiling the schemas takes longer than anything else in a decision, so it
// happens once per validator, also when the first callers arrive together.
func TestBundleSchemaIsCompiledOnce(t *testing.T) {
	valid, unknownField, _ := schemaTestBundles(t)
	files := &countingFS{FS: policySchemas}
	validate := newBundleV2SchemaValidator(files)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 5 {
				if err := validate(valid); err != nil {
					t.Errorf("valid bundle refused: %v", err)
				}
				if validate(unknownField) == nil {
					t.Error("invalid bundle accepted")
				}
			}
		})
	}
	wg.Wait()
	if got := files.opens.Load(); got != 2 {
		t.Errorf("the two schema files were opened %d times, want 2", got)
	}
}

// Each answer depends only on the bundle given, never on the one before.
func TestBundleSchemaAnswersAreIndependent(t *testing.T) {
	valid, unknownField, missingField := schemaTestBundles(t)
	bundles := []struct {
		name string
		raw  []byte
		want string // part of the error; "" means accepted
	}{
		{"valid", valid, ""},
		{"unknown field", unknownField, "additional properties 'surprise' not allowed"},
		{"missing field", missingField, "missing property 'audience'"},
		{"not JSON", []byte(`{`), "unexpected end of JSON input"},
	}
	for _, first := range bundles {
		for _, second := range bundles {
			t.Run(first.name+" then "+second.name, func(t *testing.T) {
				validate := newBundleV2SchemaValidator(policySchemas)
				for i, b := range []struct{ name, want string }{{first.name, first.want}, {second.name, second.want}} {
					raw := [][]byte{first.raw, second.raw}[i]
					err := validate(raw)
					if (err == nil) != (b.want == "") || (err != nil && !strings.Contains(err.Error(), b.want)) {
						t.Errorf("call %d, %s: got %v, want %q", i+1, b.name, err, b.want)
					}
				}
			})
		}
	}
}

// A schema that can't be used refuses every bundle on every call, not only on
// the first one.
func TestBrokenBundleSchemaRefusesEveryCall(t *testing.T) {
	valid, unknownField, _ := schemaTestBundles(t)
	good := func(name string) *fstest.MapFile {
		data, err := policySchemas.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return &fstest.MapFile{Data: data}
	}
	for name, files := range map[string]fstest.MapFS{
		"bundle schema missing":          {setSchemaFile: good(setSchemaFile)},
		"set schema missing":             {bundleSchemaFile: good(bundleSchemaFile)},
		"bundle schema is not JSON":      {bundleSchemaFile: {Data: []byte(`{"type":`)}, setSchemaFile: good(setSchemaFile)},
		"set schema is not JSON":         {bundleSchemaFile: good(bundleSchemaFile), setSchemaFile: {Data: []byte(`{`)}},
		"bundle schema does not compile": {bundleSchemaFile: {Data: []byte(`{"type":12}`)}, setSchemaFile: good(setSchemaFile)},
	} {
		t.Run(name, func(t *testing.T) {
			validate := newBundleV2SchemaValidator(files)
			for call := 1; call <= 3; call++ {
				if validate(valid) == nil {
					t.Errorf("call %d accepted a valid bundle without a usable schema", call)
				}
				if validate(unknownField) == nil {
					t.Errorf("call %d accepted an invalid bundle", call)
				}
			}
			var accepted atomic.Int64
			var wg sync.WaitGroup
			for range 8 {
				wg.Go(func() {
					if validate(valid) == nil {
						accepted.Add(1)
					}
				})
			}
			wg.Wait()
			if n := accepted.Load(); n > 0 {
				t.Errorf("%d of 8 calls at once accepted a bundle", n)
			}
		})
	}
}

// BenchmarkBundleCheck is the full validation that every decision repeats.
func BenchmarkBundleCheck(b *testing.B) {
	for _, policies := range []int{1, 250} {
		raw := bundleWithPolicies(b, policies)
		b.Run(fmt.Sprintf("%dKB", len(raw)/1000), func(b *testing.B) {
			for b.Loop() {
				if _, err := policybundle.Validate(raw, "inst-fixture-0001", "org-fixture-0001", "ws-fixture-0001", 0, time.Now().UTC()); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// bundleWithPolicies repeats the test bundle's one tool policy under n ids.
func bundleWithPolicies(b *testing.B, n int) []byte {
	b.Helper()
	var doc map[string]any
	if err := json.Unmarshal(connectorTestBundle(b), &doc); err != nil {
		b.Fatal(err)
	}
	set := doc["policy_set"].(map[string]any)
	first := set["tool_policies"].([]any)[0].(map[string]any)
	policies := make([]any, n)
	for i := range policies {
		next := map[string]any{}
		for k, v := range first {
			next[k] = v
		}
		next["policy_id"] = fmt.Sprintf("pol-%04d", i)
		policies[i] = next
	}
	set["tool_policies"] = policies
	raw, err := json.Marshal(doc)
	if err != nil {
		b.Fatal(err)
	}
	return raw
}
