package connectorruntime

import (
	"embed"
	"encoding/json"
	"io/fs"
	"sync"

	bundle "github.com/HaikeiLabs/kei-connector-contracts/bundle"
	"github.com/HaikeiLabs/kei-connector-runtime/pkg/policybundle"
	jsonschema "github.com/santhosh-tekuri/jsonschema/v6"
)

//go:embed docs/contracts/policy-bundle-v2.schema.json docs/contracts/policy-set-v2.schema.json
var policySchemas embed.FS

var validatePolicyBundleV2Schema = newBundleV2SchemaValidator(policySchemas)

func init() {
	policybundle.SetV2SchemaValidator(validatePolicyBundleV2Schema)
	bundle.SetPlanValidator(policybundle.ValidateV2Plan)
}

// newBundleV2SchemaValidator returns a check of a bundle against the schemas
// in files. The schemas are compiled on the first call and kept, because every
// decision validates the bundle and compiling costs far more than validating a
// small one. A compile error is kept too, so an unusable schema refuses every
// bundle. Nothing about a bundle is kept.
func newBundleV2SchemaValidator(files fs.FS) func([]byte) error {
	compiled := sync.OnceValues(func() (*jsonschema.Schema, error) { return compileBundleV2Schema(files) })
	return func(raw []byte) error {
		schema, err := compiled()
		if err != nil {
			return err
		}
		var doc any
		if err := json.Unmarshal(raw, &doc); err != nil {
			return err
		}
		return schema.Validate(doc)
	}
}

func compileBundleV2Schema(files fs.FS) (*jsonschema.Schema, error) {
	load := func(name string) (any, error) {
		b, err := fs.ReadFile(files, "docs/contracts/"+name)
		if err != nil {
			return nil, err
		}
		var doc any
		if err := json.Unmarshal(b, &doc); err != nil {
			return nil, err
		}
		return doc, nil
	}
	bundleDoc, err := load("policy-bundle-v2.schema.json")
	if err != nil {
		return nil, err
	}
	setDoc, err := load("policy-set-v2.schema.json")
	if err != nil {
		return nil, err
	}
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	if err := c.AddResource("https://schemas.haikeilabs.com/kei/policy-set-v2.schema.json", setDoc); err != nil {
		return nil, err
	}
	if err := c.AddResource("https://schemas.haikeilabs.com/kei/policy-bundle-v2.schema.json", bundleDoc); err != nil {
		return nil, err
	}
	return c.Compile("https://schemas.haikeilabs.com/kei/policy-bundle-v2.schema.json")
}
