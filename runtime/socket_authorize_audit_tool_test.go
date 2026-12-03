package runtime

import (
	"encoding/json"
	"testing"

	"github.com/HaikeiLabs/kei-connector-runtime/pkg/pdp"
)

// An authorize request that names both a harness tool and a connector must
// keep the harness tool name in tool_name and carry the connector in separate
// fields, so two different tools targeting the same connector stay
// distinguishable in the audit.
func TestConnectorAuthorizeAuditKeepsToolName(t *testing.T) {
	local := &LocalPDP{Sessions: pdp.NewSessions()}
	event := local.decisionEventJSON(socketAuthorizeRequest{
		Tool:      "pg_query",
		Connector: &socketAuthorizeConnector{ConnectorID: "conn-1", Capability: "database.query"},
	}, pdp.DefaultSession, pdp.Decision{Allow: true}, "")

	var decoded struct {
		ToolName            string  `json:"tool_name"`
		ConnectorID         *string `json:"connector_id"`
		ConnectorCapability *string `json:"connector_capability"`
	}
	if err := json.Unmarshal(event, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.ToolName != "pg_query" {
		t.Fatalf("tool_name = %q, want the harness tool name pg_query", decoded.ToolName)
	}
	if decoded.ConnectorID == nil || *decoded.ConnectorID != "conn-1" {
		t.Fatalf("connector_id = %v, want conn-1", decoded.ConnectorID)
	}
	if decoded.ConnectorCapability == nil || *decoded.ConnectorCapability != "database.query" {
		t.Fatalf("connector_capability = %v, want database.query", decoded.ConnectorCapability)
	}
}

// The credential-release path funnels through the same decision event: the
// harness tool name must survive there too.
func TestConnectorReleaseAuditKeepsToolName(t *testing.T) {
	local := &LocalPDP{Sessions: pdp.NewSessions()}
	event := local.decisionEventJSON(socketAuthorizeRequest{
		Tool:      "pg_admin",
		Connector: &socketAuthorizeConnector{ConnectorID: "conn-1", Capability: "database.query"},
	}, pdp.DefaultSession, pdp.Decision{Allow: true}, "secret_store")

	var decoded struct {
		ToolName            string  `json:"tool_name"`
		ConnectorID         *string `json:"connector_id"`
		ConnectorCapability *string `json:"connector_capability"`
	}
	if err := json.Unmarshal(event, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.ToolName != "pg_admin" {
		t.Fatalf("tool_name = %q, want the harness tool name pg_admin", decoded.ToolName)
	}
	if decoded.ConnectorID == nil || *decoded.ConnectorID != "conn-1" {
		t.Fatalf("connector_id = %v, want conn-1", decoded.ConnectorID)
	}
}

// A request that never named a harness tool keeps the connector form in
// tool_name: connector calls stay queryable as a class and tool_name stays
// non-empty.
func TestConnectorAuthorizeWithoutToolKeepsConnectorToolName(t *testing.T) {
	local := &LocalPDP{Sessions: pdp.NewSessions()}
	event := local.decisionEventJSON(socketAuthorizeRequest{
		Connector: &socketAuthorizeConnector{ConnectorID: "conn-1", Capability: "database.query"},
	}, pdp.DefaultSession, pdp.Decision{Allow: true}, "")

	var decoded struct {
		ToolName    string  `json:"tool_name"`
		ConnectorID *string `json:"connector_id"`
	}
	if err := json.Unmarshal(event, &decoded); err != nil {
		t.Fatal(err)
	}
	if want := "connector:conn-1/database.query"; decoded.ToolName != want {
		t.Fatalf("tool_name = %q, want %q", decoded.ToolName, want)
	}
	if decoded.ConnectorID == nil || *decoded.ConnectorID != "conn-1" {
		t.Fatalf("connector_id = %v, want conn-1", decoded.ConnectorID)
	}
}

// A plain tool request (no connector) must not grow connector fields.
func TestPlainToolAuthorizeAuditHasNoConnectorFields(t *testing.T) {
	local := &LocalPDP{Sessions: pdp.NewSessions()}
	event := local.decisionEventJSON(socketAuthorizeRequest{
		Tool: "pg_query",
	}, pdp.DefaultSession, pdp.Decision{Allow: true}, "")

	var decoded map[string]any
	if err := json.Unmarshal(event, &decoded); err != nil {
		t.Fatal(err)
	}
	if _, ok := decoded["connector_id"]; ok {
		t.Fatalf("connector_id present on a plain tool request: %s", event)
	}
	if _, ok := decoded["connector_capability"]; ok {
		t.Fatalf("connector_capability present on a plain tool request: %s", event)
	}
	if decoded["tool_name"] != "pg_query" {
		t.Fatalf("tool_name = %v, want pg_query", decoded["tool_name"])
	}
}
