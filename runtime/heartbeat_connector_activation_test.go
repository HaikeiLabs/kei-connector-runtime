package runtime

import (
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"
)

func TestHeartbeatOmitsConnectorActivations(t *testing.T) {
	client := &scriptedHeartbeatClient{results: []error{nil}}
	loop := testLoop(client, io.Discard)
	if failure := loop.Tick(context.Background()); failure != nil {
		t.Fatal(failure)
	}
	data, err := json.Marshal(client.reports[0])
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "connector_activations") {
		t.Fatalf("heartbeat payload = %s", data)
	}
}
