package runtime

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestConnectorLocationsPagesAndConditionalRefresh(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/runtime/connector-credential-locations" || r.Header.Get("Authorization") != "Bearer installation-token" {
			t.Error("unexpected request")
			w.WriteHeader(400)
			return
		}
		if r.Header.Get("If-None-Match") == `"v1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		if r.URL.Query().Get("page_token") == "" {
			fmt.Fprint(w, `{"connector_credential_locations":[{"connector_id":"a","field":"api_key","credential_source":"delivered","secret_backend":"aws-secrets-manager","secret_ref":"secret-a","generation":3}],"next_page_token":"next"}`)
			return
		}
		fmt.Fprint(w, `{"connector_credential_locations":[{"connector_id":"b","field":"api_key","credential_source":"reference","secret_backend":"azure-key-vault","secret_ref":"secret-b"}],"next_page_token":""}`)
	}))
	defer server.Close()
	client := NewConnectorCredentialLocationsClient(server.URL, "installation-token", time.Second)
	rows, tag, unchanged, err := client.List(context.Background(), "")
	if err != nil || unchanged || tag != `"v1"` || len(rows) != 2 || rows[1].ConnectorID != "b" {
		t.Fatalf("initial list failed: rows=%d unchanged=%v err=%v", len(rows), unchanged, err)
	}
	_, _, unchanged, err = client.List(context.Background(), tag)
	if err != nil || !unchanged {
		t.Fatalf("conditional list: unchanged=%v err=%v", unchanged, err)
	}
}
