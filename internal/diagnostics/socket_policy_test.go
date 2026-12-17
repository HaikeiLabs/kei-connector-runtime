package diagnostics

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestFirstPartyEnabledFromSocketReadsCachedPolicy(t *testing.T) {
	tempDir, err := os.MkdirTemp("/tmp", "diag-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tempDir)
	socketPath := filepath.Join(tempDir, "runtime.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/diagnostics/config" || r.Method != http.MethodGet {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		fmt.Fprint(w, `{"first_party_diagnostics_enabled":true}`)
	}))
	server.Listener = listener
	server.Start()
	defer server.Close()

	enabled, err := FirstPartyEnabledFromSocket(context.Background(), socketPath, "runtime-test-token")
	if err != nil || !enabled {
		t.Fatalf("socket policy = %v, %v; want enabled", enabled, err)
	}
}

func TestFirstPartyEnabledFromSocketFailsClosed(t *testing.T) {
	if enabled, err := FirstPartyEnabledFromSocket(context.Background(), "", "token"); err == nil || enabled {
		t.Fatalf("missing socket enabled diagnostics: %v, %v", enabled, err)
	}
	if enabled, err := FirstPartyEnabledFromSocket(context.Background(), filepath.Join(t.TempDir(), "missing.sock"), "token"); err == nil || enabled {
		t.Fatalf("missing daemon enabled diagnostics: %v, %v", enabled, err)
	}
}
