package run

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/auditcrypto"
)

type fixedResolver struct{ value string }

func (r fixedResolver) Resolve(context.Context, string, string) (string, string, error) {
	return r.value, "", nil
}

// TestRunArgumentsAppearOnlyEncrypted covers the runs that start a child,
// which need a credential: whatever the result, the child's arguments are in
// the record's args_ciphertext and in nothing else that run writes. The runs
// that are refused are covered with the compiled binary.
func TestRunArgumentsAppearOnlyEncrypted(t *testing.T) {
	var random [16]byte
	_, _ = rand.Read(random[:])
	canary := "canary" + hex.EncodeToString(random[:])
	root := t.TempDir()
	t.Setenv("HOME", root)
	t.Setenv("TMPDIR", root)
	t.Chdir(root)
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	for _, withKey := range []bool{true, false} {
		recipients := []auditcrypto.Recipient{}
		if withKey {
			recipients = append(recipients, auditcrypto.Recipient{KeyID: "customer-1", PublicKey: identity.Recipient().String(), Kind: "customer"})
		}
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{"recipients": recipients, "expires_at": time.Now().Add(time.Hour).Format(time.RFC3339)})
		}))
		for _, exit := range []int{0, 1, 127} {
			for _, appendErr := range []error{nil, errors.New("disk full")} {
				var stdout, stderr bytes.Buffer
				var record []byte
				cfg := Config{RuntimeToken: "test-token", SessionID: "ks_test", AuditCrypto: auditcrypto.NewProvider(server.URL, "test-token"),
					AppendAudit: func(b []byte) error { record = b; return appendErr }}
				started := false
				code := runCommand([]string{"--", "tool", canary, "--flag=" + canary}, &stdout, &stderr, cfg,
					[]string{"TOOL_TOKEN=kei://connectors/connector-1/token"}, fixedResolver{"made-up-value"},
					func(_ string, argv, _ []string) int { started = len(argv) == 3; return exit })
				if code != exit || !started || record == nil {
					t.Fatalf("exit %d, started %v, record %s", code, started, record)
				}
				if all := stdout.String() + stderr.String() + string(record); strings.Contains(all, canary) {
					t.Errorf("exit %d: the arguments are readable: %s", exit, all)
				}
				var got runAuditEvent
				if err := json.Unmarshal(record, &got); err != nil {
					t.Fatal(err)
				}
				if got.Command != "tool" || got.Outcome == "" || got.ArgsDigest == "" || got.ObservedAt.IsZero() {
					t.Errorf("record without its readable fields: %s", record)
				}
				if !withKey {
					if got.ArgsCiphertext != "" {
						t.Errorf("ciphertext without a customer key: %s", record)
					}
					continue
				}
				plain, err := auditcrypto.Decrypt(got.ArgsCiphertext, identity)
				if err != nil || strings.Count(string(plain), canary) != 2 {
					t.Errorf("the customer key does not recover the arguments: %v", err)
				}
			}
		}
		server.Close()
	}
	err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err == nil && path != root {
			t.Errorf("run left a file: %s", entry.Name())
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}
