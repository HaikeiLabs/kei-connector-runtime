package loginkeychain

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// TestTokenUsesTheLoginAddressNotTheControlPlane proves the token is read under
// the host kei login stored it with — the API/login address — and not under the
// control-plane host. kei login saves under api.haikeilabs.com while the runtime
// talks to runtime.haikeilabs.com, so the login address must be its own value.
func TestTokenUsesTheLoginAddressNotTheControlPlane(t *testing.T) {
	const loginHost = "api.haikeilabs.com"
	const controlPlaneHost = "runtime.haikeilabs.com"
	fk := &fakeKeyring{entries: map[string]string{
		"kei\x00" + loginHost: "made-up-login-token",
	}}
	// The keychain is built with the login address.
	kc := New(Options{ServerURL: "https://" + loginHost, KeyringGet: fk.get, HomeDir: t.TempDir()})
	got, err := kc.Token()
	if err != nil || got != "made-up-login-token" {
		t.Fatalf("Token() for the login host = %q, %v; want the login token", got, err)
	}

	// Built with the control-plane address instead, the same store has nothing:
	// that is the production bug this guards against.
	wrong := New(Options{ServerURL: "https://" + controlPlaneHost, KeyringGet: fk.get, HomeDir: t.TempDir()})
	if _, err := wrong.Token(); !errors.Is(err, ErrNoToken) {
		t.Fatalf("Token() for the control-plane host = %v, want ErrNoToken", err)
	}
}

// TestTokenRefusesAFileOthersCanReach refuses a fallback token file that is
// group/other readable or writable, as the CLI writes it 0600.
func TestTokenRefusesAFileOthersCanReach(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix file modes")
	}
	for _, mode := range []os.FileMode{0o644, 0o666, 0o604, 0o620} {
		home := t.TempDir()
		dir := filepath.Join(home, ".config", "kei", "tokens")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, "catalog.example.com")
		if err := os.WriteFile(p, []byte("file-token"), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		empty := &fakeKeyring{entries: map[string]string{}}
		kc := New(Options{ServerURL: "https://catalog.example.com", KeyringGet: empty.get, HomeDir: home})
		if _, err := kc.Token(); !errors.Is(err, ErrNoToken) {
			t.Fatalf("mode %o: Token() err = %v, want ErrNoToken (refuse a reachable file)", mode, err)
		}
	}
}

// TestTokenRefusesASymlinkedFile refuses a fallback file that is a symlink.
func TestTokenRefusesASymlinkedFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix symlinks")
	}
	home := t.TempDir()
	dir := filepath.Join(home, ".config", "kei", "tokens")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(home, "real-token")
	if err := os.WriteFile(target, []byte("file-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "catalog.example.com")); err != nil {
		t.Fatal(err)
	}
	empty := &fakeKeyring{entries: map[string]string{}}
	kc := New(Options{ServerURL: "https://catalog.example.com", KeyringGet: empty.get, HomeDir: home})
	if _, err := kc.Token(); !errors.Is(err, ErrNoToken) {
		t.Fatalf("Token() for a symlinked file = %v, want ErrNoToken", err)
	}
}

// TestTokenAcceptsA0600File keeps the happy path working.
func TestTokenAcceptsA0600File(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, ".config", "kei", "tokens")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "catalog.example.com"), []byte("file-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	empty := &fakeKeyring{entries: map[string]string{}}
	kc := New(Options{ServerURL: "https://catalog.example.com", KeyringGet: empty.get, HomeDir: home})
	if got, err := kc.Token(); err != nil || got != "file-token" {
		t.Fatalf("Token() = %q, %v; want file-token from a 0600 file", got, err)
	}
}
