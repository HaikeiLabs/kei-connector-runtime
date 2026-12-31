package loginkeychain

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// fakeKeyring records Get calls and answers from a map keyed by
// "service\x00account". A missing entry returns an error, as the real OS
// keychain does, so the fallback chain can be exercised without ever touching
// this Mac's keychain.
type fakeKeyring struct {
	entries map[string]string
	gets    []string
}

func (f *fakeKeyring) get(service, account string) (string, error) {
	f.gets = append(f.gets, service+"|"+account)
	if v, ok := f.entries[service+"\x00"+account]; ok {
		return v, nil
	}
	return "", errors.New("not found")
}

func TestTokenReadsCurrentKeychainServiceByHost(t *testing.T) {
	fk := &fakeKeyring{entries: map[string]string{
		"kei\x00catalog.example.com": "made-up-token",
	}}
	kc := New(Options{
		ServerURL:  "https://catalog.example.com/",
		KeyringGet: fk.get,
		HomeDir:    t.TempDir(), // no token file present
	})
	got, err := kc.Token()
	if err != nil {
		t.Fatalf("Token() error = %v, want nil", err)
	}
	if got != "made-up-token" {
		t.Fatalf("Token() = %q, want the made-up token", got)
	}
}

func TestTokenFallsBackToLegacyServiceThenFile(t *testing.T) {
	// Legacy keychain service only.
	fk := &fakeKeyring{entries: map[string]string{
		"kei-cli\x00catalog.example.com": "legacy-token",
	}}
	kc := New(Options{ServerURL: "https://catalog.example.com", KeyringGet: fk.get, HomeDir: t.TempDir()})
	got, err := kc.Token()
	if err != nil || got != "legacy-token" {
		t.Fatalf("legacy Token() = %q, %v; want legacy-token", got, err)
	}

	// Neither keychain service, but a fallback file under ~/.config/kei/tokens/.
	home := t.TempDir()
	dir := filepath.Join(home, ".config", "kei", "tokens")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "catalog.example.com"), []byte("file-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	empty := &fakeKeyring{entries: map[string]string{}}
	kc = New(Options{ServerURL: "https://catalog.example.com", KeyringGet: empty.get, HomeDir: home})
	got, err = kc.Token()
	if err != nil || got != "file-token" {
		t.Fatalf("file Token() = %q, %v; want file-token", got, err)
	}
	// It must have tried both the current and the legacy service first.
	if len(empty.gets) != 2 || empty.gets[0] != "kei|catalog.example.com" || empty.gets[1] != "kei-cli|catalog.example.com" {
		t.Fatalf("keyring lookups = %v, want [kei, kei-cli] by host before the file", empty.gets)
	}
}

func TestTokenReturnsErrNoTokenWhenNothingStored(t *testing.T) {
	empty := &fakeKeyring{entries: map[string]string{}}
	kc := New(Options{ServerURL: "https://catalog.example.com", KeyringGet: empty.get, HomeDir: t.TempDir()})
	_, err := kc.Token()
	if !errors.Is(err, ErrNoToken) {
		t.Fatalf("Token() error = %v, want ErrNoToken", err)
	}
}
