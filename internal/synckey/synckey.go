// Package synckey resolves the credential-sync private key from a key file or
// the deprecated environment variable, without ever logging the key value.
package synckey

import (
	"fmt"
	"io"
	"os"
	"strings"
)

const (
	EnvKey  = "KEI_CREDENTIAL_SYNC_PRIVATE_KEY"
	EnvFile = "KEI_CREDENTIAL_SYNC_PRIVATE_KEY_FILE"
)

const deprecationWarning = "WARN " + EnvKey + " is deprecated; set " + EnvFile +
	" to a file with 0400 or 0600 permissions instead (the environment variable is readable by every process of the same user)\n"

// Configured reports whether a sync key is configured in any form.
func Configured(envKey, path string) bool { return envKey != "" || path != "" }

// Resolve returns the credential-sync private key. A key file wins over the
// environment variable; whenever the environment variable is used it emits a
// deprecation warning on warn. The key file must be a regular file with
// owner-only permissions (0400 or 0600); anything else is refused so a
// same-user process cannot read the key from a world- or group-readable path.
// The key value is never written to warn and never appears in an error.
func Resolve(envKey, path string, warn io.Writer) (string, error) {
	if path != "" {
		key, err := readKeyFile(path)
		if err != nil {
			return "", err
		}
		if envKey != "" {
			fmt.Fprint(warn, deprecationWarning)
		}
		return key, nil
	}
	if envKey != "" {
		fmt.Fprint(warn, deprecationWarning)
		return envKey, nil
	}
	return "", nil
}

func readKeyFile(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("%s: %w", EnvFile, err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%s must be a regular file", EnvFile)
	}
	if perm := info.Mode().Perm(); perm != 0o400 && perm != 0o600 {
		return "", fmt.Errorf("%s must have 0400 or 0600 permissions (owner-only), got %04o", EnvFile, perm)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("%s: %w", EnvFile, err)
	}
	key := strings.TrimSpace(string(data))
	if key == "" {
		return "", fmt.Errorf("%s is empty", EnvFile)
	}
	return key, nil
}
