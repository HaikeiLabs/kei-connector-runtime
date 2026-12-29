//go:build windows

package loginkeychain

import "os"

// ownedAndPrivate is a no-op on Windows, whose file permissions do not map to
// the unix owner/mode model; the keychain is the primary store there.
func ownedAndPrivate(os.FileInfo) error { return nil }
