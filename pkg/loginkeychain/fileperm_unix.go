//go:build !windows

package loginkeychain

import (
	"errors"
	"os"
	"syscall"
)

// ownedAndPrivate refuses a token file that others can read or write, or that
// belongs to another user. The CLI writes it 0600.
func ownedAndPrivate(info os.FileInfo) error {
	if info.Mode().Perm()&0o077 != 0 {
		return errors.New("login token file is accessible to other users")
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && uint64(st.Uid) != uint64(os.Getuid()) {
		return errors.New("login token file belongs to another user")
	}
	return nil
}
