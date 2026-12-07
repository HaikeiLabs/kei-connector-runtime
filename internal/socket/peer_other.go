//go:build !linux && !darwin

package socket

import "errors"

func socketPeerUID(int) (int, error) {
	return 0, errors.New("peer credentials are not supported on this platform")
}
