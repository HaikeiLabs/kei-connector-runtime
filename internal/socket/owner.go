package socket

import (
	"errors"
	"log/slog"
	"net"
	"syscall"
)

// OwnerOnly returns a listener that accepts only connections whose peer runs
// as uid, as reported by the OS. It closes any other connection, and any whose
// peer cannot be checked, before a byte is read.
func OwnerOnly(l net.Listener, uid int) net.Listener {
	return &ownerListener{Listener: l, uid: uid, peerUID: peerUID}
}

type ownerListener struct {
	net.Listener
	uid     int
	peerUID func(net.Conn) (int, error)
}

func (l *ownerListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		uid, err := l.peerUID(conn)
		if err == nil && uid == l.uid {
			return conn, nil
		}
		slog.Warn("runtime_unix_peer_refused", "checked", err == nil)
		_ = conn.Close()
	}
}

// peerUID is the effective uid of the process that opened conn.
func peerUID(conn net.Conn) (int, error) {
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return 0, errors.New("connection has no peer credentials")
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return 0, err
	}
	var uid int
	var credErr error
	if err := raw.Control(func(fd uintptr) { uid, credErr = socketPeerUID(int(fd)) }); err != nil {
		return 0, err
	}
	return uid, credErr
}
