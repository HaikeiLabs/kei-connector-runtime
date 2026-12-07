package socket

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// dialOwnerOnly serves one byte per accepted connection on an owner-only
// listener and reports whether a dial from this process was served.
func dialOwnerOnly(t *testing.T, uid int, peer func(net.Conn) (int, error)) bool {
	t.Helper()
	path := filepath.Join(shortTempDir(t), "runtime.sock")
	inner, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	listener := OwnerOnly(inner, uid).(*ownerListener)
	if peer != nil {
		listener.peerUID = peer
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_, _ = conn.Write([]byte("k"))
			_ = conn.Close()
		}
	}()
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	n, err := conn.Read(make([]byte, 1))
	if errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("connection was neither served nor closed")
	}
	return n == 1
}

func TestOwnerOnlyServesTheOwner(t *testing.T) {
	if !dialOwnerOnly(t, os.Geteuid(), nil) {
		t.Fatal("the owner's connection was refused")
	}
}

func TestOwnerOnlyRefusesAnotherUID(t *testing.T) {
	if dialOwnerOnly(t, os.Geteuid()+1, nil) {
		t.Fatal("a connection from another uid was served")
	}
}

func TestOwnerOnlyRefusesAnUncheckablePeer(t *testing.T) {
	uid := os.Geteuid()
	if dialOwnerOnly(t, uid, func(net.Conn) (int, error) { return uid, errors.New("no peer credentials") }) {
		t.Fatal("a connection whose peer could not be checked was served")
	}
}

func TestPeerUIDRefusesANonUnixConnection(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if uid, err := peerUID(a); err == nil {
		t.Fatalf("peerUID = %d for a connection with no peer credentials", uid)
	}
}
