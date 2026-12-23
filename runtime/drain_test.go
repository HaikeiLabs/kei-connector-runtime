package runtime

import (
	"context"
	"os"
	"syscall"
	"testing"
	"time"
)

// TestFinalFlushEndsWithTheLockHeld: a stopped process that holds the queue's
// lock must not keep serve from stopping.
func TestFinalFlushEndsWithTheLockHeld(t *testing.T) {
	q := newLargeQueue(t)
	q.call("a", "Bash", 0)
	lock, err := os.OpenFile(q.path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lock.Close() }()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	cfg := fakeCollectorConfig{isRuntime: true, token: "tok", controlPlane: "http://127.0.0.1:1"}
	stop := StartCollector(context.Background(), cfg, q.path, time.Hour, 200*time.Millisecond)
	time.Sleep(50 * time.Millisecond) // polling waits for the lock
	done := make(chan struct{})
	go func() { stop(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the final flush waits for the lock beyond its limit")
	}
	// The abandoned wait must not take the lock from the next user for good.
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	locked := make(chan error, 1)
	go func() { locked <- NewAuditSpool(q.path, 0).withLock(func() error { return nil }) }()
	select {
	case err := <-locked:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("an abandoned wait keeps the lock")
	}
}
