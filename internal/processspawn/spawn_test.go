package processspawn

import (
	"bytes"
	"context"
	"runtime"
	"testing"
	"time"
)

func TestRunChildExitAndError(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses /bin/sh")
	}
	var out, stderr bytes.Buffer
	if code := runChild(context.Background(), []string{"/bin/sh", "-c", "exit 7"}, nil, &out, &stderr); code != 7 {
		t.Fatalf("exit code = %d, want 7", code)
	}
	stderr.Reset()
	if code := runChild(context.Background(), []string{"/path/that/does/not/exist"}, nil, &out, &stderr); code != 1 || stderr.String() == "" {
		t.Fatalf("start error code=%d stderr=%q", code, stderr.String())
	}
}

func TestRunChildCancellation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses /bin/sh")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		// Delay until the child has time to start; cancellation is observed by Wait.
		<-time.After(30 * time.Millisecond)
		cancel()
	}()
	var out, stderr bytes.Buffer
	if code := runChild(ctx, []string{"/bin/sh", "-c", "sleep 10"}, nil, &out, &stderr); code != 128+15 {
		t.Fatalf("cancel code = %d, want 143", code)
	}
}

func TestStripHandleDropsAmbientCarrier(t *testing.T) {
	got := stripHandle([]string{"A=value", HandleEnv + "=opaque", TraceSessionEnv + "=session", AgentRunEnv + "=run", "B=value"})
	if len(got) != 2 || got[0] != "A=value" || got[1] != "B=value" {
		t.Fatalf("environment = %#v", got)
	}
}
