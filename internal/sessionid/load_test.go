package sessionid

import (
	"fmt"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

// loadMap returns a persisted Resolver with n sessions on disk: n-sdk harness
// sessions and sdk SDK sessions, the tokens sdk-0 to sdk-<sdk-1>.
func loadMap(b *testing.B, n, sdk int) *Resolver {
	b.Helper()
	r, err := Open(b.TempDir(), 30*day, time.Now)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = r.Close() })
	for i := range n {
		req := harnessReq("fill-" + strconv.Itoa(i))
		if i < sdk {
			req = Request{KSToken: "sdk-" + strconv.Itoa(i)}
		}
		s, _, err := r.resolve(req)
		if err != nil {
			b.Fatal(err)
		}
		r.sessions[s.TraceSessionID].runs = map[string]uuid.UUID{RootRun: newV7()}
	}
	if err := r.Save(); err != nil {
		b.Fatal(err)
	}
	return r
}

// timed runs b.N calls from the given number of callers at once, and reports
// how long half of the calls and 99 of 100 calls waited at most.
func timed(b *testing.B, callers int, call func(i int) error) {
	took := make([]time.Duration, b.N)
	var wg sync.WaitGroup
	b.ResetTimer()
	for c := range callers {
		wg.Go(func() {
			for i := c; i < b.N; i += callers {
				start := time.Now()
				if err := call(i); err != nil {
					b.Error(err)
					return
				}
				took[i] = time.Since(start)
			}
		})
	}
	wg.Wait()
	b.StopTimer()
	slices.Sort(took)
	b.ReportMetric(float64(took[len(took)/2].Nanoseconds()), "p50-ns")
	b.ReportMetric(float64(took[len(took)*99/100].Nanoseconds()), "p99-ns")
}

// BenchmarkLoad measures Resolve with 1, 100 and 5,000 sessions in the map and
// 1, 8 and 32 callers at once: a session that is known, a new one, and one that
// takes over an SDK session (which waits for the file).
func BenchmarkLoad(b *testing.B) {
	for _, n := range []int{1, 100, MaxSessions} {
		for _, callers := range []int{1, 8, 32} {
			at := fmt.Sprintf("sessions=%d/callers=%d", n, callers)
			b.Run("known/"+at, func(b *testing.B) {
				r := loadMap(b, n, 1)
				timed(b, callers, func(int) error {
					_, err := r.Resolve(Request{KSToken: "sdk-0"})
					return err
				})
			})
			b.Run("new/"+at, func(b *testing.B) {
				r := loadMap(b, n, 0)
				timed(b, callers, func(i int) error {
					_, err := r.Resolve(harnessReq("new-" + strconv.Itoa(i)))
					return err
				})
			})
			b.Run("takeover/"+at, func(b *testing.B) {
				b.StopTimer()
				r := loadMap(b, max(n, min(b.N, MaxSessions)), min(b.N, MaxSessions))
				b.StartTimer()
				timed(b, callers, func(i int) error {
					i %= MaxSessions
					_, err := r.Resolve(Request{HarnessKind: "claude", HarnessSessionID: "take-" + strconv.Itoa(i), KSToken: "sdk-" + strconv.Itoa(i)})
					return err
				})
			})
		}
	}
}
