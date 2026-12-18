package sessionid

import (
	"strconv"
	"testing"

	"github.com/google/uuid"
)

// BenchmarkAdopt is the cost of adopting one canonical ID with n sessions in
// the map. Adoption runs in the collector after a flush, never on the hook or
// socket path, and only when the catalog reports a lost ID; both scans are
// linear in the map.
func BenchmarkAdopt(b *testing.B) {
	for _, n := range []int{100, 10_000} {
		r := New()
		var ids []uuid.UUID
		for i := 0; i < n; i++ {
			s, _ := r.Resolve(Request{HarnessKind: "claude", HarnessSessionID: "fill-" + strconv.Itoa(i), KSToken: "ks_" + strconv.Itoa(i)})
			_, _ = r.RunID(s.TraceSessionID, RootRun)
			ids = append(ids, s.TraceSessionID)
		}
		// cur lives outside the closure: the benchmark function runs again
		// with a larger b.N, and the submitted ID must still be in the map.
		cur := ids[n/2]
		b.Run("session/n="+strconv.Itoa(n), func(b *testing.B) {
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				next := newV7()
				r.AdoptSession(cur, next)
				cur = next
			}
		})
		b.Run("run/n="+strconv.Itoa(n), func(b *testing.B) {
			cur, _ := r.RunID(ids[n/3], RootRun)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				next := newV7()
				r.AdoptRun(cur, next)
				cur = next
			}
		})
	}
}
