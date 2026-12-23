package sessionid

import (
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
)

// prefilled returns a persisted Resolver, with its background writer
// running, holding n harness sessions already on disk.
func prefilled(b *testing.B, n int) *Resolver {
	b.Helper()
	// Fill in memory first, so setup does not cost n writes.
	r := New()
	for i := 0; i < n; i++ {
		if _, err := r.Resolve(Request{HarnessKind: "claude", HarnessSessionID: "fill-" + strconv.Itoa(i)}); err != nil {
			b.Fatal(err)
		}
	}
	r.path, r.ttl, r.write = filepath.Join(b.TempDir(), FileName), 30*day, writeAtomic
	r.startWriter()
	b.Cleanup(func() { _ = r.Close() })
	if err := r.Save(); err != nil {
		b.Fatal(err)
	}
	return r
}

func BenchmarkResolve(b *testing.B) {
	b.Run("hit_harness", func(b *testing.B) {
		r := prefilled(b, MaxSessions)
		req := Request{HarnessKind: "claude", HarnessSessionID: "fill-42"}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if _, err := r.Resolve(req); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("hit_harness_with_ks", func(b *testing.B) {
		r := prefilled(b, MaxSessions)
		req := Request{HarnessKind: "claude", HarnessSessionID: "fill-42", KSToken: "ks_0123456789abcdef0123456789abcdef"}
		if _, err := r.Resolve(req); err != nil {
			b.Fatal(err)
		}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if _, err := r.Resolve(req); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("hit_ks_only", func(b *testing.B) {
		r := prefilled(b, MaxSessions)
		req := Request{KSToken: "ks_0123456789abcdef0123456789abcdef"}
		if _, err := r.Resolve(req); err != nil {
			b.Fatal(err)
		}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if _, err := r.Resolve(req); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("mint_in_memory", func(b *testing.B) {
		r := New()
		reqs := make([]Request, b.N)
		for i := range reqs {
			reqs[i] = Request{HarnessKind: "claude", HarnessSessionID: "mint-" + strconv.Itoa(i)}
		}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if _, err := r.Resolve(reqs[i]); err != nil {
				b.Fatal(err)
			}
		}
	})
	// The caller's cost of a mint on a persisted full map: the write itself
	// runs on the background writer (see BenchmarkSaveFull).
	b.Run("mint_and_persist_full", func(b *testing.B) {
		r := prefilled(b, MaxSessions)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if _, err := r.Resolve(Request{HarnessKind: "claude", HarnessSessionID: "mint-" + strconv.Itoa(i)}); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkSaveFull(b *testing.B) {
	r := prefilled(b, MaxSessions)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := r.Save(); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkResolveContention runs about 1000 goroutines resolving the same key.
func BenchmarkResolveContention(b *testing.B) {
	r := prefilled(b, MaxSessions)
	req := Request{HarnessKind: "claude", HarnessSessionID: "fill-42", KSToken: "ks_hot"}
	if _, err := r.Resolve(req); err != nil {
		b.Fatal(err)
	}
	b.SetParallelism(max(1, 1000/runtime.GOMAXPROCS(0)))
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := r.Resolve(req); err != nil {
				b.Error(err)
				return
			}
		}
	})
}

// BenchmarkSnapshotFull is the part of a persist that holds the Resolver's
// mutex; encoding and the fsync'd write run outside it. The map is one over the
// limit each time, so every snapshot also finds and drops the oldest session.
func BenchmarkSnapshotFull(b *testing.B) {
	r := prefilled(b, MaxSessions)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := r.resolve(Request{HarnessKind: "claude", HarnessSessionID: "mint-" + strconv.Itoa(i)}); err != nil {
			b.Fatal(err)
		}
		r.mu.Lock()
		_ = r.snapshotLocked()
		r.mu.Unlock()
	}
}
