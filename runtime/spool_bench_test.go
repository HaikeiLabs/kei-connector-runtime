package runtime

import (
	"path/filepath"
	"testing"
)

// BenchmarkSpoolAppend measures an append on the hook path: into a queue with
// room, and into a full one, where every tenth append or so also rotates and
// evicts.
func BenchmarkSpoolAppend(b *testing.B) {
	record := []byte(`{"event_class":"decision","span_id":"0123456789abcdef","tool_name":"Bash","decision":"allow"}`)
	for name, maxBytes := range map[string]int64{"room": 0, "full": 10000} {
		b.Run(name, func(b *testing.B) {
			s := NewAuditSpool(filepath.Join(b.TempDir(), "audit.jsonl"), maxBytes)
			for i := 0; i < 120; i++ {
				if err := s.Append(EventClassDecision, record); err != nil {
					b.Fatal(err)
				}
			}
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if err := s.Append(EventClassDecision, record); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
