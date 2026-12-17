package runtime

import (
	"encoding/json"
	"testing"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/sessionid"
)

// benchStamper returns a stamper whose catalog advertises features, with its
// sessions already resolved, so the loop measures the steady state (hits).
func benchStamper(b *testing.B, features []string) *TraceStamper {
	b.Helper()
	var f CatalogFeatures
	f.Set(features)
	s := NewTraceStamper(sessionid.New(), &f)
	batch := parseBatch(traceSpoolLines)
	s.stampBatch(&batch)
	return s
}

// BenchmarkCollectorStampAndMap is the collector's per-record cost of trace
// stamping plus the flush mapping, for each record class.
func BenchmarkCollectorStampAndMap(b *testing.B) {
	for _, mode := range []struct {
		name     string
		features []string
	}{{"trace_off", nil}, {"trace_ref_v1", traceRefV1Catalog}} {
		b.Run("decision/"+mode.name, func(b *testing.B) {
			s := benchStamper(b, mode.features)
			lines := []string{traceDecisionSDK}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				batch := parseBatch(lines)
				s.stampBatch(&batch)
				if _, err := json.Marshal(batch.decisions[0]); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run("harness_tool/"+mode.name, func(b *testing.B) {
			s := benchStamper(b, mode.features)
			lines := []string{traceHarnessClaude}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				batch := parseBatch(lines)
				s.stampBatch(&batch)
				rec, ok := harnessAuditRecordFrom(batch.harnessTool[0])
				if !ok {
					b.Fatal("record dropped")
				}
				if _, err := json.Marshal(rec); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkStampOnly isolates the stamp (resolve, run lookup, raw rewrite)
// from parsing and encoding.
func BenchmarkStampOnly(b *testing.B) {
	s := benchStamper(b, traceRefV1Catalog)
	b.Run("harness_tool", func(b *testing.B) {
		raw := json.RawMessage(traceHarnessClaude)
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_ = s.stampHarness(raw, true)
		}
	})
	b.Run("decision", func(b *testing.B) {
		batch := parseBatch([]string{traceDecisionSDK})
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			s.stampBatch(&batch)
		}
	})
}
