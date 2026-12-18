package runtime

import "testing"

// BenchmarkHarnessFlushMapper is the collector's per-record work between the
// spool and the audit flush body for one hook record: parse, stamp (outcome
// and, with a resolver, trace) and map to the harness audit contract. Run it
// on main and on this branch to see the outcome stamp's overhead.
func BenchmarkHarnessFlushMapper(b *testing.B) {
	post := harnessLine("post", "executed", `"failed":true,"result":{"exit_code":2,"duration_ms":40}`)
	pre := harnessLine("pre", "unknown", "")
	for _, tc := range []struct {
		name     string
		line     string
		features []string
	}{
		{"post_old_catalog", post, nil},
		{"post_outcome_v1", post, []string{FeatureOutcomeV1}},
		{"pre_outcome_v1", pre, []string{FeatureOutcomeV1}},
	} {
		b.Run(tc.name, func(b *testing.B) {
			var features CatalogFeatures
			features.Set(tc.features)
			stamper := NewTraceStamper(nil, &features)
			lines := []string{tc.line}
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				batch := parseBatch(lines)
				stamper.stampBatch(&batch)
				if _, ok := harnessAuditRecordFrom(batch.harnessTool[0]); !ok {
					b.Fatal("record rejected")
				}
			}
		})
	}
}
