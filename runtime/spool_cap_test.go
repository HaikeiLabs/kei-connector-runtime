package runtime

import (
	"math"
	"path/filepath"
	"testing"
)

// TestSpoolTakesEveryClassWithAHugeCap: a cap close to the largest number must
// not make an empty queue look full.
func TestSpoolTakesEveryClassWithAHugeCap(t *testing.T) {
	for _, maxBytes := range []int64{200_000_000_000_000_000, math.MaxInt64} {
		s := NewAuditSpool(filepath.Join(t.TempDir(), "audit.jsonl"), maxBytes)
		for class, record := range map[string][]byte{
			EventClassDecision:    decisionRecord(t, "d", 60),
			EventClassLifecycle:   lifecycleRecord(t, 60),
			EventClassHarnessTool: harnessToolRecord(t, 60),
			EventClassCredential:  credentialRecord(t, 60),
		} {
			if err := s.Append(class, record); err != nil {
				t.Errorf("cap %d: %s: %v", maxBytes, class, err)
			}
		}
	}
}
