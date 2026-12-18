package hooks

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// BenchmarkClaudeHookReport is the work a `kei-proxy hook claude` process
// does for one event: decode, digest, record (PreToolUse) or look up (post)
// the pending call, and append to the private spool. It reports the per-call p50 and p99, since
// the hook must never hold up the harness.
func BenchmarkClaudeHookReport(b *testing.B) {
	for _, tc := range []struct{ name, fixture, payload string }{
		{name: "root_pre", fixture: "05_PreToolUse_read.json"},
		{name: "subagent_pre", fixture: "07_PreToolUse_read_subagent.json"},
		{name: "root_post", fixture: "06_PostToolUse_read.json"},
		{name: "root_post_failure", payload: `{"session_id":"s-bench","hook_event_name":"PostToolUseFailure","tool_name":"Bash","tool_input":{"command":"npm test"},"tool_use_id":"toolu_bench","error":"Exit code 1\nError: Cannot find module 'express'","is_interrupt":false,"duration_ms":4187}`},
	} {
		b.Run(tc.name, func(b *testing.B) {
			payload := []byte(tc.payload)
			if tc.fixture != "" {
				var err error
				if payload, err = os.ReadFile(filepath.Join("testdata", "claude_subagent", tc.fixture)); err != nil {
					b.Fatal(err)
				}
			}
			stateDir := b.TempDir()
			cfg := Config{RuntimeStateDir: stateDir, AppendAudit: SpoolAppender("", stateDir, 0)}
			args := []string{"claude", "--harness", "agent-7", "--session", "ks_bench"}
			var stdout bytes.Buffer
			samples := make([]time.Duration, 0, b.N)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if i%256 == 0 {
					// Keep the pending-call state at a steady size, as Stop and
					// PostToolUse do in a real session.
					b.StopTimer()
					_ = os.Remove(filepath.Join(stateDir, claudeDecisionFile))
					b.StartTimer()
				}
				start := time.Now()
				ReportPermissions(args, bytes.NewReader(payload), &stdout, cfg)
				samples = append(samples, time.Since(start))
				stdout.Reset()
			}
			b.StopTimer()
			slices.Sort(samples)
			b.ReportMetric(float64(samples[len(samples)/2].Nanoseconds()), "p50-ns")
			b.ReportMetric(float64(samples[len(samples)*99/100].Nanoseconds()), "p99-ns")
		})
	}
}
