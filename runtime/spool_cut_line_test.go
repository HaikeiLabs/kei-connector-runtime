package runtime

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestCutLineCostsOneRecord: a write that stopped part way, for example on a
// full disk, must not damage the record after it.
func TestCutLineCostsOneRecord(t *testing.T) {
	r2 := string(decisionRecord(t, "r2", 60))
	for name, tc := range map[string]struct {
		cut   string
		next  int // size of the record after it, 0 for none
		sent  string
		count int64
	}{
		"half a record":               {r2[:30], 60, "r1,r3", 1},
		"half a record, then rotates": {r2[:30], 200, "r1,r3", 1},
		"half a record, then nothing": {r2[:30], 0, "r1", 1},
		"only the newline is missing": {r2, 60, "r1,r2,r3", 0},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "audit.jsonl")
			s := NewAuditSpool(path, 2000)
			mustAppend(t, s, decisionRecord(t, "r1", 60))
			f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.WriteString(tc.cut); err != nil {
				t.Fatal(err)
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
			if tc.next > 0 {
				mustAppend(t, s, decisionRecord(t, "r3", tc.next))
			}

			var logs bytes.Buffer
			client := &failAfterFlushClient{okBatches: -1}
			c := NewCollector(path, client, 10)
			c.logger = slog.New(slog.NewJSONHandler(&logs, nil))
			if _, err := c.Run(context.Background()); err != nil {
				t.Fatal(err)
			}
			if got := strings.Join(client.spans(), ","); got != tc.sent {
				t.Errorf("sent %s, want %s", got, tc.sent)
			}
			if got := lossCount(t, s, "cut_records"); got != tc.count {
				t.Errorf("cut_records = %d, want %d", got, tc.count)
			}
			if logged := strings.Contains(logs.String(), "only partly written"); logged != (tc.count > 0) {
				t.Errorf("logged the lost record: %t\n%s", logged, logs.String())
			}
		})
	}
}
