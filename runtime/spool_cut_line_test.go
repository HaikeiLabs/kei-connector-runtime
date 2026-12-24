package runtime

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestCutLineCostsOneRecord: a write that stopped part way, for example on a
// full disk, must not damage the record after it. What was written of it is
// kept, without the session token.
func TestCutLineCostsOneRecord(t *testing.T) {
	r2 := string(sizedRecord(t, `"span_id":"r2","decision":"allow","session_id":"ks_secret"`, 100))
	for name, tc := range map[string]struct {
		cut  string
		next int // size of the record after it, 0 for none
		sent string
		kept string // the record in .unsent
	}{
		"half a record":               {r2[:90], 60, "r1,r3", `span_id`},
		"half a record, then rotates": {r2[:90], 200, "r1,r3", `span_id`},
		"half a record, then nothing": {r2[:90], 0, "r1", `span_id`},
		"cut in the session token":    {r2[:strings.Index(r2, "ks_secret")+5], 60, "r1,r3", `span_id`},
		"only the newline is missing": {r2, 60, "r1,r2,r3", ""},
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

			client := &failAfterFlushClient{okBatches: -1}
			if _, err := NewCollector(path, client, 10).Run(context.Background()); err != nil {
				t.Fatal(err)
			}
			if got := strings.Join(client.spans(), ","); got != tc.sent {
				t.Errorf("sent %s, want %s", got, tc.sent)
			}
			data, err := os.ReadFile(path + unsentSuffix)
			if err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			kept, want := string(data), 1
			if tc.kept == "" {
				want = 0
			}
			if strings.Count(kept, "\n") != want || strings.Count(kept, `"reason":"unreadable"`) != want || !strings.Contains(kept, tc.kept) {
				t.Errorf("kept %q, want %d record with %s", kept, want, tc.kept)
			}
			if strings.Contains(kept, "ks_") {
				t.Errorf("kept a session token: %s", kept)
			}
			if st, err := readCollectorState(path + ".state"); err != nil || st.Unsent["unreadable"] != int64(want) {
				t.Errorf("counted %v, %v, want %d unreadable", st.Unsent, err, want)
			}
		})
	}
}
