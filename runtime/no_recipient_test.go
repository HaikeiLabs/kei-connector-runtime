package runtime

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
)

// digestOnly queues a hook record with a keyed digest and no ciphertext.
func (q *largeQueue) digestOnly(id, more string) {
	q.t.Helper()
	q.append(EventClassHarnessTool, fmt.Sprintf(`{"event_class":"harness_tool","harness_kind":"claude","session_id":"ks_secret","harness_session_id":"sess-1","tool_use_id":%q,"phase":"pre","tool":"Bash","native_decision":"allow","args_digest":"hmac-sha256:abc",%s"observed_at":"2026-10-06T12:00:00Z"}`, id, more))
}

func (q *largeQueue) wantNoRecipient(want int64) {
	q.t.Helper()
	st, err := readCollectorState(q.path + ".state")
	if err != nil || st.NoRecipient != want {
		q.t.Errorf("counted %d records without a recipient, %v, want %d", st.NoRecipient, err, want)
	}
}

// TestRecordsWithoutARecipientAreCounted: digest_key_id says that the key list
// was loaded, so a record without a ciphertext had no customer key in it.
func TestRecordsWithoutARecipientAreCounted(t *testing.T) {
	q := newLargeQueue(t)
	const keyed = `"digest_key_id":"dk-1",`
	q.digestOnly("a", keyed)
	q.digestOnly("b", keyed)
	q.append(EventClassCredential, `{"schema":"kei.proxy-run-event/v1","event_class":"credential","observed_at":"2026-10-06T12:00:00Z","command":"date","args_digest":"hmac-sha256:c",`+keyed+`"outcome":"success","exit_code":0}`)
	// None of these lacks a recipient, or says so.
	q.digestOnly("encrypted", keyed+`"args_ciphertext":"QUFB","recipient_key_ids":["rk-1"],`)
	q.digestOnly("incomplete", keyed+`"args_status":"input_unreadable",`)
	q.digestOnly("no list", "")
	q.append(EventClassLifecycle, `{"event_class":"lifecycle","event_type":"runtime.degraded",`+keyed+`"x":1}`)
	q.run()
	q.wantNoRecipient(3)
	lines := q.logs.lines("no customer key")
	if len(lines) != 1 || !strings.Contains(lines[0], `"level":"INFO"`) || !strings.Contains(lines[0], `"records":3,"total":3`) {
		t.Errorf("log: %v, want one line at INFO with the count", lines)
	}
	if len(q.kept()) != 0 {
		t.Errorf("kept %v, want none: all of them were sent", q.kept())
	}

	q.run()
	q.digestOnly("d", keyed)
	q.run()
	q.wantNoRecipient(4)
	if lines := q.logs.lines("no customer key"); len(lines) != 2 || !strings.Contains(lines[1], `"records":1,"total":4`) {
		t.Errorf("log: %v, want a second line for the new record only", lines)
	}
}

// TestRecordWithoutARecipientIsCountedOnce: the count is saved with the send
// position, so neither a refused request nor a second collector with the same batch size adds to it.
func TestRecordWithoutARecipientIsCountedOnce(t *testing.T) {
	q := newLargeQueue(t)
	for i := range 6 {
		q.digestOnly(fmt.Sprint(i), `"digest_key_id":"dk-1",`)
	}
	q.catalog.down = func(req int) bool { return req == 2 }
	if _, err := q.start(2).Run(context.Background()); err == nil {
		t.Fatal("the second batch was accepted")
	}
	q.wantNoRecipient(2)

	// Another collector sends everything while this one waits for its answer.
	q.catalog.down = nil
	first := q.start(2)
	var once sync.Once
	first.HarnessAuditClient = afterFlush{first.HarnessAuditClient, func() { once.Do(q.run) }}
	if _, err := first.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	q.wantEmpty()
	q.wantNoRecipient(6)
}

// afterFlush calls then after each request, before the collector sees the answer.
type afterFlush struct {
	HarnessAuditFlushClient
	then func()
}

func (a afterFlush) FlushHarnessAudit(ctx context.Context, records []json.RawMessage) (HarnessAuditFlushResult, error) {
	res, err := a.HarnessAuditFlushClient.FlushHarnessAudit(ctx, records)
	a.then()
	return res, err
}

// TestStateOfAnEarlierReleaseHasNoRecipientCount: it loads, and counting starts
// at zero.
func TestStateOfAnEarlierReleaseHasNoRecipientCount(t *testing.T) {
	q := newLargeQueue(t)
	q.digestOnly("a", `"digest_key_id":"dk-1",`)
	if err := os.WriteFile(q.path+".state", []byte(`{"segment":0,"lines_sent":0,"reported_loss":{},"unsent":{"too_large":2}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	q.run()
	q.wantNoRecipient(1)
	if q.counted()["too_large"] != 2 {
		t.Errorf("the earlier counts are gone: %v", q.counted())
	}
}
