package diagnostics

import (
	"context"
	"strconv"
	"testing"
)

// The runtime ships three bounded lifecycle events about its own health:
// heartbeat_failed and bundle_stale carry only event.name, and
// transcript_capture_drops adds one non-negative dropped_count. All three
// are INFO records whose body is the bare event name.
func TestFirstPartyLifecycleRecords(t *testing.T) {
	e, bodies := captureFirstPartyBodies(t)

	if !e.RecordHeartbeatFailedLog() {
		t.Fatal("heartbeat_failed was not queued")
	}
	e.sendBatch(context.Background(), <-e.queue)
	if !e.RecordBundleStaleLog() {
		t.Fatal("bundle_stale was not queued")
	}
	e.sendBatch(context.Background(), <-e.queue)
	if !e.RecordTranscriptCaptureDropsLog(2) {
		t.Fatal("transcript_capture_drops was not queued")
	}
	e.sendBatch(context.Background(), <-e.queue)

	sent := bodies()
	if len(sent) != 3 {
		t.Fatalf("sent %d batches, want 3", len(sent))
	}
	cases := []struct {
		body       string
		severity   string
		attrs      map[string]string
		intAttrs   map[string]int64
	}{
		{body: "heartbeat_failed", severity: "INFO", attrs: map[string]string{"event.name": "heartbeat_failed"}},
		{body: "bundle_stale", severity: "INFO", attrs: map[string]string{"event.name": "bundle_stale"}},
		{body: "transcript_capture_drops", severity: "INFO", attrs: map[string]string{"event.name": "transcript_capture_drops"}, intAttrs: map[string]int64{"kei.transcript.dropped_count": 2}},
	}
	for i, want := range cases {
		batch := decodeFirstPartyBatch(t, sent[i])
		records := batch.ResourceLogs[0].ScopeLogs[0].LogRecords
		if len(records) != 1 {
			t.Fatalf("batch %d carries %d records, want 1", i, len(records))
		}
		record := records[0]
		if record.Body.StringValue != want.body {
			t.Errorf("batch %d body = %q, want %q", i, record.Body.StringValue, want.body)
		}
		if record.SeverityText != want.severity {
			t.Errorf("batch %d severity = %q, want %q", i, record.SeverityText, want.severity)
		}
		stringAttrs := map[string]string{}
		intAttrValues := map[string]int64{}
		for _, attr := range record.Attributes {
			if attr.Value.StringValue != "" {
				stringAttrs[attr.Key] = attr.Value.StringValue
			} else if attr.Value.IntValue != "" {
				count, err := strconv.ParseInt(attr.Value.IntValue, 10, 64)
				if err != nil {
					t.Fatalf("batch %d attr %q is not an integer: %q", i, attr.Key, attr.Value.IntValue)
				}
				intAttrValues[attr.Key] = count
			}
		}
		for key, value := range want.attrs {
			if stringAttrs[key] != value {
				t.Errorf("batch %d attr %q = %q, want %q", i, key, stringAttrs[key], value)
			}
		}
		for key, value := range want.intAttrs {
			if intAttrValues[key] != value {
				t.Errorf("batch %d int attr %q = %d, want %d", i, key, intAttrValues[key], value)
			}
		}
		if len(stringAttrs)+len(intAttrValues) != len(want.attrs)+len(want.intAttrs) {
			t.Errorf("batch %d carries unexpected attributes: %v / %v", i, stringAttrs, intAttrValues)
		}
	}

	if e.RecordTranscriptCaptureDropsLog(-1) {
		t.Error("negative dropped_count was queued")
	}
}

func TestFirstPartyLifecycleNilExporter(t *testing.T) {
	var e *FirstPartyExporter
	if e.RecordHeartbeatFailedLog() {
		t.Error("nil exporter queued heartbeat_failed")
	}
	if e.RecordBundleStaleLog() {
		t.Error("nil exporter queued bundle_stale")
	}
	if e.RecordTranscriptCaptureDropsLog(1) {
		t.Error("nil exporter queued transcript_capture_drops")
	}
}
