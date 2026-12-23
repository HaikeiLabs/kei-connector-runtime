package diagnostics

import (
	"context"
	"net/http"
	"strings"
	"testing"

	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/otlp/logs/v1"
)

// unknownEventRecord builds a record whose event name is not allowlisted: the
// pre-send gate must drop it whole before the batch reaches the wire.
func unknownEventRecord() *logspb.LogRecord {
	return &logspb.LogRecord{
		TimeUnixNano:   uint64(1),
		SeverityNumber: logspb.SeverityNumber_SEVERITY_NUMBER_INFO,
		SeverityText:   "INFO",
		Body:           stringValue("claude-code.tool_execution_start"),
		Attributes: []*commonpb.KeyValue{
			stringKeyValue("event.name", "tool_execution_start"),
			stringKeyValue("kei.harness.name", "claude-code"),
			stringKeyValue("kei.tool.name", "shell"),
		},
	}
}

// TestFirstPartyMixedBatchCountsGatedRecordsInDeliveryStatus sends batches
// that mix allowlisted and gate-dropped records: accepted, failed and
// encode_error must count the gated records that were attempted, never the
// pre-gate batch, and the wire must carry only the kept records.
func TestFirstPartyMixedBatchCountsGatedRecordsInDeliveryStatus(t *testing.T) {
	// accepted: one kept record ships, two unknown records drop.
	e, bodies := captureFirstPartyBodies(t)
	e.queue <- unknownEventRecord()
	e.queue <- unknownEventRecord()
	if !e.RecordToolOutcomeLog(completion(), TraceRef{}) {
		t.Fatal("completion was not queued")
	}
	e.sendBatch(context.Background(), <-e.queue)
	sent := bodies()
	if len(sent) != 1 {
		t.Fatalf("mixed batch sent %d bodies, want 1", len(sent))
	}
	wire := decodeFirstPartyBatch(t, sent[0])
	records := wire.ResourceLogs[0].ScopeLogs[0].LogRecords
	if len(records) != 1 || records[0].Body.StringValue != "claude-code.tool_execution_end" {
		t.Fatalf("wire carried the wrong records: %+v", records)
	}
	status := e.DeliveryStatus()
	if status.RecordsAccepted != 1 || status.RecordsDropped != 2 || status.RecordsFailed != 0 {
		t.Fatalf("accepted accounting counted the pre-gate batch: %+v", status)
	}

	// failed: same mix against a failing relay; the failure must count the
	// one gated record that was attempted, not the pre-gate batch of three.
	failed := testFirstParty(func(*http.Request) (*http.Response, error) { return response(http.StatusServiceUnavailable), nil })
	failed.queue <- unknownEventRecord()
	failed.queue <- unknownEventRecord()
	if !failed.RecordToolOutcomeLog(completion(), TraceRef{}) {
		t.Fatal("completion was not queued for failed delivery")
	}
	failed.sendBatch(context.Background(), <-failed.queue)
	failureStatus := failed.DeliveryStatus()
	if failureStatus.RecordsFailed != 1 || failureStatus.RecordsDropped != 2 || failureStatus.RecordsAccepted != 0 {
		t.Fatalf("failed accounting counted the pre-gate batch: %+v", failureStatus)
	}
	if failureStatus.LastResult != "http_error" || failureStatus.LastHTTPStatus != http.StatusServiceUnavailable {
		t.Fatalf("failed delivery status = %+v", failureStatus)
	}

	// encode_error: a kept record whose allowlisted attribute carries a value
	// the OTLP/JSON encoder rejects; the failure must count the gated records
	// that were staged for send, not the pre-gate batch.
	broken, brokenBodies := captureFirstPartyBodies(t)
	broken.queue <- unknownEventRecord()
	poisoned := &logspb.LogRecord{
		TimeUnixNano:   uint64(1),
		SeverityNumber: logspb.SeverityNumber_SEVERITY_NUMBER_INFO,
		SeverityText:   "INFO",
		Body:           stringValue("claude-code.tool_execution_end"),
		Attributes: []*commonpb.KeyValue{
			stringKeyValue("event.name", "tool_execution_end"),
			stringKeyValue("kei.tool.name", "\xff\xfe"),
		},
	}
	broken.sendBatch(context.Background(), poisoned)
	if sent := brokenBodies(); len(sent) != 0 {
		t.Fatalf("encode error still reached the wire: %s", strings.Join(sent, "\n"))
	}
	brokenStatus := broken.DeliveryStatus()
	if brokenStatus.RecordsFailed != 1 || brokenStatus.LastResult != "encode_error" || brokenStatus.LastHTTPStatus != 0 || brokenStatus.RecordsDropped != 1 || brokenStatus.RecordsAccepted != 0 {
		t.Fatalf("encode-error accounting counted the pre-gate batch: %+v", brokenStatus)
	}
}
