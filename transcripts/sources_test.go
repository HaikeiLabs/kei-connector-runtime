package transcripts

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPiSourceReadsReportedSessionFileFixture(t *testing.T) {
	path, err := filepath.Abs(filepath.Join("testdata", "pi-session.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	source, err := NewPiSource(path, "pi-session-1")
	if err != nil {
		t.Fatal(err)
	}
	if source.Harness() != "pi" {
		t.Fatalf("Pi source harness = %q", source.Harness())
	}
	batch, err := source.Read(context.Background(), SourceCursor{})
	if err != nil || len(batch.Records) != 4 {
		t.Fatalf("Pi fixture read = %d records, %v", len(batch.Records), err)
	}
	if batch.SourceID == "" || batch.Cursor.Offset == 0 || batch.Cursor.FileIdentity == "" {
		t.Fatalf("Pi cursor lacks stable file identity: %+v", batch.Cursor)
	}
	if !strings.Contains(string(batch.Records[1].Raw), `"Summarize the changes."`) {
		t.Fatalf("Pi fixture user message = %s", batch.Records[1].Raw)
	}
	trace := json.RawMessage(`{"trace_session_id":"s","agent_run_id":"r","linkage":"none"}`)
	record, include, err := (HarnessNormalizer{}).Normalize("pi", batch.SourceID, 1, batch.Records[1], NormalizeContext{Trace: trace})
	if err != nil || !include || record.HarnessKind != "pi" || record.Role != "human" || record.Kind != "message" {
		t.Fatalf("Pi fixture normalization = %+v, include=%t, err=%v", record, include, err)
	}
	if record.ObservedAt == nil || *record.ObservedAt != "2026-12-23T10:00:01.000Z" {
		t.Fatalf("Pi observed_at = %v", record.ObservedAt)
	}
	call, include, err := (HarnessNormalizer{}).Normalize("pi", batch.SourceID, 2, batch.Records[2], NormalizeContext{Trace: trace})
	if err != nil || !include || call.Role != "agent" || call.Kind != "tool_call" || call.ToolName != "read_file" || call.ToolUseID != "tool-call-1" {
		t.Fatalf("Pi fixture tool call = %+v, include=%t, err=%v", call, include, err)
	}
	result, include, err := (HarnessNormalizer{}).Normalize("pi", batch.SourceID, 3, batch.Records[3], NormalizeContext{Trace: trace})
	if err != nil || !include || result.Role != "tool" || result.Kind != "tool_result" || result.ToolName != "read_file" || result.ToolUseID != call.ToolUseID {
		t.Fatalf("Pi fixture tool result = %+v, include=%t, err=%v", result, include, err)
	}
	if !strings.Contains(string(result.Native), "Project overview and setup instructions.") {
		t.Fatalf("Pi tool-result content was not retained: %s", result.Native)
	}
}

func TestNewPiSourceRequiresReportedAbsolutePathAndKnownSession(t *testing.T) {
	if _, err := NewPiSource("relative/session.jsonl", "session"); err == nil {
		t.Fatal("relative Pi session-file path unexpectedly accepted")
	}
	path, err := filepath.Abs(filepath.Join("testdata", "pi-session.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewPiSource(path, ""); err == nil {
		t.Fatal("empty Pi session ID unexpectedly accepted")
	}
}

func TestFileSourceRotationAndLostCursorReread(t *testing.T) {
	home, cwd := t.TempDir(), "/work/project"
	transcript := filepath.Join(home, ".claude", "projects", encodeClaudeProjectDir(cwd), "session.jsonl")
	writeLocatorFixture(t, transcript, `{"type":"user","message":{"role":"user","content":"first"}}`+"\n")
	loc := locator(t, "claude", LocatorDeps{HomeDir: home, Cwd: cwd})
	source, err := NewSource("claude", SourceConfig{Locator: loc, SessionID: "session"})
	if err != nil {
		t.Fatal(err)
	}

	first, err := source.Read(context.Background(), SourceCursor{})
	if err != nil || len(first.Records) != 1 {
		t.Fatalf("first read = %+v, %v", first, err)
	}
	lostCursor, err := source.Read(context.Background(), SourceCursor{})
	if err != nil || lostCursor.SourceID != first.SourceID || len(lostCursor.Records) != 1 {
		t.Fatalf("lost-cursor reread = %+v, %v; source ID must remain stable", lostCursor, err)
	}

	replacement := transcript + ".new"
	writeLocatorFixture(t, replacement, `{"type":"user","message":{"role":"user","content":"rotated"}}`+"\n")
	if err := os.Rename(replacement, transcript); err != nil {
		t.Fatal(err)
	}
	rotated, err := source.Read(context.Background(), first.Cursor)
	if err != nil || len(rotated.Records) != 1 {
		t.Fatalf("rotation read = %+v, %v", rotated, err)
	}
	if rotated.SourceID == first.SourceID {
		t.Fatalf("rotation reused source ID %q", rotated.SourceID)
	}
	if !strings.Contains(string(rotated.Records[0].Raw), "rotated") {
		t.Fatalf("rotation did not reread new source: %s", rotated.Records[0].Raw)
	}
}

func TestFileSourceUnverifiableBoundaryRereadsFromStart(t *testing.T) {
	home, cwd := t.TempDir(), "/work/project"
	transcript := filepath.Join(home, ".claude", "projects", encodeClaudeProjectDir(cwd), "session.jsonl")
	writeLocatorFixture(t, transcript, `{"type":"user","message":"first"}`+"\n")
	source, err := NewClaudeSource(locator(t, "claude", LocatorDeps{HomeDir: home, Cwd: cwd}), "session")
	if err != nil {
		t.Fatal(err)
	}
	first, err := source.Read(context.Background(), SourceCursor{})
	if err != nil || len(first.Records) != 1 {
		t.Fatalf("initial read = %+v, %v", first, err)
	}
	unverifiable := first.Cursor
	unverifiable.BoundaryFingerprint = ""
	next, err := source.Read(context.Background(), unverifiable)
	if err != nil || len(next.Records) != 1 || next.SourceID == first.SourceID {
		t.Fatalf("unverifiable boundary = %+v, %v; want fresh identity and reread", next, err)
	}
}

func TestFileSourceTruncationChangesAndKeepsSourceID(t *testing.T) {
	home, cwd := t.TempDir(), "/work/project"
	transcript := filepath.Join(home, ".claude", "projects", encodeClaudeProjectDir(cwd), "session.jsonl")
	writeLocatorFixture(t, transcript, `{"type":"user","message":{"role":"user","content":"a longer original line"}}`+"\n")
	source, err := NewClaudeSource(locator(t, "claude", LocatorDeps{HomeDir: home, Cwd: cwd}), "session")
	if err != nil {
		t.Fatal(err)
	}
	first, err := source.Read(context.Background(), SourceCursor{})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(transcript, []byte(`{}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rotated, err := source.Read(context.Background(), first.Cursor)
	if err != nil || rotated.SourceID == first.SourceID || len(rotated.Records) != 1 {
		t.Fatalf("truncation read = %+v, %v; expected a new source ID and reread", rotated, err)
	}
	again, err := source.Read(context.Background(), rotated.Cursor)
	if err != nil || again.SourceID != rotated.SourceID || len(again.Records) != 0 {
		t.Fatalf("subsequent truncation read = %+v, %v; source ID must remain stable", again, err)
	}
}

func TestFileSourceDetectsSameInodeTruncateAndRegrow(t *testing.T) {
	home, cwd := t.TempDir(), "/work/project"
	transcript := filepath.Join(home, ".claude", "projects", encodeClaudeProjectDir(cwd), "session.jsonl")
	writeLocatorFixture(t, transcript, `{"type":"user","message":{"role":"user","content":"first old record"}}`+"\n")
	source, err := NewClaudeSource(locator(t, "claude", LocatorDeps{HomeDir: home, Cwd: cwd}), "session")
	if err != nil {
		t.Fatal(err)
	}
	first, err := source.Read(context.Background(), SourceCursor{})
	if err != nil || len(first.Records) != 1 {
		t.Fatalf("initial read = %+v, %v", first, err)
	}
	// Truncate and regrow the same inode beyond the old offset before polling.
	if err := os.WriteFile(transcript, []byte(`{"type":"user","message":{"role":"user","content":"rewritten longer record"}}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	next, err := source.Read(context.Background(), first.Cursor)
	if err != nil || next.SourceID == first.SourceID || len(next.Records) != 1 || !strings.Contains(string(next.Records[0].Raw), "rewritten") {
		t.Fatalf("rewrite read = %+v, %v; expected rewritten record under new source ID", next, err)
	}
}

func TestFileSourceBoundsOversizedJSONLRecord(t *testing.T) {
	home, cwd := t.TempDir(), "/work/project"
	transcript := filepath.Join(home, ".claude", "projects", encodeClaudeProjectDir(cwd), "session.jsonl")
	oversized := `{"type":"user","message":{"role":"user","content":"` + strings.Repeat("x", maxNativeRecordBytes+128) + `"}}`
	writeLocatorFixture(t, transcript, oversized+"\n"+`{"type":"user","message":"after"}`+"\n")
	source, err := NewClaudeSource(locator(t, "claude", LocatorDeps{HomeDir: home, Cwd: cwd}), "session")
	if err != nil {
		t.Fatal(err)
	}
	batch, err := source.Read(context.Background(), SourceCursor{})
	if err != nil || len(batch.Records) != 2 {
		t.Fatalf("bounded read = %d records, %v", len(batch.Records), err)
	}
	wantTruncated := int64(len([]byte(oversized+"\n")) - maxNativeRecordBytes)
	if batch.Records[0].TruncatedBytes != wantTruncated || len(batch.Records[0].Raw) > 64 || !json.Valid(batch.Records[0].Raw) {
		t.Fatalf("oversized record = %+v; expected bounded valid marker and exact cut count", batch.Records[0])
	}
	if !strings.Contains(string(batch.Records[1].Raw), "after") {
		t.Fatalf("reader did not resume after oversized line: %s", batch.Records[1].Raw)
	}
}

func TestFileCursorStorePersistsAndSeparatesSources(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private", "cursors.json")
	store := NewFileCursorStore(path)
	if err := store.Save(SourceCursor{SourceID: "src_a", Offset: 123}); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(SourceCursor{SourceID: "src_b", MessageID: "msg-b"}); err != nil {
		t.Fatal(err)
	}
	reopened := NewFileCursorStore(path)
	got, ok, err := reopened.Load("src_a")
	if err != nil || !ok || got.Offset != 123 || got.MessageID != "" {
		t.Fatalf("source A cursor = %+v, %t, %v", got, ok, err)
	}
	got, ok, err = reopened.Load("src_b")
	if err != nil || !ok || got.MessageID != "msg-b" || got.Offset != 0 {
		t.Fatalf("source B cursor = %+v, %t, %v", got, ok, err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("cursor permissions = %v, %v; want 0600", info, err)
	}
}

func TestOpenCodeJSONLRecordsAreBounded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "export.jsonl")
	oversized := `{"info":{"id":"large"},"parts":["` + strings.Repeat("x", maxNativeRecordBytes+64) + `"]}`
	content := oversized + "\n" + `{"info":{"id":"small"},"parts":[]}` + "\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	records, err := openCodeJSONLFile(path)
	if err != nil || len(records) != 2 {
		t.Fatalf("OpenCode JSONL records = %d, %v", len(records), err)
	}
	want := int64(len([]byte(oversized+"\n")) - maxNativeRecordBytes)
	if records[0].TruncatedBytes != want || len(records[0].Raw) > 64 || !json.Valid(records[0].Raw) || records[0].MessageID != "large" {
		t.Fatalf("oversized OpenCode record = %+v; want bounded marker and exact truncation", records[0])
	}
	if !strings.Contains(string(records[1].Raw), `"id":"small"`) {
		t.Fatalf("reader did not continue after oversized OpenCode record: %s", records[1].Raw)
	}
}

func TestOpenCodeOversizedObjectExportFailsClosed(t *testing.T) {
	content := []byte(`{"messages":[{"info":{"id":"m"},"parts":["` + strings.Repeat("x", maxNativeRecordBytes) + `"]}]}`)
	if _, err := openCodeRecords(content); err == nil || !strings.Contains(err.Error(), "2 MiB") {
		t.Fatalf("oversized object export error = %v; want fail-closed 2 MiB error", err)
	}
}

func TestFileBoundaryFingerprintFailureIsReported(t *testing.T) {
	if _, err := fileBoundaryFingerprint(filepath.Join(t.TempDir(), "missing"), 1); err == nil {
		t.Fatal("missing file boundary fingerprint unexpectedly succeeded")
	}
}

func TestOpenCodeMessageIDCursorIsSourceLocal(t *testing.T) {
	cache := t.TempDir()
	locator := locator(t, "opencode", LocatorDeps{Cwd: "/work", CacheDir: cache, RunCmd: func(_ context.Context, _ string, args ...string) ([]byte, error) {
		if len(args) != 2 || args[0] != "export" {
			return nil, os.ErrNotExist
		}
		return []byte(`{"info":{"id":"` + args[1] + `"},"messages":[{"info":{"id":"` + args[1] + `-m1","role":"user"},"parts":[]},{"info":{"id":"` + args[1] + `-m2","role":"assistant"},"parts":[]}]}`), nil
	}})
	one, err := NewSource("opencode", SourceConfig{Locator: locator, SessionID: "session-one"})
	if err != nil {
		t.Fatal(err)
	}
	two, err := NewSource("opencode", SourceConfig{Locator: locator, SessionID: "session-two"})
	if err != nil {
		t.Fatal(err)
	}
	first, err := one.Read(context.Background(), SourceCursor{})
	if err != nil || len(first.Records) != 2 || first.Cursor.MessageID != "session-one-m2" {
		t.Fatalf("OpenCode source one = %+v, %v", first, err)
	}
	// Passing source one's position to source two must not skip source two's
	// messages; message IDs are meaningful only within one OpenCode source.
	second, err := two.Read(context.Background(), first.Cursor)
	if err != nil || len(second.Records) != 2 || second.SourceID == first.SourceID {
		t.Fatalf("OpenCode source two = %+v, %v", second, err)
	}
	for _, record := range second.Records {
		if strings.Contains(string(record.Raw), "session-one") {
			t.Fatalf("source-local cursor leaked across source: %s", record.Raw)
		}
	}
	var raw map[string]any
	if err := json.Unmarshal(second.Records[0].Raw, &raw); err != nil || raw["info"].(map[string]any)["id"] != "session-two-m1" {
		t.Fatalf("second source first message = %s, %v", second.Records[0].Raw, err)
	}
}

func TestOpenCodeNormalizerPreservesMillisecondTimestampAndTruncation(t *testing.T) {
	trace := json.RawMessage(`{"trace_session_id":"s","agent_run_id":"r","linkage":"none"}`)
	record, include, err := (HarnessNormalizer{}).Normalize("opencode", "src_test", 1, NativeRecord{
		Raw:            json.RawMessage(`{"info":{"role":"assistant","time":{"created":1765908251532}},"parts":[]}`),
		TruncatedBytes: 37,
	}, NormalizeContext{Trace: trace})
	if err != nil || !include {
		t.Fatalf("normalize = %+v, %t, %v", record, include, err)
	}
	if record.ObservedAt == nil || *record.ObservedAt != "2025-12-16T18:04:11.532Z" {
		t.Fatalf("observed_at = %v; want RFC3339Nano milliseconds", record.ObservedAt)
	}
	encoded, err := json.Marshal(record)
	if err != nil || !strings.Contains(string(encoded), `"truncated_bytes":37`) {
		t.Fatalf("truncation metadata = %s, %v", encoded, err)
	}
}

func TestHarnessNormalizerPreservesNativeTimestampAndRedactsWithoutReasoning(t *testing.T) {
	trace := json.RawMessage(`{"trace_session_id":"s","agent_run_id":"r","linkage":"none"}`)
	normalizer := HarnessNormalizer{}
	record, include, err := normalizer.Normalize("codex", "src_test", 1, NativeRecord{Raw: json.RawMessage(`{"type":"assistant","timestamp":"2026-12-16T18:04:11.532Z","reasoning_content":"private chain","message":"password=topsecret"}`)}, NormalizeContext{Trace: trace})
	if err != nil || !include {
		t.Fatalf("normalize = %+v, %t, %v", record, include, err)
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "private chain") || strings.Contains(string(encoded), "topsecret") {
		t.Fatalf("normalizer leaked excluded or unredacted content: %s", encoded)
	}
	if record.ObservedAt == nil || *record.ObservedAt != "2026-12-16T18:04:11.532Z" {
		t.Fatalf("observed_at = %v; want native timestamp", record.ObservedAt)
	}
	if record.Role != "agent" || record.Kind != "message" {
		t.Fatalf("classification = %s/%s", record.Role, record.Kind)
	}
	if _, include, err := normalizer.Normalize("codex", "src_test", 2, NativeRecord{Raw: json.RawMessage(`{"type":"reasoning","reasoning":"hidden"}`)}, NormalizeContext{Trace: trace}); err != nil || include {
		t.Fatalf("reasoning record include=%t err=%v", include, err)
	}
	withoutTime, include, err := normalizer.Normalize("codex", "src_test", 3, NativeRecord{Raw: json.RawMessage(`{"type":"user","message":"no timestamp"}`)}, NormalizeContext{Trace: trace})
	if err != nil || !include || withoutTime.ObservedAt != nil {
		t.Fatalf("missing source timestamp = %v, include=%t err=%v; want null", withoutTime.ObservedAt, include, err)
	}
}
