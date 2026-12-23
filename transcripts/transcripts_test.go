package transcripts

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestRedactTranscriptGolden(t *testing.T) {
	result := RedactTranscript(fixture(t, "redaction-input.jsonl"))
	if want := fixture(t, "redaction-expected.jsonl"); !bytes.Equal(result.Content, want) {
		t.Fatalf("redacted content:\n%s\nwant:\n%s", result.Content, want)
	}
	wantCounts := map[string]int{
		"private_key": 1, "jwt": 1, "aws_secret": 2, "aws_access_key": 1,
		"anthropic_key": 1, "openai_key": 2, "github_token": 1,
		"slack_token": 1, "generic_secret": 2, "bearer": 1,
	}
	if !reflect.DeepEqual(result.Counts, wantCounts) {
		t.Errorf("counts = %#v, want %#v", result.Counts, wantCounts)
	}
	if !result.RuntimeTokenLeak {
		t.Fatal("RuntimeTokenLeak = false, want true")
	}
}

func TestRedactTranscriptNoSecrets(t *testing.T) {
	input := []byte("{\"message\":\"ordinary transcript text\"}\n")
	result := RedactTranscript(input)
	if !bytes.Equal(result.Content, input) || len(result.Counts) != 0 || result.RuntimeTokenLeak {
		t.Fatalf("unexpected result: %+v", result)
	}
}

func TestRecordV1Golden(t *testing.T) {
	record := NewRecord("claude", "session-fixture-01", "2026-01-02T03:04:05Z", []byte("{\"message\":\"hello\"}\n"))
	got, err := MarshalRecord(record)
	if err != nil {
		t.Fatal(err)
	}
	var gotJSON, wantJSON any
	if err := json.Unmarshal(got, &gotJSON); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(fixture(t, "record-v1.json"), &wantJSON); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(gotJSON, wantJSON) {
		t.Fatalf("record JSON = %s, want %s", got, fixture(t, "record-v1.json"))
	}
	if record.Schema != RecordSchema {
		t.Errorf("schema = %q, want %q", record.Schema, RecordSchema)
	}
}
