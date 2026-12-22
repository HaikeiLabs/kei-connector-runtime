// Package transcripts defines the public v1 transcript record envelope and
// credential-redaction contract shared by runtime consumers.
//
// It intentionally does not locate harness files, read local transcripts, or
// upload/store records. Those responsibilities remain with capture code.
package transcripts

import (
	"encoding/json"
	"regexp"
)

// RecordSchema is the versioned schema identifier for a transcript record.
const RecordSchema = "kei.transcript-record/v1"

// Record is one redacted harness transcript. Content is the transcript byte
// sequence represented as a string so line-oriented JSONL remains unchanged.
// CapturedAt is an RFC 3339 timestamp supplied by the capture caller.
type Record struct {
	Schema     string `json:"schema"`
	Harness    string `json:"harness"`
	SessionID  string `json:"session_id"`
	CapturedAt string `json:"captured_at"`
	Content    string `json:"content"`
}

// NewRecord constructs a v1 record envelope. It does not redact Content;
// callers must pass the output of RedactTranscript before creating a record.
func NewRecord(harness, sessionID, capturedAt string, content []byte) Record {
	return Record{
		Schema: RecordSchema, Harness: harness, SessionID: sessionID,
		CapturedAt: capturedAt, Content: string(content),
	}
}

// RedactionResult reports redacted transcript content and the number of
// routine redactions by rule. RuntimeTokenLeak is separate because finding a
// Kei runtime token is a credential leak, not just a routine redaction.
type RedactionResult struct {
	Content          []byte         `json:"content"`
	Counts           map[string]int `json:"counts"`
	RuntimeTokenLeak bool           `json:"runtime_token_leak"`
}

type redactionRule struct {
	name  string
	leak  bool
	apply func([]byte) ([]byte, int)
}

func redactPattern(pattern, replacement string) func([]byte) ([]byte, int) {
	re := regexp.MustCompile(pattern)
	return func(content []byte) ([]byte, int) {
		matches := re.FindAll(content, -1)
		if len(matches) == 0 {
			return content, 0
		}
		return re.ReplaceAll(content, []byte(replacement)), len(matches)
	}
}

var (
	privateKeyBlockRe = regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.+?-----END [A-Z ]*PRIVATE KEY-----`)
	privateKeyLineRe  = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)

	redactionRules = []redactionRule{
		{name: "private_key", apply: redactPrivateKeyBlocks},
		{name: "jwt", apply: redactPattern(`eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`, `[REDACTED:jwt]`)},
		{name: "kei_runtime_token", leak: true, apply: redactPattern(`(?i)(KEI_RUNTIME_TOKEN["']?\s*[:=]\s*["']?)([A-Za-z0-9._\-/]+)`, `$1[REDACTED:kei_runtime_token]`)},
		{name: "aws_secret", apply: redactPattern(`(?i)((?:aws_)?secret_?access_?key["']?\s*[:=]\s*["']?)([A-Za-z0-9/+=]{40})(["']?)`, `$1[REDACTED:aws_secret]$3`)},
		{name: "aws_access_key", apply: redactPattern(`\b(?:AKIA|ASIA)[A-Z0-9]{16}\b`, `[REDACTED:aws_access_key]`)},
		{name: "anthropic_key", apply: redactPattern(`\bsk-ant-[A-Za-z0-9_-]+`, `[REDACTED:anthropic_key]`)},
		{name: "openai_key", apply: redactPattern(`\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}`, `[REDACTED:openai_key]`)},
		{name: "github_token", apply: redactPattern(`\b(?:ghp_|gho_|github_pat_)[A-Za-z0-9_]+`, `[REDACTED:github_token]`)},
		{name: "slack_token", apply: redactPattern(`\bxox[bp]-[A-Za-z0-9\-]+`, `[REDACTED:slack_token]`)},
		{name: "generic_secret", apply: redactPattern(`(?i)\b(password|passwd|pwd|api_?key|secret|token|access_?token|auth_?token|client_?secret)\b(["']?\s*[:=]\s*["']?)([A-Za-z0-9/+=._\-]{8,})(["']?)`, `$1$2[REDACTED:generic_secret]$4`)},
		{name: "kh_live", leak: true, apply: redactPattern(`kh_live_[A-Za-z0-9]+`, `[REDACTED:kh_live]`)},
		{name: "bearer", apply: redactPattern(`Bearer\s+[A-Za-z0-9._\-]+`, `Bearer [REDACTED:token]`)},
	}
)

func redactPrivateKeyBlocks(content []byte) ([]byte, int) {
	n := len(privateKeyBlockRe.FindAll(content, -1))
	content = privateKeyBlockRe.ReplaceAll(content, []byte(`[REDACTED:private_key]`))
	n += len(privateKeyLineRe.FindAll(content, -1))
	if n == 0 {
		return content, 0
	}
	return privateKeyLineRe.ReplaceAll(content, []byte(`[REDACTED:private_key]`)), n
}

// RedactTranscript redacts the same credential patterns as kei-cli feedback
// export. Runtime token patterns are redacted defensively and reported via
// RuntimeTokenLeak instead of being included in Counts.
func RedactTranscript(content []byte) RedactionResult {
	counts := make(map[string]int)
	leak := false
	for _, rule := range redactionRules {
		var count int
		content, count = rule.apply(content)
		if count == 0 {
			continue
		}
		if rule.leak {
			leak = true
		} else {
			counts[rule.name] = count
		}
	}
	return RedactionResult{Content: content, Counts: counts, RuntimeTokenLeak: leak}
}

// MarshalRecord encodes a record as JSON using the stable v1 field names.
func MarshalRecord(record Record) ([]byte, error) { return json.Marshal(record) }
