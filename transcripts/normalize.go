package transcripts

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// TranscriptRecord is one redacted v1 pipeline record. ObservedAt is always
// present and null when the source did not provide a timestamp.
type TranscriptRecord struct {
	V              int             `json:"v"`
	Trace          json.RawMessage `json:"trace"`
	SourceID       string          `json:"source_id"`
	RecordSeq      uint64          `json:"record_seq"`
	ObservedAt     *string         `json:"observed_at"`
	HarnessKind    string          `json:"harness_kind"`
	Role           string          `json:"role"`
	Kind           string          `json:"kind"`
	ToolName       string          `json:"tool_name,omitempty"`
	ToolUseID      string          `json:"tool_use_id,omitempty"`
	Native         json.RawMessage `json:"native"`
	TruncatedBytes int64           `json:"truncated_bytes,omitempty"`
}

// NormalizeContext supplies the canonical, already-established trace session IDs.
type NormalizeContext struct {
	Trace json.RawMessage
}

// Normalizer maps native harness records into the stable transcript contract.
type Normalizer interface {
	Normalize(harness, sourceID string, recordSeq uint64, native NativeRecord, context NormalizeContext) (TranscriptRecord, bool, error)
}

// HarnessNormalizer applies the v1 role/kind mapping and the shared redactor.
type HarnessNormalizer struct{}

func (HarnessNormalizer) Normalize(harness, sourceID string, recordSeq uint64, record NativeRecord, context NormalizeContext) (TranscriptRecord, bool, error) {
	if harness != "claude" && harness != "claude_code" && harness != "codex" && harness != "opencode" && harness != "pi" {
		return TranscriptRecord{}, false, fmt.Errorf("unsupported transcript harness %q", harness)
	}
	if harness == "claude" {
		harness = "claude_code"
	}
	if sourceID == "" || recordSeq == 0 || !json.Valid(record.Raw) || !json.Valid(context.Trace) {
		return TranscriptRecord{}, false, fmt.Errorf("transcript normalization requires source, sequence, valid native JSON, and trace")
	}
	redacted := RedactTranscript(record.Raw).Content
	var native any
	decoder := json.NewDecoder(bytes.NewReader(redacted))
	decoder.UseNumber()
	if err := decoder.Decode(&native); err != nil {
		return TranscriptRecord{}, false, fmt.Errorf("decode redacted native transcript: %w", err)
	}
	native = removeReasoning(native)
	role, kind, toolName, toolUseID := nativeClassification(harness, native)
	if role == "reasoning" {
		return TranscriptRecord{}, false, nil
	}
	encodedNative, err := json.Marshal(native)
	if err != nil {
		return TranscriptRecord{}, false, fmt.Errorf("encode native transcript: %w", err)
	}
	return TranscriptRecord{
		V: 1, Trace: append(json.RawMessage(nil), context.Trace...), SourceID: sourceID,
		RecordSeq: recordSeq, ObservedAt: nativeTimestamp(harness, native), HarnessKind: harness,
		Role: role, Kind: kind, ToolName: toolName, ToolUseID: toolUseID, Native: encodedNative,
		TruncatedBytes: record.TruncatedBytes,
	}, true, nil
}

func nativeClassification(harness string, value any) (role, kind, toolName, toolUseID string) {
	root, _ := value.(map[string]any)
	role, kind = "other", "event"
	var typ string
	switch harness {
	case "claude", "claude_code":
		typ = stringField(root, "type")
		message, _ := root["message"].(map[string]any)
		role = normalizedRole(stringField(message, "role"))
		if role == "other" {
			role = normalizedRole(typ)
		}
		if role == "human" || role == "agent" || role == "system" {
			kind = "message"
		}
		toolName = stringField(root, "name")
		toolUseID = firstNonEmpty(stringField(root, "tool_use_id"), stringField(root, "id"))
		content, _ := message["content"].([]any)
		for _, item := range content {
			block, _ := item.(map[string]any)
			switch stringField(block, "type") {
			case "tool_use":
				role, kind = "agent", "tool_call"
				toolName = firstNonEmpty(stringField(block, "name"), toolName)
				toolUseID = firstNonEmpty(stringField(block, "id"), toolUseID)
			case "tool_result":
				role, kind = "tool", "tool_result"
				toolUseID = firstNonEmpty(stringField(block, "tool_use_id"), toolUseID)
			}
		}
		if role == "tool" || typ == "tool_result" || typ == "user" && hasField(root, "toolUseResult") {
			role, kind = "tool", "tool_result"
		} else if typ == "tool_use" || typ == "tool_call" {
			role, kind = "agent", "tool_call"
		}
	case "codex":
		payload, _ := root["payload"].(map[string]any)
		typ = firstNonEmpty(stringField(payload, "type"), stringField(root, "type"))
		role = normalizedRole(firstNonEmpty(stringField(payload, "role"), stringField(root, "role"), typ))
		if role == "human" || role == "agent" || role == "system" {
			kind = "message"
		}
		switch typ {
		case "function_call", "tool_call":
			role, kind = "agent", "tool_call"
		case "function_call_output", "tool_result":
			role, kind = "tool", "tool_result"
		case "reasoning":
			role = "reasoning"
		}
		toolName = firstNonEmpty(stringField(payload, "name"), stringField(payload, "tool_name"))
		toolUseID = firstNonEmpty(stringField(payload, "call_id"), stringField(payload, "tool_use_id"))
	case "pi":
		message, _ := root["message"].(map[string]any)
		messageRole := stringField(message, "role")
		role = normalizedRole(messageRole)
		if role == "human" || role == "agent" || role == "system" {
			kind = "message"
		}
		if messageRole == "toolResult" {
			role, kind = "tool", "tool_result"
			toolName = stringField(message, "toolName")
			toolUseID = stringField(message, "toolCallId")
		}
		content, _ := message["content"].([]any)
		for _, item := range content {
			block, _ := item.(map[string]any)
			switch stringField(block, "type") {
			case "toolCall":
				role, kind = "agent", "tool_call"
				toolName = stringField(block, "name")
				toolUseID = stringField(block, "id")
			case "toolResult":
				role, kind = "tool", "tool_result"
				toolUseID = stringField(block, "toolCallId")
			}
		}
	case "opencode":
		info, _ := root["info"].(map[string]any)
		role = normalizedRole(stringField(info, "role"))
		if role == "human" || role == "agent" || role == "system" {
			kind = "message"
		}
		parts, _ := root["parts"].([]any)
		for _, item := range parts {
			part, _ := item.(map[string]any)
			if stringField(part, "type") == "tool" {
				role, kind = "tool", "tool_result"
				state, _ := part["state"].(map[string]any)
				toolName = stringField(part, "tool")
				toolUseID = firstNonEmpty(stringField(state, "callID"), stringField(part, "callID"))
				break
			}
		}
	}
	return role, kind, toolName, toolUseID
}

func normalizedRole(role string) string {
	switch strings.ToLower(role) {
	case "user", "human":
		return "human"
	case "assistant", "agent":
		return "agent"
	case "system", "developer":
		return "system"
	case "tool":
		return "tool"
	case "reasoning", "thinking":
		return "reasoning"
	default:
		return "other"
	}
}

func nativeTimestamp(harness string, value any) *string {
	root, _ := value.(map[string]any)
	candidates := []any{root["timestamp"], root["created_at"], root["time"]}
	if payload, ok := root["payload"].(map[string]any); ok {
		candidates = append(candidates, payload["timestamp"], payload["created_at"], payload["time"])
	}
	if info, ok := root["info"].(map[string]any); ok {
		if nativeTime, ok := info["time"].(map[string]any); ok {
			candidates = append(candidates, nativeTime["created"])
		} else {
			candidates = append(candidates, info["time"])
		}
	}
	for _, candidate := range candidates {
		switch timestamp := candidate.(type) {
		case string:
			if timestamp != "" {
				return &timestamp
			}
		case json.Number:
			if n, err := strconv.ParseInt(string(timestamp), 10, 64); err == nil {
				var instant time.Time
				if harness == "opencode" && n > 1_000_000_000_000 {
					instant = time.UnixMilli(n).UTC()
				} else {
					instant = time.Unix(n, 0).UTC()
				}
				formatted := instant.Format(time.RFC3339Nano)
				return &formatted
			}
		}
	}
	return nil
}

func removeReasoning(value any) any {
	switch node := value.(type) {
	case map[string]any:
		for key, child := range node {
			lower := strings.ToLower(key)
			if lower == "reasoning" || lower == "reasoning_content" || lower == "thinking" || lower == "thinking_content" || lower == "extended_thinking" {
				delete(node, key)
				continue
			}
			node[key] = removeReasoning(child)
		}
		return node
	case []any:
		filtered := make([]any, 0, len(node))
		for _, child := range node {
			if item, ok := child.(map[string]any); ok {
				typ := strings.ToLower(stringField(item, "type"))
				if typ == "reasoning" || typ == "thinking" || typ == "redacted_thinking" {
					continue
				}
			}
			filtered = append(filtered, removeReasoning(child))
		}
		return filtered
	default:
		return value
	}
}

func stringField(value map[string]any, key string) string {
	if value == nil {
		return ""
	}
	result, _ := value[key].(string)
	return result
}

func hasField(value map[string]any, key string) bool { _, ok := value[key]; return ok }
