package diagnostics

import (
	"encoding/json"
	"regexp"

	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/otlp/logs/v1"

	"github.com/HaikeiLabs/kei-connector-runtime/docs/contracts"
)

// firstPartyAllowlist is the parsed embedded contract
// (docs/contracts/diagnostics_allowlist.json): the exact resource and record
// attribute keys and event names the first-party exporter may send. ADR-054 D7
// keeps first-party diagnostics content-free; the allowlist is the pre-send
// enforcement of that boundary.
type firstPartyAllowlist struct {
	resourceKeys map[string]bool
	recordKeys   map[string]bool
	eventNames   map[string]bool
}

// firstPartyAllowlistRules is parsed once at package init from the embedded
// contract. A malformed contract is a build defect and panics immediately.
var firstPartyAllowlistRules = mustParseFirstPartyAllowlist()

func mustParseFirstPartyAllowlist() firstPartyAllowlist {
	var doc struct {
		ResourceAttributeKeys []string `json:"resource_attribute_keys"`
		RecordAttributeKeys   []string `json:"record_attribute_keys"`
		EventNames            []string `json:"event_names"`
	}
	if err := json.Unmarshal(contracts.DiagnosticsAllowlist, &doc); err != nil {
		panic("diagnostics: embedded docs/contracts/diagnostics_allowlist.json does not parse: " + err.Error())
	}
	parse := func(keys []string) map[string]bool {
		set := make(map[string]bool, len(keys))
		for _, key := range keys {
			set[key] = true
		}
		return set
	}
	return firstPartyAllowlist{
		resourceKeys: parse(doc.ResourceAttributeKeys),
		recordKeys:   parse(doc.RecordAttributeKeys),
		eventNames:   parse(doc.EventNames),
	}
}

// firstPartyEmailShape matches an email-shaped attribute value. The allowlisted
// vocabularies never contain '@', so such a value is unapproved content and the
// attribute carrying it is dropped before send.
var firstPartyEmailShape = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[^@\s]+$`)

// allowlistFirstPartyRecord returns the record to send, or nil when the whole
// record must be dropped: its event name (the record body, or the event.name
// attribute value) is not in the allowlist. Otherwise attribute keys that are
// not allowlisted and attribute values that are email-shaped are dropped from
// the record before send.
func allowlistFirstPartyRecord(record *logspb.LogRecord) *logspb.LogRecord {
	if record == nil {
		return nil
	}
	if !firstPartyAllowlistRules.eventNames[record.GetBody().GetStringValue()] {
		return nil
	}
	kept := make([]*commonpb.KeyValue, 0, len(record.GetAttributes()))
	for _, attr := range record.GetAttributes() {
		if attr == nil {
			continue
		}
		if !firstPartyAllowlistRules.recordKeys[attr.GetKey()] || firstPartyEmailShape.MatchString(attr.GetValue().GetStringValue()) {
			continue
		}
		if attr.GetKey() == "event.name" && !firstPartyAllowlistRules.eventNames[attr.GetValue().GetStringValue()] {
			return nil
		}
		kept = append(kept, attr)
	}
	record.Attributes = kept
	return record
}

// allowlistFirstPartyResource drops resource attribute keys that are not in the
// allowlist. The resource is a fixed literal today; the gate keeps it honest.
func allowlistFirstPartyResource(attrs []*commonpb.KeyValue) []*commonpb.KeyValue {
	kept := make([]*commonpb.KeyValue, 0, len(attrs))
	for _, attr := range attrs {
		if attr != nil && firstPartyAllowlistRules.resourceKeys[attr.GetKey()] {
			kept = append(kept, attr)
		}
	}
	return kept
}
