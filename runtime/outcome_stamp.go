package runtime

import (
	"bytes"
	"encoding/json"
	"strconv"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/outcome"
)

// Outcome stamping (ADR-054 I3, docs/outcome-vocabulary.md). At flush time
// the collector maps what a record observed to outcome, error_category,
// error_code and duration_ms with outcome.Classify. It sends them only to a
// catalog that advertises outcome_v1 and removes them from every record
// otherwise, so an older catalog's strict flush handlers never see them.
// Only bounded values are sent: never error text.
//
// What a record observed:
//   - a socket decision: a deny, or no completion;
//   - a hook decision or permission reply: a native deny, or no completion;
//   - a hook post record with a result (internal/hooks postResult):
//     completed, failed, exit status, timed out, interrupted, duration;
//   - anything else (a pre record, a post record without a result): no
//     completion, so the outcome fields are omitted.

// outcomeActive reports whether the catalog accepts the outcome_v1 fields.
// It needs no session resolver: outcome does not depend on trace.
func (s *TraceStamper) outcomeActive() bool {
	return s != nil && s.features != nil && s.features.Has(FeatureOutcomeV1)
}

// stampOutcomes stamps or clears the outcome fields on b's decision and
// harness_tool records.
func (s *TraceStamper) stampOutcomes(b *parsedBatch) {
	active := s.outcomeActive()
	for i := range b.decisions {
		stampDecisionOutcome(&b.decisions[i], active)
	}
	for i, raw := range b.harnessTool {
		b.harnessTool[i] = stampHarnessOutcome(raw, active)
	}
}

func stampDecisionOutcome(e *DecisionEvent, active bool) {
	e.Outcome, e.ErrorCategory, e.ErrorCode, e.DurationMs = "", "", "", nil
	if !active || e.Decision != "deny" {
		return
	}
	e.Outcome, e.ErrorCategory, e.ErrorCode = outcome.Classify(outcome.Observation{Denied: true})
}

// spoolResult is the hook's postResult as the spool holds it.
type spoolResult struct {
	ExitCode    *int   `json:"exit_code"`
	TimedOut    bool   `json:"timed_out"`
	Interrupted bool   `json:"interrupted"`
	DurationMs  *int64 `json:"duration_ms"`
}

// present records that a JSON key was there, without copying its value.
type present bool

func (p *present) UnmarshalJSON([]byte) error {
	*p = true
	return nil
}

// spoolOutcomeView is the part of a hook spool record the outcome stamp
// reads. The wire keys are decoded only to see whether the record already
// names them.
type spoolOutcomeView struct {
	Phase          string       `json:"phase"`
	NativeDecision string       `json:"native_decision"`
	Failed         bool         `json:"failed"`
	Result         *spoolResult `json:"result"`
	Outcome        present      `json:"outcome"`
	ErrorCategory  present      `json:"error_category"`
	ErrorCode      present      `json:"error_code"`
	DurationMs     present      `json:"duration_ms"`
}

func (v *spoolOutcomeView) hasWireKeys() bool {
	return bool(v.Outcome || v.ErrorCategory || v.ErrorCode || v.DurationMs)
}

var outcomeWireKeys = [][]byte{[]byte(`"outcome"`), []byte(`"error_category"`), []byte(`"error_code"`), []byte(`"duration_ms"`)}

// mentionsOutcomeKeys is a cheap pre-check: a record without any of these
// byte strings cannot name a wire key. ("duration_ms" also matches inside a
// result, so a match is confirmed by decoding.)
func mentionsOutcomeKeys(raw []byte) bool {
	for _, k := range outcomeWireKeys {
		if bytes.Contains(raw, k) {
			return true
		}
	}
	return false
}

// observe maps a hook spool record to what it observed; ok is false when it
// observed no completion and no deny.
func (v *spoolOutcomeView) observe() (obs outcome.Observation, duration *int64, ok bool) {
	switch {
	case (v.Phase == "decision" || v.Phase == "permission_reply") && (v.NativeDecision == "deny" || v.NativeDecision == "denied"):
		return outcome.Observation{Denied: true}, nil, true
	case v.Phase == "post" && v.Result != nil:
		r := v.Result
		obs = outcome.Observation{Completed: true, Cancelled: r.Interrupted, TimedOut: r.TimedOut, UnrecognizedError: v.Failed}
		if r.ExitCode != nil {
			obs.ExitCode = *r.ExitCode
		}
		return obs, r.DurationMs, true
	}
	return outcome.Observation{}, nil, false
}

// stampHarnessOutcome returns raw with the outcome fields set from what it
// observed, or removed when stamping is off or it observed nothing.
func stampHarnessOutcome(raw json.RawMessage, active bool) json.RawMessage {
	if !active && !mentionsOutcomeKeys(raw) {
		return raw
	}
	var v spoolOutcomeView
	if json.Unmarshal(raw, &v) != nil {
		return raw // the flush mapper rejects it
	}
	var fields []byte
	if active {
		if obs, duration, ok := v.observe(); ok {
			o, cat, code := outcome.Classify(obs)
			o, cat, code, duration = sendableOutcome(o, cat, code, duration)
			fields = appendOutcomeFields(nil, o, cat, code, duration)
		}
	}
	if !v.hasWireKeys() {
		if len(fields) == 0 {
			return raw
		}
		return spliceFields(raw, fields)
	}
	// Rare: the spool record already names a wire key. Rewrite it so only
	// the stamp, or nothing, is sent.
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return raw
	}
	delete(m, "outcome")
	delete(m, "error_category")
	delete(m, "error_code")
	delete(m, "duration_ms")
	out, err := json.Marshal(m)
	if err != nil {
		return raw
	}
	if len(fields) == 0 {
		return out
	}
	return spliceFields(out, fields)
}

// sendableOutcome keeps only values the catalog accepts: a known outcome
// other than unknown (no completion observed: the field is omitted), a
// known category and code, and a non-negative duration. With no outcome
// nothing is sent.
func sendableOutcome(o outcome.Outcome, cat outcome.ErrorCategory, code outcome.ErrorCode, duration *int64) (outcome.Outcome, outcome.ErrorCategory, outcome.ErrorCode, *int64) {
	if !o.Valid() || o == outcome.OutcomeUnknown {
		return "", "", "", nil
	}
	if !cat.Valid() {
		cat = ""
	}
	if !code.Valid() {
		code = ""
	}
	if duration != nil && *duration < 0 {
		duration = nil
	}
	return o, cat, code, duration
}

// appendOutcomeFields appends `"outcome":...` and the other set fields,
// comma-separated, to dst. The values are package constants, so they need
// no escaping.
func appendOutcomeFields(dst []byte, o outcome.Outcome, cat outcome.ErrorCategory, code outcome.ErrorCode, duration *int64) []byte {
	if o == "" {
		return dst
	}
	dst = append(dst, `"outcome":"`...)
	dst = append(dst, o...)
	dst = append(dst, '"')
	if cat != "" {
		dst = append(dst, `,"error_category":"`...)
		dst = append(dst, cat...)
		dst = append(dst, '"')
	}
	if code != "" {
		dst = append(dst, `,"error_code":"`...)
		dst = append(dst, code...)
		dst = append(dst, '"')
	}
	if duration != nil {
		dst = append(dst, `,"duration_ms":`...)
		dst = strconv.AppendInt(dst, *duration, 10)
	}
	return dst
}

// spliceFields adds fields (`"k":v,...`) to raw, a JSON object without
// those keys, before its closing brace.
func spliceFields(raw json.RawMessage, fields []byte) json.RawMessage {
	body := bytes.TrimRight(raw, " \t\r\n")
	if len(body) < 2 || body[len(body)-1] != '}' {
		return raw
	}
	out := make([]byte, 0, len(body)+len(fields)+2)
	out = append(out, body[:len(body)-1]...)
	if len(bytes.TrimSpace(body[1:len(body)-1])) > 0 {
		out = append(out, ',')
	}
	out = append(out, fields...)
	return append(out, '}')
}
