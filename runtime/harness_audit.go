package runtime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/outcome"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/runtimetoken"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/traceref"
)

// HarnessAuditPath is the harness-tool spool under the runtime state
// directory. The kei-proxy hook appends to it when KEI_PROXY_AUDIT is unset,
// and the collector ships it from the same default.
func HarnessAuditPath(stateDir string) string {
	return filepath.Join(stateDir, "audit", "harness-tool.jsonl")
}

// ResolveAuditPath returns the configured audit spool (KEI_PROXY_AUDIT) or,
// when it is unset, the harness-tool spool under the runtime state directory.
func ResolveAuditPath(auditPath, stateDir string) string {
	if auditPath != "" || stateDir == "" {
		return auditPath
	}
	return HarnessAuditPath(stateDir)
}

// harnessAuditBatchMax is the catalog's cap on records per
// /api/v1/runtime/audit:flush request.
const harnessAuditBatchMax = 100

// HarnessAuditFlushClient ships harness_tool spool records to the audit log.
type HarnessAuditFlushClient interface {
	FlushHarnessAudit(ctx context.Context, records []json.RawMessage) (HarnessAuditFlushResult, error)
}

// HarnessAuditFlushResult reports what one FlushHarnessAudit call did.
type HarnessAuditFlushResult struct {
	Upserted int
	// Canonical lists the trace sessions and agent runs the catalog kept in
	// place of the ones submitted (first wins).
	Canonical CanonicalIDs
	// Unsent lists the records that were not sent as they are.
	Unsent []UnsentRecord
	// Accepted contains trace IDs from successful sub-batches with no
	// unattributed skips.
	Accepted []traceref.TraceRef
	Skipped  int
}

// harnessAuditRecord is the HP harness audit event contract (2026-10-06): the
// only shape sent to /api/v1/runtime/audit:flush for a harness tool call. It is
// built field by field from the spool record, so tool_input, argv0, and any
// field added to the spool later can never be forwarded. Kei cannot decrypt
// args_ciphertext; it is passed through untouched.
type harnessAuditRecord struct {
	EventClass       string   `json:"event_class"`
	HarnessAgentID   string   `json:"harness_agent_id"`
	HarnessKind      string   `json:"harness_kind"`
	Tool             string   `json:"tool"`
	Skill            string   `json:"skill,omitempty"`
	Phase            string   `json:"phase"`
	NativeDecision   string   `json:"native_decision"`
	ArgsDigest       string   `json:"args_digest"`
	ResourcesTouched []string `json:"resources_touched,omitempty"`
	DigestKeyID      string   `json:"digest_key_id,omitempty"`
	ArgsCiphertext   string   `json:"args_ciphertext,omitempty"`
	RecipientKeyIDs  []string `json:"recipient_key_ids,omitempty"`
	// ArgsStatus is sent only to an args_status_v1 catalog.
	ArgsStatus       string `json:"args_status,omitempty"`
	HarnessSessionID string `json:"harness_session_id,omitempty"`
	ToolUseID        string `json:"tool_use_id,omitempty"`
	ObservedAt       string `json:"observed_at"`
	// Caller metadata, the same columns the authorize path fills.
	// caller_origin is never set: no hook input says interactive or
	// automation, so it stays unknown.
	CallerHarness    string `json:"caller_harness,omitempty"`
	CallerSessionRef string `json:"caller_session_ref,omitempty"`
	// Trace and SessionRef come from the daemon collector's
	// stamp, which sets them only for a trace_ref_v1 catalog.
	Trace      *traceref.TraceRef `json:"trace,omitempty"`
	SessionRef string             `json:"session_ref,omitempty"`
	// Outcome, ErrorCategory, ErrorCode and DurationMs come
	// from the collector's outcome stamp, which sets them only for an
	// outcome_v1 catalog.
	Outcome       outcome.Outcome       `json:"outcome,omitempty"`
	ErrorCategory outcome.ErrorCategory `json:"error_category,omitempty"`
	ErrorCode     outcome.ErrorCode     `json:"error_code,omitempty"`
	DurationMs    *int64                `json:"duration_ms,omitempty"`
}

// hookCallerSessionRef is an opaque, stable reference to a harness session.
// The raw session id is hashed so the value always passes the catalog's
// caller_session_ref check (a record that fails it is dropped) and carries
// no harness-supplied text. Empty in, empty out (unknown).
func hookCallerSessionRef(sessionID string) string {
	if sessionID == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(sessionID))
	return "session:" + hex.EncodeToString(sum[:16])
}

// spoolHarnessToolRecord decodes only the contract fields from a hook spool
// record. The hook writes the agent id as harness_id.
type spoolHarnessToolRecord struct {
	HarnessID        string   `json:"harness_id"`
	HarnessKind      string   `json:"harness_kind"`
	Tool             string   `json:"tool"`
	Skill            string   `json:"skill"`
	Phase            string   `json:"phase"`
	NativeDecision   string   `json:"native_decision"`
	ArgsDigest       string   `json:"args_digest"`
	ResourcesTouched []string `json:"resources_touched"`
	DigestKeyID      string   `json:"digest_key_id"`
	ArgsCiphertext   string   `json:"args_ciphertext"`
	RecipientKeyIDs  []string `json:"recipient_key_ids"`
	ArgsStatus       string   `json:"args_status"`
	HarnessSessionID string   `json:"harness_session_id"`
	ToolUseID        string   `json:"tool_use_id"`
	ObservedAt       string   `json:"observed_at"`
	// Trace and SessionRef are the collector's stamp (see TraceStamper),
	// not hook output.
	Trace      *traceref.TraceRef `json:"trace"`
	SessionRef string             `json:"session_ref"`
	// The outcome fields are the collector's outcome stamp, not hook output.
	Outcome       outcome.Outcome       `json:"outcome"`
	ErrorCategory outcome.ErrorCategory `json:"error_category"`
	ErrorCode     outcome.ErrorCode     `json:"error_code"`
	DurationMs    *int64                `json:"duration_ms"`
}

// harnessAuditRecordFrom maps one spool record to the contract. Records that
// cannot satisfy the contract's required fields, or whose time the catalog's
// decoder cannot read, are rejected so a single bad line cannot hold the spool
// behind a permanent 400.
func harnessAuditRecordFrom(raw json.RawMessage) (harnessAuditRecord, bool) {
	var rec spoolHarnessToolRecord
	if json.Unmarshal(raw, &rec) != nil {
		return harnessAuditRecord{}, false
	}
	switch rec.HarnessKind {
	case "claude", "codex", "opencode", "cursor", "pi":
	default:
		return harnessAuditRecord{}, false
	}
	if rec.Tool == "" || rec.Phase == "" || rec.NativeDecision == "" || rec.ArgsDigest == "" || new(time.Time).UnmarshalText([]byte(rec.ObservedAt)) != nil {
		return harnessAuditRecord{}, false
	}
	out := harnessAuditRecord{
		EventClass:       EventClassHarnessTool,
		HarnessAgentID:   rec.HarnessID,
		HarnessKind:      rec.HarnessKind,
		Tool:             storableText(rec.Tool, maxToolNameChars),
		Skill:            storableText(rec.Skill, anyLength),
		Phase:            rec.Phase,
		NativeDecision:   rec.NativeDecision,
		ArgsDigest:       rec.ArgsDigest,
		ResourcesTouched: storableTexts(rec.ResourcesTouched),
		DigestKeyID:      rec.DigestKeyID,
		ArgsCiphertext:   rec.ArgsCiphertext,
		RecipientKeyIDs:  rec.RecipientKeyIDs,
		ArgsStatus:       sendableArgsStatus(rec.ArgsStatus, rec.ArgsCiphertext),
		HarnessSessionID: storableText(rec.HarnessSessionID, maxSessionIDChars),
		ToolUseID:        rec.ToolUseID,
		ObservedAt:       rec.ObservedAt,
		CallerHarness:    canonicalHarnessKind(rec.HarnessKind),
		CallerSessionRef: hookCallerSessionRef(rec.HarnessSessionID),
		Trace:            rec.Trace,
		SessionRef:       rec.SessionRef,
	}
	out.Outcome, out.ErrorCategory, out.ErrorCode, out.DurationMs = sendableOutcome(rec.Outcome, rec.ErrorCategory, rec.ErrorCode, rec.DurationMs)
	return out, true
}

type harnessAuditFlushClient struct {
	baseURL     string
	path        string
	headers     map[string]string
	client      *http.Client
	requestMu   sync.Mutex
	nextRequest time.Time
	pause       time.Duration // between requests
	features    FeatureSource // nil when not known
}

// NewHarnessAuditFlushClientFromConfig returns nil without a runtime token:
// the audit:flush route authenticates the installation.
func NewHarnessAuditFlushClientFromConfig(cfg CollectorConfig, timeout time.Duration) HarnessAuditFlushClient {
	if cfg.Token() == "" {
		return nil
	}
	return &harnessAuditFlushClient{
		baseURL: cfg.ControlPlaneURL(),
		path:    "/api/v1/runtime/audit:flush",
		headers: map[string]string{"Authorization": "Bearer " + cfg.Token()},
		client:  runtimetoken.NewHTTPClient(timeout),
		pause:   100 * time.Millisecond,
	}
}

// harnessAuditItem is a queued record with its encoded wire form.
type harnessAuditItem struct {
	raw  json.RawMessage
	rec  harnessAuditRecord
	body []byte
}

func (i *harnessAuditItem) encode() (err error) {
	i.body, err = json.Marshal(i.rec)
	return err
}

// dropCiphertext leaves the ciphertext out and sets status. The recipient keys
// stay.
func (i *harnessAuditItem) dropCiphertext(status string) error {
	i.rec.ArgsCiphertext, i.rec.ArgsStatus = "", status
	return i.encode()
}

const (
	harnessAuditBodyStart = `{"records":[`
	harnessAuditBodyEnd   = `]}`
)

func harnessAuditBody(items []harnessAuditItem) []byte {
	bodies := make([][]byte, len(items))
	for i := range items {
		bodies[i] = items[i].body
	}
	return slices.Concat([]byte(harnessAuditBodyStart), bytes.Join(bodies, []byte(",")), []byte(harnessAuditBodyEnd))
}

// harnessAuditFits counts the first items that fit one request.
func harnessAuditFits(items []harnessAuditItem) int {
	size := len(harnessAuditBodyStart) + len(harnessAuditBodyEnd) - 1 // the first has no comma
	for n := range items {
		size += len(items[n].body) + 1
		if n == harnessAuditBatchMax || size > auditFlushBodyMax {
			return n
		}
	}
	return len(items)
}

// FlushHarnessAudit maps each spool record to the contract and POSTs them in
// order, in requests within the catalog's record and body limits. Delivery is
// at-least-once: a failed request returns an error so the collector keeps its
// cursor and retries. A record that is malformed or too large does not hold up
// the others: it is listed in Unsent, and sent without its ciphertext when only
// that is at fault.
func (c *harnessAuditFlushClient) FlushHarnessAudit(ctx context.Context, records []json.RawMessage) (HarnessAuditFlushResult, error) {
	var res HarnessAuditFlushResult
	items := make([]harnessAuditItem, 0, len(records))
	sendStatus, tooLargeStatus := c.sendsArgsStatus(), ""
	if sendStatus {
		tooLargeStatus = argsCiphertextTooLarge
	}
	for _, raw := range records {
		rec, ok := harnessAuditRecordFrom(raw)
		if !ok {
			res.Unsent = append(res.Unsent, UnsentRecord{Reason: quarantineMalformed, Record: raw})
			continue
		}
		if !sendStatus {
			rec.ArgsStatus = ""
		}
		item := harnessAuditItem{raw: raw, rec: rec}
		if err := item.encode(); err != nil {
			return res, fmt.Errorf("marshal harness_tool audit flush: %w", err)
		}
		_, badCiphertext := base64.StdEncoding.DecodeString(rec.ArgsCiphertext)
		if badCiphertext != nil || harnessAuditFits([]harnessAuditItem{item}) == 0 && rec.ArgsCiphertext != "" {
			status := tooLargeStatus
			if badCiphertext != nil {
				status = ""
			}
			if err := item.dropCiphertext(status); err != nil {
				return res, fmt.Errorf("marshal harness_tool audit flush: %w", err)
			}
			res.Unsent = append(res.Unsent, UnsentRecord{Reason: unsentCiphertext, Record: raw})
		}
		if harnessAuditFits([]harnessAuditItem{item}) == 0 {
			res.Unsent = addUnsent(res.Unsent, UnsentRecord{Reason: unsentTooLarge, Record: raw})
			continue
		}
		items = append(items, item)
	}

	post := func(items []harnessAuditItem) error {
		n, skipped, canonical, err := c.flushChunk(ctx, harnessAuditBody(items))
		if err == nil {
			res.Upserted += n
			res.Skipped += skipped
			if skipped == 0 {
				res.Canonical.add(canonical)
				for _, item := range items {
					if item.rec.Trace != nil && item.rec.Trace.Validate() == nil {
						res.Accepted = append(res.Accepted, *item.rec.Trace)
					}
				}
			}
		}
		return err
	}
	send := func(items []harnessAuditItem) error { return sendWithoutRefusedStatus(items, post) }
	alone := func(item harnessAuditItem, answer string) error {
		reason := unsentTooLarge
		if item.rec.ArgsCiphertext != "" {
			if err := item.dropCiphertext(tooLargeStatus); err != nil {
				return fmt.Errorf("marshal harness_tool audit flush: %w", err)
			}
			if err := send([]harnessAuditItem{item}); err == nil {
				reason = unsentCiphertext
			} else if tooLarge(err) == "" {
				return err
			}
		}
		res.Unsent = addUnsent(res.Unsent, UnsentRecord{Reason: reason, CatalogError: answer, Record: item.raw})
		return nil
	}
	for len(items) > 0 {
		n := harnessAuditFits(items)
		if err := sendSplitting(items[:n], send, alone); err != nil {
			return res, err
		}
		items = items[n:]
	}
	return res, nil
}

func (c *harnessAuditFlushClient) flushChunk(ctx context.Context, body []byte) (int, int, CanonicalIDs, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+c.path, bytes.NewReader(body))
	if err != nil {
		return 0, 0, CanonicalIDs{}, fmt.Errorf("build harness_tool audit flush request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range c.headers {
		req.Header.Set(k, v)
	}

	c.requestMu.Lock()
	defer c.requestMu.Unlock()
	if wait := time.Until(c.nextRequest); wait > 0 {
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return 0, 0, CanonicalIDs{}, ctx.Err()
		case <-timer.C:
		}
	}
	resp, err := c.client.Do(req)
	c.nextRequest = time.Now().Add(c.pause)
	if err != nil {
		return 0, 0, CanonicalIDs{}, fmt.Errorf("harness_tool audit flush request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return 0, 0, CanonicalIDs{}, fmt.Errorf("harness_tool audit %w", decisionFlushResponseError(resp))
	}
	var res struct {
		Upserted    int            `json:"upserted"`
		Skipped     int            `json:"skipped"`
		SkipReasons map[string]int `json:"skip_reasons"`
		CanonicalIDs
	}
	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		return 0, 0, CanonicalIDs{}, fmt.Errorf("decode harness_tool audit flush response: %w", err)
	}
	if res.Skipped > 0 {
		slog.Warn("audit collector: the catalog skipped harness_tool records", "skipped", res.Skipped, "reasons", res.SkipReasons)
	}
	return res.Upserted, res.Skipped, res.CanonicalIDs, nil
}
