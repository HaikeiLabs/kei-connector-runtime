package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/runtimetoken"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/sessionid"
)

// credentialEventsBatchMax and credentialEventsBodyMax are the catalog's caps
// on POST /api/v1/runtime/credential-events:batchCreate (records per request
// and body bytes).
const (
	credentialEventsBatchMax = 100
	credentialEventsBodyMax  = 1 << 20
)

// ErrCredentialRouteUnavailable is returned by FlushCredential when the
// catalog has no credential-events route (404: a catalog older than P1a). The
// collector then treats the records as having no route, as before, so the
// spool never stalls behind an older catalog.
var ErrCredentialRouteUnavailable = errors.New("credential-events route is not available on this catalog")

// credentialRunRecord is the only shape sent to credential-events:batchCreate:
// the catalog's allowlist for kei.proxy-run-event/v1 (it refuses any other
// field). It is built field by field from the spool record, so a field added
// to the spool later is never forwarded. The spool's raw ks_ session_id is
// replaced by session_ref, its hash; the raw token never leaves the runtime.
type credentialRunRecord struct {
	Schema          string          `json:"schema"`
	EventClass      string          `json:"event_class"`
	ObservedAt      json.RawMessage `json:"observed_at"`
	ConnectorIDs    []string        `json:"connector_ids,omitempty"`
	Fields          []string        `json:"fields,omitempty"`
	Command         string          `json:"command"`
	ArgsDigest      string          `json:"args_digest"`
	DigestKeyID     string          `json:"digest_key_id,omitempty"`
	ArgsCiphertext  string          `json:"args_ciphertext,omitempty"`
	RecipientKeyIDs []string        `json:"recipient_key_ids,omitempty"`
	Outcome         string          `json:"outcome"`
	ExitCode        int             `json:"exit_code"`
	SessionRef      string          `json:"session_ref,omitempty"`
}

// spoolCredentialRecord is the spool form written by `kei-proxy run`
// (internal/run runAuditEvent).
type spoolCredentialRecord struct {
	credentialRunRecord
	SessionID string `json:"session_id"`
}

func credentialRunRecordFrom(raw json.RawMessage) (credentialRunRecord, bool) {
	var rec spoolCredentialRecord
	if json.Unmarshal(raw, &rec) != nil || rec.EventClass != EventClassCredential || len(rec.ObservedAt) == 0 {
		return credentialRunRecord{}, false
	}
	out := rec.credentialRunRecord
	out.SessionRef = ""
	if rec.SessionID != "" {
		out.SessionRef = sessionid.KSRef(rec.SessionID)
	}
	return out, true
}

type credentialFlushClient struct {
	url     string
	headers map[string]string
	client  *http.Client
}

// NewCredentialFlushClientFromConfig ships credential run records to the
// catalog (P1, HAI-1413). It returns nil without a runtime token: the route
// authenticates the installation.
func NewCredentialFlushClientFromConfig(cfg CollectorConfig, timeout time.Duration) CredentialFlushClient {
	if cfg.Token() == "" {
		return nil
	}
	return &credentialFlushClient{
		url:     cfg.ControlPlaneURL() + "/api/v1/runtime/credential-events:batchCreate",
		headers: map[string]string{"Authorization": "Bearer " + cfg.Token()},
		client:  runtimetoken.NewHTTPClient(timeout),
	}
}

// FlushCredential maps each spool record to the catalog's shape and POSTs
// them in chunks within the catalog's caps. It returns the number of records
// the catalog holds (created or already there). Delivery is at-least-once:
// the catalog derives record_id from the record's bytes, so a retried batch
// is idempotent. A record the catalog refuses (INVALID_ARGUMENT) or that
// cannot be mapped is dropped and logged by reason, never retried. A 404
// returns ErrCredentialRouteUnavailable; any other failure returns an error
// so the collector keeps its cursor and retries.
func (c *credentialFlushClient) FlushCredential(ctx context.Context, records []json.RawMessage) (int, error) {
	out := make([]credentialRunRecord, 0, len(records))
	for _, raw := range records {
		if rec, ok := credentialRunRecordFrom(raw); ok {
			out = append(out, rec)
		} else {
			slog.Warn("audit collector dropped a credential record it cannot map", "reason", "malformed")
		}
	}
	stored := 0
	for len(out) > 0 {
		chunk, rest, err := credentialChunk(out)
		if err != nil {
			return stored, err
		}
		n, err := c.flushChunk(ctx, chunk)
		if err != nil {
			return stored, err
		}
		stored += n
		out = rest
	}
	return stored, nil
}

// credentialChunk splits off the longest prefix of records that fits the
// catalog's caps, with its encoded body.
func credentialChunk(records []credentialRunRecord) (chunk, rest []credentialRunRecord, err error) {
	n := min(len(records), credentialEventsBatchMax)
	for n > 0 {
		body, err := json.Marshal(map[string][]credentialRunRecord{"records": records[:n]})
		if err != nil {
			return nil, nil, fmt.Errorf("marshal credential flush: %w", err)
		}
		if len(body) <= credentialEventsBodyMax || n == 1 {
			return records[:n], records[n:], nil
		}
		n /= 2
	}
	return nil, nil, errors.New("credential flush: empty chunk")
}

type credentialFlushResponse struct {
	Results []struct {
		Index  int    `json:"index"`
		Status string `json:"status"`
		Reason string `json:"reason"`
	} `json:"results"`
	Created       int `json:"created"`
	AlreadyExists int `json:"already_exists"`
	Invalid       int `json:"invalid"`
}

func (c *credentialFlushClient) flushChunk(ctx context.Context, records []credentialRunRecord) (int, error) {
	body, err := json.Marshal(map[string][]credentialRunRecord{"records": records})
	if err != nil {
		return 0, fmt.Errorf("marshal credential flush: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(body))
	if err != nil {
		return 0, fmt.Errorf("build credential flush request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range c.headers {
		req.Header.Set(k, v)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("credential flush request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		return 0, ErrCredentialRouteUnavailable
	case resp.StatusCode != http.StatusOK:
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		return 0, fmt.Errorf("credential flush returned status %d", resp.StatusCode)
	}
	var out credentialFlushResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return 0, fmt.Errorf("decode credential flush response: %w", err)
	}
	if out.Invalid > 0 {
		reasons := map[string]int{}
		for _, r := range out.Results {
			if r.Status == "INVALID_ARGUMENT" {
				reasons[r.Reason]++
			}
		}
		for _, reason := range sortedKeys(reasons) {
			slog.Warn("audit collector dropped credential records the catalog refused", "reason", reason, "records", reasons[reason])
		}
	}
	return out.Created + out.AlreadyExists, nil
}
