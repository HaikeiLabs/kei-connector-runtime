package runtime

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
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
	// credentialCiphertextMax is its cap on one record's decoded ciphertext.
	credentialCiphertextMax = 64 << 10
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

// CredentialFlushResult reports what one FlushCredential call did.
type CredentialFlushResult struct {
	// Stored counts the records the catalog holds (created or already there).
	Stored int
	// Unsent lists the records that were not sent as they are.
	Unsent []UnsentRecord
}

type credentialItem struct {
	raw json.RawMessage
	rec credentialRunRecord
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
// them in chunks within the catalog's caps. Delivery is at-least-once: the
// catalog derives record_id from the record's bytes, so a retried batch is
// idempotent. A record that cannot be mapped or that the catalog refuses is
// listed in Unsent and never retried; one whose ciphertext is over the
// catalog's cap is sent without it. A 404 returns ErrCredentialRouteUnavailable;
// any other failure returns an error so the collector keeps its cursor and
// retries.
func (c *credentialFlushClient) FlushCredential(ctx context.Context, records []json.RawMessage) (CredentialFlushResult, error) {
	var res CredentialFlushResult
	items := make([]credentialItem, 0, len(records))
	for _, raw := range records {
		rec, ok := credentialRunRecordFrom(raw)
		if !ok {
			res.Unsent = append(res.Unsent, UnsentRecord{Reason: quarantineMalformed, Record: raw})
			continue
		}
		if base64.StdEncoding.DecodedLen(len(rec.ArgsCiphertext))-strings.Count(rec.ArgsCiphertext, "=") > credentialCiphertextMax {
			rec.ArgsCiphertext = ""
			res.Unsent = append(res.Unsent, UnsentRecord{Reason: unsentCiphertext, Record: raw})
		}
		items = append(items, credentialItem{raw: raw, rec: rec})
	}
	send := func(items []credentialItem) error { return c.flushChunk(ctx, items, &res) }
	alone := func(item credentialItem, answer *decisionFlushHTTPError) error {
		if !answer.tooLarge() {
			// This route judges each record in a 200 answer, so the request is
			// at fault.
			return fmt.Errorf("credential %w", answer)
		}
		res.Unsent = append(res.Unsent, UnsentRecord{Reason: unsentTooLarge, CatalogError: answer.answer(), Record: item.raw})
		return nil
	}
	for len(items) > 0 {
		n, err := credentialFits(items)
		if err != nil {
			return res, err
		}
		if err := sendSplitting(items[:n], send, alone); err != nil {
			return res, err
		}
		items = items[n:]
	}
	return res, nil
}

func credentialBody(items []credentialItem) ([]byte, error) {
	records := make([]credentialRunRecord, len(items))
	for i := range items {
		records[i] = items[i].rec
	}
	body, err := json.Marshal(map[string][]credentialRunRecord{"records": records})
	if err != nil {
		return nil, fmt.Errorf("marshal credential flush: %w", err)
	}
	return body, nil
}

// credentialFits counts first items that fit the catalog's caps, at least one.
func credentialFits(items []credentialItem) (int, error) {
	n := min(len(items), credentialEventsBatchMax)
	for ; n > 1; n /= 2 {
		body, err := credentialBody(items[:n])
		if err != nil {
			return 0, err
		}
		if len(body) <= credentialEventsBodyMax {
			break
		}
	}
	return n, nil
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

func (c *credentialFlushClient) flushChunk(ctx context.Context, items []credentialItem, res *CredentialFlushResult) error {
	body, err := credentialBody(items)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build credential flush request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range c.headers {
		req.Header.Set(k, v)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("credential flush request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		return ErrCredentialRouteUnavailable
	case resp.StatusCode != http.StatusOK:
		return fmt.Errorf("credential %w", decisionFlushResponseError(resp))
	}
	var out credentialFlushResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return fmt.Errorf("decode credential flush response: %w", err)
	}
	for _, r := range out.Results {
		if r.Status == "INVALID_ARGUMENT" && r.Index >= 0 && r.Index < len(items) {
			res.Unsent = append(res.Unsent, UnsentRecord{Reason: quarantineCatalogRejected, CatalogError: safeCatalogErrorText(r.Reason), Record: items[r.Index].raw})
		}
	}
	res.Stored += out.Created + out.AlreadyExists
	return nil
}
