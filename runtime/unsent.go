package runtime

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"
)

// Reasons for keeping a record on disk instead of sending it as it is.
const (
	// unsentCiphertext: the record was sent without its ciphertext, which alone
	// is over a limit of the control plane.
	unsentCiphertext = "ciphertext_not_sent"
	// unsentTooLarge: too large even without ciphertext.
	unsentTooLarge = "too_large"
)

// auditFlushBodyMax is the catalog's limit on the encoded body of an
// audit:flush request.
const auditFlushBodyMax = 1 << 20

// UnsentRecord is a queued record the control plane will not take as it is. The
// collector keeps it in <queue>.unsent, counts it by reason, and goes on.
type UnsentRecord struct {
	Reason string
	// CatalogError is the control plane's answer. It never carries record
	// contents.
	CatalogError string
	Record       json.RawMessage
}

// refusal returns the control plane's answer if it refused the records
// themselves, so that a smaller request can isolate the one at fault. Any other
// error is about the connection, the credential or load, and is retried whole.
func refusal(err error) *decisionFlushHTTPError {
	var answer *decisionFlushHTTPError
	if errors.As(err, &answer) && answer.rejectsRecords() {
		return answer
	}
	return nil
}

func unsentRefused(raw json.RawMessage, answer *decisionFlushHTTPError) UnsentRecord {
	reason := quarantineCatalogRejected
	if answer.statusCode == http.StatusRequestEntityTooLarge {
		reason = unsentTooLarge
	}
	return UnsentRecord{Reason: reason, CatalogError: fmt.Sprintf("status %d %s", answer.statusCode, answer.detail()), Record: raw}
}

// sendSplitting sends items in order. When the control plane refuses them it
// halves them until the refused item stands alone, and hands that to alone.
func sendSplitting[T any](items []T, send func([]T) error, alone func(T, *decisionFlushHTTPError) error) error {
	err := send(items)
	answer := refusal(err)
	if answer == nil {
		return err
	}
	if len(items) == 1 {
		return alone(items[0], answer)
	}
	mid := len(items) / 2
	if err := sendSplitting(items[:mid], send, alone); err != nil {
		return err
	}
	return sendSplitting(items[mid:], send, alone)
}

// keepUnsent appends records to <queue>.unsent and counts them in st. The caller
// saves st, and with it the cursor, only after this succeeds: a crash between
// the two can keep a record twice, but never loses one. Nothing deletes the
// file, so the log line carries its size.
func (c *Collector) keepUnsent(records []UnsentRecord, st *collectorState) error {
	if len(records) == 0 {
		return nil
	}
	path := c.jsonlPath + unsentSuffix
	var lines bytes.Buffer
	counts, answers := map[string]int{}, map[string]string{}
	for _, r := range records {
		line, err := json.Marshal(struct {
			KeptAt       time.Time       `json:"kept_at"`
			Reason       string          `json:"reason"`
			CatalogError string          `json:"catalog_error,omitempty"`
			Record       json.RawMessage `json:"record"`
		}{time.Now().UTC(), r.Reason, r.CatalogError, withoutSessionToken(r.Record)})
		if err != nil {
			return fmt.Errorf("keep unsent audit record: %w", err)
		}
		lines.Write(append(line, '\n'))
		counts[r.Reason]++
		if r.CatalogError != "" {
			answers[r.Reason] = r.CatalogError
		}
	}
	size, err := appendSynced(path, lines.Bytes())
	if err != nil {
		return fmt.Errorf("keep unsent audit records: %w", err)
	}
	if st.Unsent == nil {
		st.Unsent = map[string]int64{}
	}
	for _, reason := range sortedKeys(counts) {
		st.Unsent[reason] += int64(counts[reason])
		c.logger.Warn("audit records the control plane does not take as they are; kept on disk",
			"path", path, "reason", reason, "records", counts[reason], "file_bytes", size, "catalog_error", answers[reason])
	}
	return nil
}

const unsentSuffix = ".unsent"

// withoutSessionToken drops the raw session token, which the queue holds only
// until a record is sent.
func withoutSessionToken(record json.RawMessage) json.RawMessage {
	var fields map[string]json.RawMessage
	if json.Unmarshal(record, &fields) != nil {
		return record
	}
	delete(fields, "session_id")
	out, err := json.Marshal(fields)
	if err != nil {
		return record
	}
	return out
}

// appendSynced appends data to an owner-only file and returns its new size.
func appendSynced(path string, data []byte) (int64, error) {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, err
	}
	_, err = f.Write(data)
	info, statErr := f.Stat()
	if err := errors.Join(err, statErr, f.Sync(), f.Close()); err != nil {
		return 0, err
	}
	return info.Size(), nil
}
