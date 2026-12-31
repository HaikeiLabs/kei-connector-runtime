package runtime

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"time"
)

// Reasons for keeping a record on disk instead of sending it as it is.
const (
	// unsentCiphertext: the record was sent without its ciphertext, which is
	// over a limit of the control plane or not base64.
	unsentCiphertext = "ciphertext_not_sent"
	// unsentTooLarge: too large even without ciphertext.
	unsentTooLarge = "too_large"
	// unsentUnreadable: the line is not JSON, for example because its write was
	// cut short.
	unsentUnreadable = "unreadable"
	// unsentUnknownClass: this release does not know the event_class. A newer
	// one wrote the record.
	unsentUnknownClass = "unknown_class"
)

// auditFlushBodyMax and auditFlushRecordsMax are the catalog's limits on one
// audit:flush request: its encoded body, and its records.
const (
	auditFlushBodyMax    = 1 << 20
	auditFlushRecordsMax = 100
)

const (
	auditFlushBodyStart = `{"records":[`
	auditFlushBodyEnd   = `]}`
)

// wireRecord is a record with its encoded wire form.
type wireRecord interface{ wire() []byte }

func auditFlushBody[T wireRecord](items []T) []byte {
	bodies := make([][]byte, len(items))
	for i := range items {
		bodies[i] = items[i].wire()
	}
	return slices.Concat([]byte(auditFlushBodyStart), bytes.Join(bodies, []byte(",")), []byte(auditFlushBodyEnd))
}

// auditFlushFits counts the first items that fit one request.
func auditFlushFits[T wireRecord](items []T) int {
	size := len(auditFlushBodyStart) + len(auditFlushBodyEnd) - 1 // the first has no comma
	for n := range items {
		size += len(items[n].wire()) + 1
		if n == auditFlushRecordsMax || size > auditFlushBodyMax {
			return n
		}
	}
	return len(items)
}

func fitsAlone[T wireRecord](item T) bool { return auditFlushFits([]T{item}) == 1 }

// UnsentRecord is a queued record the control plane will not take as it is. The
// collector keeps it in <queue>.unsent, counts it by reason, and goes on.
type UnsentRecord struct {
	Reason string
	// CatalogError is the control plane's answer. It never carries record
	// contents.
	CatalogError string
	Record       json.RawMessage
}

var sessionTokenField = regexp.MustCompile(`"session_id"\s*:\s*"(?:[^"\\]|\\.)*"?,?`)

// unparsed returns a line that is no audit record, to keep it. A line that is
// not JSON becomes a JSON string without the session token.
func unparsed(line []byte) UnsentRecord {
	if json.Valid(line) {
		return UnsentRecord{Reason: quarantineMalformed, Record: line}
	}
	text, _ := json.Marshal(string(sessionTokenField.ReplaceAll(line, nil))) // a string always encodes
	return UnsentRecord{Reason: unsentUnreadable, Record: text}
}

// addUnsent adds a record. One that was listed as sent without its ciphertext,
// and then was too large even so, is listed as too large only.
func addUnsent(unsent []UnsentRecord, add UnsentRecord) []UnsentRecord {
	for i := range unsent {
		if &unsent[i].Record[0] == &add.Record[0] {
			unsent[i] = add
			return unsent
		}
	}
	return append(unsent, add)
}

// sendSplitting sends items in order. When they are too large it halves them
// until the large item stands alone, and hands that to alone. Only size can be
// blamed on a record. A 400 is the same answer for a bad record and for a
// request it cannot read at all, so that, like any other error, is retried
// whole.
func sendSplitting[T any](items []T, send func([]T) error, alone func(item T, answer string) error) error {
	err := send(items)
	if !errors.Is(err, errTooLarge) {
		return err
	}
	if len(items) == 1 {
		return alone(items[0], flushAnswer(err))
	}
	mid := len(items) / 2
	if err := sendSplitting(items[:mid], send, alone); err != nil {
		return err
	}
	return sendSplitting(items[mid:], send, alone)
}

// keepUnsent appends records to <queue>.unsent and counts them in st. The caller
// holds the queue's lock, and saves st, with the cursor, only after this
// succeeds: a crash between the two can keep a record twice, but never loses
// one. Nothing deletes the file, so the log line carries its size.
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
		c.logger.Warn("audit records that cannot be sent as they are; kept on disk",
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

// writeUnsent is replaced by tests to act as a full disk.
var writeUnsent = writeAll

func writeAll(f *os.File, data []byte) error {
	_, err := f.Write(data)
	return err
}

// appendSynced appends whole lines to an owner-only file and returns its new
// size. A failed write is undone. A fragment that a crash left behind is ended
// first, so that no record is glued to it.
func appendSynced(path string, data []byte) (size int64, err error) {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return 0, err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	info, err := f.Stat()
	if err != nil {
		return 0, err
	}
	old := info.Size()
	if old > 0 {
		last := make([]byte, 1)
		if _, err := f.ReadAt(last, old-1); err != nil {
			return 0, err
		}
		if last[0] != '\n' {
			data = append([]byte{'\n'}, data...)
		}
	}
	if err := errors.Join(writeUnsent(f, data), f.Sync()); err != nil {
		return 0, errors.Join(err, f.Truncate(old))
	}
	return old + int64(len(data)), nil
}
