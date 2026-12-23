package runtime

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
)

// The catalog gives the same 400 for one bad record and for a request it cannot
// read at all, for example with a field it does not know. So a refusal counts
// against a record only when the catalog accepted, in the same pass, every field
// that record carries. Until then the queue keeps its position and is retried.

// lookAheadEach is how many later records are tried at most from each of three
// places: right behind the refused ones, the end of the queue, and at random in
// between. The random ones reach every record sooner or later.
var lookAheadEach = 20

// errRefusedWaits means that nothing shows yet whose fault a refusal is.
var errRefusedWaits = errors.New("the control plane refuses harness_tool records and accepted none with the same fields; the request may be at fault, so the queue waits")

// wireFields names the fields of an encoded record, with those of its objects.
func wireFields(body []byte) []string {
	var fields map[string]json.RawMessage
	if json.Unmarshal(body, &fields) != nil {
		return nil
	}
	names := slices.Collect(maps.Keys(fields))
	for name, value := range fields {
		var nested map[string]json.RawMessage
		if value[0] == '{' && json.Unmarshal(value, &nested) == nil {
			for sub := range nested {
				names = append(names, name+"."+sub)
			}
		}
	}
	return names
}

// judgeRefused returns nil when the refused records themselves are at fault.
// Where a field is not shown to be accepted yet, it sends later records that
// carry it, one at a time. They are sent again in their turn, which the catalog
// ignores.
func (c *Collector) judgeRefused(ctx context.Context, res HarnessAuditFlushResult, segs []spoolSegment, skip int) error {
	missing := map[string]bool{}
	for _, r := range res.Refused {
		for _, field := range r.fields {
			missing[field] = true
		}
	}
	accept := func(fields map[string]bool) {
		maps.DeleteFunc(missing, func(field string, _ bool) bool { return fields[field] })
	}
	accept(res.accepted)
	if len(missing) == 0 {
		return nil
	}
	later, err := c.laterRecords(segs, skip, missing)
	if err != nil {
		return err
	}
	for _, record := range later {
		if !carriesAny(record, missing) {
			continue
		}
		res, err := c.HarnessAuditClient.FlushHarnessAudit(ctx, []json.RawMessage{record})
		if err != nil {
			return err
		}
		c.trace.adopt(res.Canonical)
		if accept(res.accepted); len(missing) == 0 {
			return nil
		}
	}
	return fmt.Errorf("%w: %d refused, %d later records tried, fields not accepted yet: %s; last answer: %s",
		errRefusedWaits, len(res.Refused), len(later), strings.Join(slices.Sorted(maps.Keys(missing)), ", "), res.Refused[len(res.Refused)-1].CatalogError)
}

func carriesAny(record json.RawMessage, fields map[string]bool) bool {
	rec, ok := harnessAuditRecordFrom(record)
	if !ok {
		return false
	}
	body, err := json.Marshal(rec)
	return err == nil && slices.ContainsFunc(wireFields(body), func(f string) bool { return fields[f] })
}

// laterRecords picks harness_tool records behind the first skip lines of segs
// that carry one of fields. It reads and stamps the queue in order, so a record
// gets the trace it would get in its turn.
func (c *Collector) laterRecords(segs []spoolSegment, skip int, fields map[string]bool) ([]json.RawMessage, error) {
	var first, middle, last []json.RawMessage
	displaced := 0
	add := func(record json.RawMessage) {
		if len(first) < lookAheadEach {
			first = append(first, record)
			return
		}
		if last = append(last, record); len(last) <= lookAheadEach {
			return
		}
		record, last = last[0], last[1:]
		displaced++
		if len(middle) < lookAheadEach {
			middle = append(middle, record)
		} else if i := rand.IntN(displaced); i < lookAheadEach {
			middle[i] = record
		}
	}
	for _, seg := range segs {
		var lines []string
		pick := func() {
			b := parseBatch(lines)
			c.trace.stampBatch(&b)
			for _, record := range b.harnessTool {
				if carriesAny(record, fields) {
					add(record)
				}
			}
			lines = lines[:0]
		}
		f, err := c.open(seg.path)
		if errors.Is(err, fs.ErrNotExist) {
			skip = 0
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("open audit segment: %w", err)
		}
		r := bufio.NewReader(f)
		for ; ; skip-- {
			line, err := nextSpoolLine(r)
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				_ = f.Close()
				return nil, fmt.Errorf("read audit segment: %w", err)
			}
			if skip > 0 {
				continue
			}
			if lines = append(lines, string(line)); len(lines) == c.batchSize {
				pick()
			}
		}
		pick()
		_ = f.Close()
		skip = 0
	}
	return slices.Concat(first, last, middle), nil
}
