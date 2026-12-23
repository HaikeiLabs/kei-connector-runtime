package runtime

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// QueueLeft says what Drain left of one audit queue.
type QueueLeft struct {
	Path string
	// NoQueue is true when nothing was ever recorded at Path.
	NoQueue bool
	// Queued records still wait to be sent. Err says why.
	Queued int64
	Err    error
	// Unknown is true when the queue could not be counted.
	Unknown bool
	// Busy is true when the queue was counted without its lock, so records that
	// another process moved meanwhile can make the numbers wrong.
	Busy bool
	// NoCiphertext counts the records that arrived without their ciphertext.
	NoCiphertext int64
	// SetAside counts the records that no run sends, by reason: those Drain
	// set aside itself, and those it found.
	SetAside, SetAsideEarlier map[string]int64
}

// setAsideOther is the reason of the records in another installation's queue.
const setAsideOther = "belongs to another installation"

// Left is the number of records this run did not deliver.
func (l QueueLeft) Left() int64 {
	n := l.Queued
	for _, aside := range l.SetAside {
		n += aside
	}
	return n
}

// Drain sends the queue until it is empty, retrying after an error, and counts
// what is left. It returns within limit, or soon after ctx ends. Another
// process may write to the queue or send it at the same time.
func (c *Collector) Drain(ctx context.Context, limit time.Duration) QueueLeft {
	left := QueueLeft{Path: c.jsonlPath}
	earlier, _ := countSetAside(c.jsonlPath) // if it fails, all count as new
	reserve := min(time.Second, limit/5)     // to count at the end
	sendCtx, cancel := context.WithTimeout(ctx, limit-reserve)
	defer cancel()
	_, cause := c.SendAll(sendCtx)

	countCtx, cancelCount := context.WithTimeout(context.WithoutCancel(ctx), reserve/2)
	defer cancelCount()
	var err error
	if left.Queued, left.Busy, err = c.queued(countCtx); err == nil {
		left.SetAside, err = countSetAside(c.jsonlPath)
	}
	switch {
	case err != nil:
		left.Unknown = true
		left.Err = errors.Join(cause, fmt.Errorf("count the audit queue: %w", err))
	case left.Queued == 0 && left.Busy:
		left.Unknown = true // a queue being moved can look empty
		left.Err = errors.Join(cause, errors.New("the queue's lock was not available"))
	case left.Queued == 0:
	case ctx.Err() != nil:
		left.Err = fmt.Errorf("stopped by a signal: %w", orUnfinished(cause))
	default:
		left.Err = fmt.Errorf("time limit of %s: %w", limit, orUnfinished(cause))
	}
	left.NoQueue = !left.Unknown && neverUsed(c.jsonlPath)
	left.NoCiphertext = left.SetAside[unsentCiphertext]
	delete(left.SetAside, unsentCiphertext)
	delete(earlier, unsentCiphertext)
	left.SetAsideEarlier = map[string]int64{}
	for reason, n := range left.SetAside {
		if old := min(n, earlier[reason]); old > 0 {
			left.SetAsideEarlier[reason] = old
			left.SetAside[reason] = n - old
		}
		if left.SetAside[reason] == 0 {
			delete(left.SetAside, reason)
		}
	}
	return left
}

// neverUsed reports whether the queue at path has no file yet. Its lock and its
// owner do not count: they are there before the first record.
func neverUsed(path string) bool {
	files, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		return errors.Is(err, fs.ErrNotExist)
	}
	for _, f := range files {
		suffix, ok := strings.CutPrefix(f.Name(), filepath.Base(path))
		if ok && (suffix == "" || suffix[0] == '.') && suffix != ".lock" && suffix != ".owner" {
			return false
		}
	}
	return true
}

func orUnfinished(cause error) error {
	if cause == nil {
		return errors.New("records were still arriving")
	}
	return cause
}

// SendAll sends until the queue is empty or ctx, which needs a deadline, ends.
// After an error it tries again, with a short backoff. It returns the number of
// records sent, and the last error unless the queue is empty.
func (c *Collector) SendAll(ctx context.Context) (sent int, cause error) {
	const firstWait, maxWait = 250 * time.Millisecond, 2 * time.Second
	deadline, _ := ctx.Deadline()
	for wait := firstWait; ; {
		n, err := c.Run(ctx)
		sent += n
		if err == nil {
			var queued int64
			var busy bool
			if queued, busy, err = c.queued(ctx); err == nil && queued == 0 && !busy {
				return sent, nil
			}
		}
		pause := 50 * time.Millisecond // records arrived meanwhile
		switch {
		case err == nil:
			cause, wait = nil, firstWait
		case ctx.Err() != nil:
			if cause == nil {
				cause = err // else the last answer says more than the limit does
			}
		default:
			cause = err
			pause, wait = wait, min(2*wait, maxWait)
			if delay, throttled := lifecycleRetryDelay(err); throttled {
				pause = delay
			} else if left := time.Until(deadline); left > 200*time.Millisecond {
				pause = min(pause, left/2) // use the time that is left
			}
		}
		if ctx.Err() != nil || time.Until(deadline) <= pause {
			return sent, orUnfinished(cause)
		}
		select {
		case <-ctx.Done():
		case <-time.After(pause):
		}
	}
}

// queued counts the records to send under the queue's lock. If it cannot have
// the lock before ctx ends, it counts without it and returns busy.
func (c *Collector) queued(ctx context.Context) (n int64, busy bool, err error) {
	if _, err := os.Stat(filepath.Dir(c.jsonlPath)); errors.Is(err, fs.ErrNotExist) {
		return 0, false, nil
	}
	count := func() (err error) {
		n, err = countQueued(c.jsonlPath)
		return err
	}
	if c.spool.withLockContext(ctx, count) == nil {
		return n, false, nil
	}
	err = count()
	return n, true, err
}

// countSetAside counts the lines of <queue>.unsent by reason, and the unsent
// records of other installations' queues.
func countSetAside(path string) (map[string]int64, error) {
	counts, err := countUnsent(path + unsentSuffix)
	if err != nil {
		return nil, err
	}
	root := (&QueueOwner{spool: NewAuditSpool(path, 0)}).setAsideRoot()
	folders, err := os.ReadDir(root)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	for _, folder := range folders {
		if !folder.IsDir() {
			continue
		}
		n, err := countQueued(filepath.Join(root, folder.Name(), filepath.Base(path)))
		if err != nil {
			return nil, fmt.Errorf("set-aside queue: %w", err)
		}
		if n > 0 {
			counts[setAsideOther] += n
		}
	}
	return counts, nil
}

// countQueued counts the records of the queue at path behind its position.
func countQueued(path string) (int64, error) {
	s := NewAuditSpool(path, 0)
	st, err := readCollectorState(s.collectorPath())
	if errors.Is(err, fs.ErrPermission) {
		return 0, err
	}
	if err != nil {
		st = &collectorState{} // Run sends everything again then
	}
	segs, err := s.segments()
	if err != nil {
		return 0, err
	}
	segs = append(segs, spoolSegment{path: path})
	var total int64
	for _, seg := range segs {
		n, err := countSpoolLines(seg.path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return 0, err
		}
		if seg.seq != 0 && seg.seq == st.Segment {
			n = max(0, n-int64(st.LinesSent))
		}
		total += n
	}
	return total, nil
}

func countUnsent(path string) (map[string]int64, error) {
	counts := map[string]int64{}
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return counts, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	r := bufio.NewReader(f)
	for {
		line, err := nextSpoolLine(r)
		if errors.Is(err, io.EOF) {
			return counts, nil
		}
		if err != nil {
			return nil, err
		}
		var kept struct {
			Reason string `json:"reason"`
		}
		if json.Unmarshal(line, &kept) != nil || kept.Reason == "" {
			kept.Reason = unsentUnreadable // cut short by a crash
		}
		counts[kept.Reason]++
	}
}
