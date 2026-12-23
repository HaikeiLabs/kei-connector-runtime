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
	"time"
)

// QueueLeft counts the records of one audit queue that the control plane has
// not confirmed.
type QueueLeft struct {
	Path string
	// Queued records still wait to be sent. Err says why, when the last try
	// failed.
	Queued int64
	Err    error
	// Unsent counts the lines of <queue>.unsent by reason.
	Unsent map[string]int64
	// SetAside counts the unsent records of other installations' queues.
	SetAside int64
	// Busy is true when another process held the queue's lock, so records it
	// moved meanwhile can make the count wrong.
	Busy bool
}

// Total is the number of records left for any reason.
func (l QueueLeft) Total() int64 {
	n := l.Queued + l.SetAside
	for _, unsent := range l.Unsent {
		n += unsent
	}
	return n
}

// Drain sends the queue until it is empty, retrying after an error, and counts
// what is left. It returns within limit, or soon after ctx ends. Another
// process may write to the queue or send it at the same time.
func (c *Collector) Drain(ctx context.Context, limit time.Duration) QueueLeft {
	reserve := min(time.Second, limit/5) // to count at the end
	sendCtx, cancel := context.WithTimeout(ctx, limit-reserve)
	defer cancel()
	var cause error // of the last try that ran to its end
	for wait := time.Second; ; {
		_, err := c.Run(sendCtx)
		pause := 50 * time.Millisecond // hooks added records meanwhile
		switch {
		case err == nil:
			cause, wait = nil, time.Second
			if left, err := c.countLeft(sendCtx); err == nil && left.Queued == 0 {
				return left
			}
		case sendCtx.Err() != nil:
			if cause == nil {
				cause = err
			}
		default:
			cause = err
			pause, wait = wait, min(2*wait, 5*time.Second)
			if delay, throttled := lifecycleRetryDelay(err); throttled {
				pause = delay
			}
		}
		// Without time for another try, there is nothing to wait for.
		if deadline, _ := sendCtx.Deadline(); sendCtx.Err() == nil && time.Until(deadline) > pause {
			select {
			case <-sendCtx.Done():
			case <-time.After(pause):
				continue
			}
		}
		break
	}
	countCtx, cancelCount := context.WithTimeout(context.WithoutCancel(ctx), reserve/2)
	defer cancelCount()
	left, err := c.countLeft(countCtx)
	switch {
	case err != nil:
		cause = errors.Join(cause, err)
	case left.Queued == 0:
		return left
	case ctx.Err() != nil:
		cause = fmt.Errorf("stopped by a signal: %w", orUnfinished(cause))
	default:
		cause = fmt.Errorf("time limit of %s: %w", limit, orUnfinished(cause))
	}
	left.Err = cause
	return left
}

func orUnfinished(cause error) error {
	if cause == nil {
		return errors.New("records were still arriving")
	}
	return cause
}

// countLeft counts under the queue's lock, or without it when ctx ends first.
func (c *Collector) countLeft(ctx context.Context) (QueueLeft, error) {
	left := QueueLeft{Path: c.jsonlPath}
	if _, err := os.Stat(filepath.Dir(c.jsonlPath)); errors.Is(err, fs.ErrNotExist) {
		return left, nil
	}
	count := func() (err error) {
		if left.Queued, err = countQueued(c.jsonlPath); err != nil {
			return err
		}
		left.Unsent, err = countUnsent(c.jsonlPath + unsentSuffix)
		return err
	}
	err := c.spool.withLockContext(ctx, count)
	if errors.Is(err, errSpoolLockHeld) {
		left.Busy = true
		err = count()
	}
	if err != nil {
		return left, fmt.Errorf("count the audit queue: %w", err)
	}
	root := (&QueueOwner{spool: c.spool}).setAsideRoot()
	folders, err := os.ReadDir(root)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return left, err
	}
	for _, folder := range folders {
		if !folder.IsDir() {
			continue
		}
		n, err := countQueued(filepath.Join(root, folder.Name(), filepath.Base(c.jsonlPath)))
		if err != nil {
			return left, fmt.Errorf("count a set-aside audit queue: %w", err)
		}
		left.SetAside += n
	}
	return left, nil
}

// countQueued counts the records of the queue at path behind its position.
func countQueued(path string) (int64, error) {
	s := NewAuditSpool(path, 0)
	st, err := readCollectorState(s.collectorPath())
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
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	counts := map[string]int64{}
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
			kept.Reason = "unreadable" // cut short by a crash
		}
		counts[kept.Reason]++
	}
}
