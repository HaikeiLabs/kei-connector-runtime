package hooks

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/auditcrypto"
)

// A hook payload is read as a stream: the fields a record needs are kept, up
// to a limit each, and everything else (above all the tool's result) is
// skipped without being held. A record never depends on the parts that are
// skipped, and input that cannot be read still gives a record, with
// args_status saying what is missing.

const (
	// maxArgsBytes is the largest tool_input that is held. Larger arguments
	// are recorded by the digest of their bytes.
	maxArgsBytes = 4 << 20
	// maxFieldBytes limits every other field, and a field's name.
	maxFieldBytes = 64 << 10
	// maxReadTime is when a hook stops reading, so that it ends well within
	// the few seconds that harnesses give it.
	maxReadTime = 1500 * time.Millisecond
)

// Values of args_status: why a record's arguments are incomplete. A record
// without one has its arguments recorded normally.
const (
	// argsUnreadable: the arguments, or the tool's name, could not be read.
	argsUnreadable = "input_unreadable"
	// argsTooLarge: the arguments are larger than maxArgsBytes.
	argsTooLarge = "input_too_large"
	// ciphertextTooLarge: the arguments were read, but their ciphertext does
	// not fit in a request to the catalog.
	ciphertextTooLarge = "ciphertext_too_large"
)

// unknownTool names the tool of a call whose tool_name could not be read.
const unknownTool = "unknown"

// hookInput is what a hook could read of its payload.
type hookInput struct {
	ToolInput
	// canonical is the canonical form of the arguments; nil with argsStatus.
	canonical []byte
	// argsStatus is empty when the arguments were read. Otherwise raw is the
	// digest of their bytes, or of the whole input when they were not found.
	argsStatus string
	raw        *auditcrypto.Digester
	// incomplete is set when the payload ended early or is not one JSON
	// object, or when the event's name or an ID in it is no usable text, so
	// fields may be missing that the harness sent.
	incomplete bool
}

// isCall reports whether the payload is about a tool call, as opposed to an
// event of the session. When in doubt it is a call.
func (in *hookInput) isCall(namesTool, hasArgs bool) bool {
	switch strings.ToLower(in.EventName) {
	case "", "pretooluse", "posttooluse", "posttoolusefailure", "permissionrequest", "permissiondenied":
		return true
	}
	return !sessionLevelEvent(in.EventName) && (namesTool || hasArgs)
}

// readInput reads one hook payload. It returns false for an event that is
// neither a tool call nor one the hooks act on. newDigest starts a digest.
func readInput(r io.Reader, newDigest func() *auditcrypto.Digester) (hookInput, bool) {
	whole := newDigest()
	s := &payloadScanner{r: r, all: whole, deadline: time.Now().Add(maxReadTime), timeout: time.After(maxReadTime), buf: make([]byte, 64<<10)}
	args := &capture{limit: maxArgsBytes}
	fields := map[string]*capture{}
	complete := s.object(func(name string) io.Writer {
		switch name {
		case "tool_input":
			// The last of a repeated field counts, as in encoding/json.
			args = &capture{limit: maxArgsBytes, digest: newDigest()}
			return args
		case "tool_name", "session_id", "tool_use_id", "cwd", "hook_event_name", "phase", "execution_outcome",
			"native_decision", "agent_id", "agent_type", "error", "is_interrupt", "duration_ms":
			fields[name] = &capture{limit: maxFieldBytes}
			return fields[name]
		}
		return io.Discard
	})
	s.drain()

	in := hookInput{incomplete: !complete}
	field := func(name string, to any) (ok bool) {
		c := fields[name]
		return c == nil || c.done && !c.over && json.Unmarshal(c.buf, to) == nil
	}
	for name, to := range map[string]*string{
		"tool_name": &in.ToolName, "session_id": &in.SessionID, "tool_use_id": &in.ToolUseID, "cwd": &in.CWD,
		"hook_event_name": &in.EventName, "phase": &in.Phase, "execution_outcome": &in.ExecutionOutcome,
		"native_decision": &in.NativeDecision, "agent_id": &in.AgentID, "agent_type": &in.AgentType,
	} {
		if !field(name, to) && (name == "session_id" || name == "tool_use_id" || name == "hook_event_name") {
			in.incomplete = true
		}
	}
	field("is_interrupt", &in.IsInterrupt)
	// Decoding a fraction into a pointer field would leave a zero behind.
	var duration *int64
	if c := fields["duration_ms"]; c != nil && c.done && !c.over && json.Unmarshal(c.buf, &duration) == nil {
		in.DurationMs = duration
	}
	if c := fields["error"]; c != nil {
		in.Error = c.text()
	}

	if in.ToolName == "" {
		if !in.isCall(fields["tool_name"] != nil, args.digest != nil) {
			return in, sessionLevelEvent(in.EventName)
		}
		in.ToolName, in.argsStatus = unknownTool, argsUnreadable
	}
	switch {
	case args.done && args.over:
		in.argsStatus = argsTooLarge
	case args.done:
		in.ToolInput.ToolInput = args.buf
		if in.argsStatus == "" {
			if in.canonical = CanonicalJSON(args.buf); in.canonical == nil {
				in.argsStatus = argsUnreadable
			}
		}
	case args.digest == nil && complete && in.argsStatus == "":
		in.ToolInput.ToolInput = json.RawMessage(`{}`)
		in.canonical = []byte(`{}`)
	default:
		in.argsStatus = argsUnreadable
	}
	if in.argsStatus != "" {
		in.raw = whole
		if args.done {
			in.raw = args.digest
		}
	}
	return in, true
}

// capture keeps the first limit bytes of a value, and digests all of them.
type capture struct {
	limit  int
	buf    []byte
	digest *auditcrypto.Digester
	over   bool
	// done is set when the value was read to its end.
	done bool
}

func (c *capture) Write(p []byte) (int, error) {
	if c.digest != nil {
		_, _ = c.digest.Write(p)
	}
	keep := min(len(p), c.limit-len(c.buf))
	c.buf = append(c.buf, p[:keep]...)
	c.over = c.over || keep < len(p)
	return len(p), nil
}

// text is a string value, or the start of one that is too long.
func (c *capture) text() string {
	var s string
	if !c.over {
		_ = json.Unmarshal(c.buf, &s)
		return s
	}
	// The cut can be inside an escape, the longest being a surrogate pair.
	for cut := 0; cut < 12 && cut < len(c.buf); cut++ {
		if json.Unmarshal(append(bytes.Clone(c.buf[:len(c.buf)-cut]), '"'), &s) == nil {
			break
		}
	}
	return s
}

// payloadScanner splits a JSON object into its fields. It finds where a value
// ends and leaves it to the reader of the value to check what is inside.
type payloadScanner struct {
	r        io.Reader
	all      io.Writer // gets every byte read
	deadline time.Time
	timeout  <-chan time.Time // fires at the deadline
	buf      []byte           // not used again once a read is given up on
	pos, end int
	stopped  bool
}

// peek returns the next byte without consuming it; false at the end.
func (s *payloadScanner) peek() (byte, bool) {
	for s.pos == s.end {
		if s.stopped || time.Now().After(s.deadline) {
			s.stopped = true
			return 0, false
		}
		// A read cannot be cancelled. One that a stalled writer holds up is
		// left behind, and ends with the process.
		type result struct {
			n   int
			err error
		}
		read := make(chan result, 1)
		go func() {
			n, err := s.r.Read(s.buf)
			read <- result{n, err}
		}()
		select {
		case got := <-read:
			s.pos, s.end, s.stopped = 0, got.n, got.err != nil
			_, _ = s.all.Write(s.buf[:got.n])
		case <-s.timeout:
			s.stopped = true
			return 0, false
		}
	}
	return s.buf[s.pos], true
}

func (s *payloadScanner) drain() {
	for _, ok := s.peek(); ok; _, ok = s.peek() {
		s.pos = s.end
	}
}

// token skips white space and returns the next byte without consuming it.
func (s *payloadScanner) token() (byte, bool) {
	for {
		c, ok := s.peek()
		if !ok || c != ' ' && c != '\t' && c != '\r' && c != '\n' {
			return c, ok
		}
		s.pos++
	}
}

func (s *payloadScanner) consume(want byte) bool {
	c, ok := s.token()
	if !ok || c != want {
		return false
	}
	s.pos++
	return true
}

// object reads one object and nothing after it. field returns where a field's
// value goes; a *capture is told when its value is complete. It returns false
// as soon as the input is not an object.
func (s *payloadScanner) object(field func(name string) io.Writer) bool {
	for _, c := range []byte("\ufeff") { // some writers put a byte order mark first
		if got, ok := s.peek(); !ok || got != c {
			break
		}
		s.pos++
	}
	if !s.consume('{') {
		return false
	}
	for first := true; !s.consume('}'); first = false {
		if !first && !s.consume(',') {
			return false
		}
		if c, ok := s.token(); !ok || c != '"' {
			return false
		}
		key := &capture{limit: maxFieldBytes}
		if !s.value(key) || !s.consume(':') {
			return false
		}
		var name string
		if !key.over && json.Unmarshal(key.buf, &name) != nil {
			return false
		}
		// encoding/json, which read these payloads before, ignores case.
		to := field(strings.ToLower(name))
		if !s.value(to) {
			return false
		}
		if c, ok := to.(*capture); ok {
			c.done = true
		}
	}
	_, more := s.token()
	return !more && !s.timedOut()
}

func (s *payloadScanner) timedOut() bool { return time.Now().After(s.deadline) }

// value copies one value to the writer: a string, a bracketed value, or
// anything else up to the next delimiter. It returns false when there is none
// or the input ends inside it.
func (s *payloadScanner) value(to io.Writer) bool {
	if _, ok := s.token(); !ok {
		return false
	}
	depth, inString, escaped, started := 0, false, false, false
	for {
		if _, ok := s.peek(); !ok {
			return false
		}
		start, done := s.pos, false
	chunk:
		for s.pos < s.end {
			c := s.buf[s.pos]
			switch {
			case escaped:
				escaped = false
			case inString:
				switch c {
				case '\\':
					escaped = true
				case '"':
					inString = false
					done = depth == 0
				}
			case c == '"':
				inString = true
			case c == '{' || c == '[':
				depth++
			case c == '}' || c == ']':
				if depth == 0 {
					_, _ = to.Write(s.buf[start:s.pos])
					return started
				}
				depth--
				done = depth == 0
			case depth == 0 && (c == ',' || c == ' ' || c == '\t' || c == '\r' || c == '\n'):
				_, _ = to.Write(s.buf[start:s.pos])
				return started
			}
			started = true
			s.pos++
			if done {
				break chunk
			}
		}
		_, _ = to.Write(s.buf[start:s.pos])
		if done {
			return true
		}
	}
}
