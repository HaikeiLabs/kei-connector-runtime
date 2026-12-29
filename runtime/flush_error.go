package runtime

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// flushHTTPError is the control plane's refusal of a request with audit
// records: the status code, the Retry-After hint on a 429, and the status and
// message of the AIP error body. The messages name the failed check, never a
// record's values.
type flushHTTPError struct {
	statusCode int
	retryAfter time.Duration
	status     string
	message    string
}

// What a refusal says about the records, for errors.Is. An answer that is none
// of these (auth, throttling, outage) says nothing about them, and the request
// is retried whole.
var (
	// errRecordsRefused: the contents were refused, so splitting the batch can
	// isolate the record at fault.
	errRecordsRefused = errors.New("the control plane refused the records")
	// errTooLarge: the request is too large. It is also errRecordsRefused.
	errTooLarge = errors.New("the request is too large")
	// errInvalidRequest: the control plane cannot read the request, for example
	// because of a field it does not know. It is also errRecordsRefused.
	errInvalidRequest = errors.New("the control plane cannot read the request")
)

// Is is the one place that classifies an answer.
func (e *flushHTTPError) Is(target error) bool {
	switch e.statusCode {
	case http.StatusRequestEntityTooLarge:
		return target == errTooLarge || target == errRecordsRefused
	case http.StatusBadRequest:
		return target == errInvalidRequest || target == errRecordsRefused
	case http.StatusUnprocessableEntity:
		return target == errRecordsRefused
	}
	return false
}

func (e *flushHTTPError) Error() string {
	msg := fmt.Sprintf("flush returned status %d", e.statusCode)
	if detail := e.detail(); detail != "" {
		msg += ": " + detail
	}
	return msg
}

func (e *flushHTTPError) detail() string {
	if e.status != "" && e.message != "" {
		return e.status + ": " + e.message
	}
	return e.status + e.message
}

// flushAnswer returns the control plane's answer in err, to keep with a record
// or to log, or "" if err has none.
func flushAnswer(err error) string {
	var answer *flushHTTPError
	if !errors.As(err, &answer) {
		return ""
	}
	return fmt.Sprintf("status %d %s", answer.statusCode, answer.detail())
}

// maxCatalogErrorBody bounds how much of an error response is read.
const maxCatalogErrorBody = 4 << 10

// maxCatalogErrorText bounds each catalog error field carried into a log.
const maxCatalogErrorText = 200

func flushResponseError(resp *http.Response) error {
	e := &flushHTTPError{statusCode: resp.StatusCode}
	if resp.StatusCode == http.StatusTooManyRequests {
		e.retryAfter = parseRetryAfter(resp.Header.Get("Retry-After"), time.Now())
	}
	var body struct {
		Error struct {
			Status  string `json:"status"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, maxCatalogErrorBody)).Decode(&body) == nil {
		e.status = safeCatalogErrorText(body.Error.Status)
		e.message = safeCatalogErrorText(body.Error.Message)
	}
	return e
}

// safeCatalogErrorText keeps a catalog error field printable and bounded
// before it reaches a log line.
func safeCatalogErrorText(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e {
			return -1
		}
		return r
	}, s)
	if len(s) > maxCatalogErrorText {
		s = s[:maxCatalogErrorText]
	}
	return s
}
