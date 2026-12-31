package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/google/uuid"
)

const MaxTranscriptSocketRequestBytes = 1 << 20

// TranscriptPushError classifies socket admission failures so clients can
// distinguish invalid/permanent records from retryable local spool failures.
type TranscriptPushError struct {
	Status    int
	Code      string
	Message   string
	Retryable bool
}

func (e *TranscriptPushError) Error() string { return e.Message }

// TranscriptPushSource durably appends a caller-owned run to the SDK file source.
type TranscriptPushSource interface {
	AppendTranscriptRecords(context.Context, string, []json.RawMessage) error
}

// SetTranscriptPushSource enables the authenticated local SDK transcript route.
func (l *LocalPDP) SetTranscriptPushSource(source TranscriptPushSource) {
	l.transcriptPush = source
}

type transcriptPushRequest struct {
	AgentRunID    string            `json:"agent_run_id"`
	Records       []json.RawMessage `json:"records"`
	SessionClosed bool              `json:"session_closed,omitempty"`
}

func (l *LocalPDP) handleTranscriptRecords(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || l.transcriptPush == nil {
		http.NotFound(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, MaxTranscriptSocketRequestBytes)
	defer r.Body.Close()
	var request transcriptPushRequest
	decoder := json.NewDecoder(r.Body)
	if err := decoder.Decode(&request); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeRuntimeError(w, http.StatusRequestEntityTooLarge, "transcript_request_too_large", "transcript request exceeds 1 MiB")
		} else {
			writeRuntimeError(w, http.StatusBadRequest, "invalid_transcript_request", "transcript request must be valid JSON")
		}
		return
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		writeRuntimeError(w, http.StatusBadRequest, "invalid_transcript_request", "transcript request must contain one JSON value")
		return
	}
	parsedRunID, parseErr := uuid.Parse(request.AgentRunID)
	if strings.TrimSpace(request.AgentRunID) == "" || parseErr != nil || parsedRunID.String() != request.AgentRunID || (len(request.Records) == 0 && !request.SessionClosed) {
		writeRuntimeError(w, http.StatusBadRequest, "invalid_transcript_request", "canonical agent_run_id and records are required")
		return
	}
	for _, record := range request.Records {
		var envelope struct {
			Trace struct {
				AgentRunID string `json:"agent_run_id"`
			} `json:"trace"`
		}
		if !json.Valid(record) || json.Unmarshal(record, &envelope) != nil || envelope.Trace.AgentRunID != request.AgentRunID {
			writeRuntimeError(w, http.StatusBadRequest, "transcript_run_mismatch", "every record must belong to agent_run_id")
			return
		}
	}
	var pushErr error
	if sessionSource, ok := l.transcriptPush.(interface {
		PushTranscriptSession(context.Context, string, []json.RawMessage, bool) error
	}); ok {
		pushErr = sessionSource.PushTranscriptSession(r.Context(), request.AgentRunID, request.Records, request.SessionClosed)
	} else if request.SessionClosed {
		writeRuntimeError(w, http.StatusBadRequest, "transcript_session_close_unsupported", "transcript source does not support session close")
		return
	} else {
		pushErr = l.transcriptPush.AppendTranscriptRecords(r.Context(), request.AgentRunID, request.Records)
	}
	if pushErr != nil {
		var typed *TranscriptPushError
		if errors.As(pushErr, &typed) {
			if typed.Retryable {
				w.Header().Set("Retry-After", "30")
			}
			writeRuntimeError(w, typed.Status, typed.Code, typed.Message)
			return
		}
		w.Header().Set("Retry-After", "30")
		writeRuntimeError(w, http.StatusServiceUnavailable, "transcript_spool_unavailable", "transcript spool append failed")
		return
	}
	w.WriteHeader(http.StatusAccepted)
}
