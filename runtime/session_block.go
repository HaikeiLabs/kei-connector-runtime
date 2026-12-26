package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/credrelease"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/runtimetoken"
)

const (
	sessionBlocksPath         = "/api/v1/runtime/session-blocks"
	sessionBlockReportTimeout = 10 * time.Second
	// sessionBlockQuietPeriod is how long a reported login stays quiet, so an
	// agent that keeps retrying causes one alert.
	sessionBlockQuietPeriod = 15 * time.Minute
)

// SessionBlock says a session is stuck until its user signs in to a connector.
// It carries identifiers only: never a command, argument, token or resource.
type SessionBlock struct {
	UserID      string `json:"user_id"`
	ConnectorID string `json:"connector_id"`
	ReasonCode  string `json:"reason_code"`
	Harness     string `json:"harness,omitempty"`
}

// SessionBlockReporter tells the control plane about blocked sessions, in the
// background and at most once per user and connector in a quiet period, which
// ends early once the login works. A lost report changes no decision.
type SessionBlockReporter struct {
	send func(context.Context, SessionBlock) error
	now  func() time.Time

	mu       sync.Mutex
	reported map[sessionBlockKey]time.Time
}

type sessionBlockKey struct{ userID, connectorID string }

// NewSessionBlockReporter reports to the control plane at baseURL with the
// runtime token.
func NewSessionBlockReporter(baseURL, token string) *SessionBlockReporter {
	client := runtimetoken.NewHTTPClient(sessionBlockReportTimeout)
	endpoint := strings.TrimRight(baseURL, "/") + sessionBlocksPath
	return newSessionBlockReporter(func(ctx context.Context, block SessionBlock) error {
		return postSessionBlock(ctx, client, endpoint, token, block)
	}, time.Now)
}

func newSessionBlockReporter(send func(context.Context, SessionBlock) error, now func() time.Time) *SessionBlockReporter {
	return &SessionBlockReporter{send: send, now: now, reported: map[sessionBlockKey]time.Time{}}
}

// errSessionBlockRefused is a report the control plane will not take, however
// often it is sent.
var errSessionBlockRefused = errors.New("session block report refused")

// Report sends block without waiting for the answer. A failed send ends the
// quiet period, so the next blocked call tries again; a refused one does not.
func (r *SessionBlockReporter) Report(block SessionBlock) {
	key := sessionBlockKey{block.UserID, block.ConnectorID}
	claimed, ok := r.claim(key)
	if !ok {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), sessionBlockReportTimeout)
		defer cancel()
		if err := r.send(ctx, block); err != nil {
			if !errors.Is(err, errSessionBlockRefused) {
				r.release(key, claimed)
			}
			slog.Warn("runtime_session_block_report_failed", "connector_id", block.ConnectorID, "error", err)
		}
	}()
}

// claim starts key's quiet period and returns its start, or false if one is
// running.
func (r *SessionBlockReporter) claim(key sessionBlockKey) (time.Time, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	for k, at := range r.reported {
		if now.Sub(at) >= sessionBlockQuietPeriod {
			delete(r.reported, k)
		}
	}
	if _, quiet := r.reported[key]; quiet {
		return time.Time{}, false
	}
	r.reported[key] = now
	return now, true
}

// Resolved ends the quiet period: the login works, so a later block is new.
func (r *SessionBlockReporter) Resolved(userID, connectorID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.reported, sessionBlockKey{userID, connectorID})
}

// release ends the quiet period that started at claimed, but not a newer one.
func (r *SessionBlockReporter) release(key sessionBlockKey, claimed time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.reported[key].Equal(claimed) {
		delete(r.reported, key)
	}
}

func postSessionBlock(ctx context.Context, client *http.Client, endpoint, token string, block SessionBlock) error {
	body, err := json.Marshal(block)
	if err != nil {
		return fmt.Errorf("encode session block: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build session block request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	response, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("session block request failed: %w", err)
	}
	defer response.Body.Close()
	if code := response.StatusCode; code >= 400 && code < 500 && code != http.StatusTooManyRequests {
		return fmt.Errorf("%w: status %d", errSessionBlockRefused, code)
	}
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("session block request returned %d", response.StatusCode)
	}
	return nil
}

// SetSessionBlockReporter turns on reports of missing connector logins
// (KEI_SESSION_BLOCK_ALERTS). Without one, nothing is reported.
func (l *LocalPDP) SetSessionBlockReporter(r *SessionBlockReporter) { l.sessionBlocks = r }

// ReportCredentialResult reports err if userID can fix it by signing in to
// their own account on connectorID. A shared account needs an admin, and other
// failures need no login, so neither is reported. A nil err means the login
// works, so the next block is reported again.
func (l *LocalPDP) ReportCredentialResult(userID, connectorID, harness string, err error) {
	if l.sessionBlocks == nil || userID == "" {
		return
	}
	if err == nil {
		l.sessionBlocks.Resolved(userID, connectorID)
		return
	}
	var denied *credrelease.DeniedError
	if !errors.As(err, &denied) || !denied.Connect() {
		return
	}
	connector, ok := l.bundleConnector(connectorID)
	if !ok || connector.AccountModel != "per_user" {
		return
	}
	l.sessionBlocks.Report(SessionBlock{
		UserID: userID, ConnectorID: connectorID,
		ReasonCode: credentialReleaseReason(denied.Reason), Harness: harness,
	})
}
