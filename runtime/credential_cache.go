package runtime

import (
	"context"
	"crypto/sha256"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/HaikeiLabs/kei-connector-contracts/canonical"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/credrelease"
	"github.com/HaikeiLabs/kei-connector-runtime/pkg/pdp"
)

type credentialCacheKey struct {
	installationID string
	userID         string
}

type credentialCacheEntry struct {
	store          *credrelease.Store
	shared         bool // true when the store survives an individual chat's end
	activeSessions int
	lastUsed       time.Time
	mu             sync.Mutex
	tokenDigest    [32]byte
	status         string
}

const credentialCacheIdleTTL = pdp.SessionMaxAge

const (
	credentialStatusNotConfigured = "not_configured"
	credentialStatusNotApplicable = "not_applicable"
	credentialStatusReady         = "ready"
	credentialStatusPartial       = "partial"
	credentialStatusUnavailable   = "unavailable"
)

// attachCredentialStore binds a linked session to the installation/user
// cache. Sessions without a verified installation identity retain isolated
// stores rather than sharing credentials across an unknown scope.
func (l *LocalPDP) attachCredentialStore(id string, subject pdp.Subject) {
	if l.creds == nil {
		return
	}
	store := l.creds.NewSession()
	entry := &credentialCacheEntry{store: store}
	identity := l.identity.Load()
	if subject.Status == pdp.StatusLinked && subject.UserID != "" && subject.Token != "" && identity != nil && identity.ID != "" {
		key := credentialCacheKey{installationID: identity.ID, userID: subject.UserID}
		l.credentialCacheMu.Lock()
		if l.credentialCache == nil {
			l.credentialCache = make(map[credentialCacheKey]*credentialCacheEntry)
		}
		entry = l.credentialCache[key]
		if entry == nil {
			entry = &credentialCacheEntry{store: store, shared: true}
			l.credentialCache[key] = entry
		}
		entry.mu.Lock()
		entry.activeSessions++
		entry.lastUsed = time.Now()
		entry.mu.Unlock()
		l.credentialCacheMu.Unlock()
	} else {
		entry.mu.Lock()
		entry.activeSessions = 1
		entry.lastUsed = time.Now()
		entry.mu.Unlock()
	}
	l.sessionCreds.Store(id, entry.store)
	l.sessionCredentialEntries.Store(id, entry)
	if !l.Sessions.Exists(id) {
		l.dropSessionCredentials(id)
	}
}

// loadCredentials fetches a linked user's credentials once per installation
// and user, retries transient Identity failures with bounded backoff, then
// prefetches bound OAuth MCP credentials before the session is returned.
func (l *LocalPDP) loadCredentials(ctx context.Context, id string, subject pdp.Subject) string {
	if l.creds == nil {
		return l.setCredentialStatus(id, credentialStatusNotConfigured)
	}
	if subject.Status != pdp.StatusLinked || subject.UserID == "" || subject.Token == "" {
		return l.setCredentialStatus(id, credentialStatusNotApplicable)
	}
	value, ok := l.sessionCredentialEntries.Load(id)
	if !ok {
		return l.setCredentialStatus(id, credentialStatusUnavailable)
	}
	entry := value.(*credentialCacheEntry)
	entry.mu.Lock()
	defer entry.mu.Unlock()
	entry.lastUsed = time.Now()

	digest := sha256.Sum256([]byte(subject.Token))
	if (entry.status != credentialStatusReady && entry.status != credentialStatusPartial) || entry.tokenDigest != digest {
		entry.tokenDigest = digest
		err := retryCredentialLoad(ctx, func() error { return entry.store.Load(ctx, subject.UserID, subject.Token) })
		if err != nil {
			entry.status = credentialStatusUnavailable
			logCredentialReleaseFailure(err)
			return l.setCredentialStatus(id, entry.status)
		}
		entry.status = credentialStatusReady
	}
	// Re-evaluate prior partial MCP failures on every new chat; a connector
	// may have become available since the previous session started.
	if entry.status == credentialStatusPartial {
		entry.status = credentialStatusReady
	}
	if err := l.prefetchBoundMCPCredentials(ctx, entry.store, subject); err != nil {
		entry.status = credentialStatusPartial
		slog.Warn("session_mcp_credentials_unavailable", "error", err)
	}
	return l.setCredentialStatus(id, entry.status)
}

// purgeIdleCredentialCache zeroes shared entries that have no live sessions
// and have been idle longer than the cache TTL. The TTL matches named-session
// maximum age while still outliving the normal idle sweep.
func (l *LocalPDP) purgeIdleCredentialCache(now time.Time) int {
	l.credentialCacheMu.Lock()
	defer l.credentialCacheMu.Unlock()
	purged := 0
	for key, entry := range l.credentialCache {
		entry.mu.Lock()
		if entry.activeSessions == 0 && now.Sub(entry.lastUsed) >= credentialCacheIdleTTL {
			entry.store.Flush()
			entry.status = ""
			entry.tokenDigest = [32]byte{}
			delete(l.credentialCache, key)
			purged++
		}
		entry.mu.Unlock()
	}
	return purged
}

func (l *LocalPDP) setCredentialStatus(id, status string) string {
	l.sessionCredentialStatuses.Store(id, status)
	return status
}

func retryCredentialLoad(ctx context.Context, load func() error) error {
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		err = load()
		if err == nil || !errors.Is(err, credrelease.ErrUnavailable) || attempt == 2 {
			return err
		}
		delay := time.Duration(100*(1<<attempt)) * time.Millisecond
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return err
}

func (l *LocalPDP) prefetchBoundMCPCredentials(ctx context.Context, store *credrelease.Store, subject pdp.Subject) error {
	identity := l.identity.Load()
	evaluator := l.evaluator.Load()
	if identity == nil || evaluator == nil {
		return nil
	}
	agentID := subject.AgentID
	if agentID == "" {
		agentID = identity.AgentID
	}
	if agentID == "" {
		return nil
	}
	verified, ok := evaluator.Bundle()
	if !ok {
		return nil
	}
	var firstErr error
	for _, connector := range verified.Connectors() {
		if connector.Kind != "mcp" || connector.MCP == nil || connector.CredentialSource != "oauth" || !verified.AgentBoundToConnector(agentID, connector.ID) {
			continue
		}
		resource, canonicalErr := canonical.Resource(connector.MCP.URL)
		if canonicalErr != nil {
			// Match the runtime's release path: an uncanonicalizable URL will
			// not match a normal connection audience, but is safe to resolve.
			resource = connector.MCP.URL
		}
		if resource == "" {
			continue
		}
		err := retryCredentialLoad(ctx, func() error {
			return store.PrefetchConnector(ctx, subject.UserID, connector.ID, resource)
		})
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			slog.Warn("bound_mcp_credential_prefetch_failed", "connector_id", connector.ID, "error", err)
		}
	}
	return firstErr
}

func logCredentialReleaseFailure(err error) {
	attrs := []any{"error", err}
	if host, requestID, responseRequestID, ok := credrelease.RequestDiagnostics(err); ok {
		attrs = append(attrs, "credential_release_host", host, "credential_release_request_id", requestID)
		if responseRequestID != "" && responseRequestID != requestID {
			attrs = append(attrs, "credential_release_response_request_id", responseRequestID)
		}
	}
	slog.Warn("session_credentials_unavailable", attrs...)
}
