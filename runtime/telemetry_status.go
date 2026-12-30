package runtime

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/diagnostics"
)

type firstPartyDeliveryStatusProvider interface {
	DeliveryStatus() diagnostics.FirstPartyDeliveryStatus
}

type piRunSpanStatusProvider interface {
	PiRunSpanStatus() diagnostics.PiRunSpanDeliveryStatus
}

type telemetryStatusResponse = diagnostics.FirstPartyTelemetryStatus

func (l *LocalPDP) SetFirstPartyTelemetryConfig(localOptOut, credentialConfigured bool) {
	l.firstPartyStatusMu.Lock()
	l.firstPartyLocalOptOut = localOptOut
	l.firstPartyCredentialConfigured = credentialConfigured
	l.firstPartyStatusMu.Unlock()
}

func (l *LocalPDP) handleTelemetryStatus(w http.ResponseWriter) {
	status := telemetryStatusResponse{Schema: diagnostics.FirstPartyTelemetryStatusSchema, StartedAt: l.firstPartyStartedAt}
	if status.StartedAt.IsZero() {
		status.StartedAt = time.Now().UTC()
	}
	identity := l.identity.Load()
	switch {
	case identity == nil || identity.DiagnosticsPolicyFetchedAt.IsZero():
		status.Eligibility = "unknown"
	case time.Since(identity.DiagnosticsPolicyFetchedAt) > firstPartyDiagnosticsPolicyMaxAge:
		status.Eligibility = "stale"
		updated := identity.DiagnosticsPolicyFetchedAt.UTC()
		status.EligibilityUpdatedAt = &updated
	case identity.FirstPartyDiagnosticsEnabled:
		status.Eligibility = "enabled"
		updated := identity.DiagnosticsPolicyFetchedAt.UTC()
		status.EligibilityUpdatedAt = &updated
	default:
		status.Eligibility = "disabled"
		updated := identity.DiagnosticsPolicyFetchedAt.UTC()
		status.EligibilityUpdatedAt = &updated
	}

	l.firstPartyStatusMu.Lock()
	status.LocalOptOut = l.firstPartyLocalOptOut
	status.CredentialConfigured = l.firstPartyCredentialConfigured
	status.RelayConfigured = l.firstPartyDiagnostics != nil
	status.RecordsReceived = l.firstPartyReceived.Load()
	lastReceived := l.firstPartyLastReceive.Load()
	if lastReceived != 0 {
		at := time.Unix(0, lastReceived).UTC()
		status.LastRecordReceivedAt = &at
	}
	l.firstPartyStatusMu.Unlock()

	switch {
	case status.LocalOptOut:
		status.State = "disabled_local_opt_out"
	case !status.CredentialConfigured:
		status.State = "disabled_credential_unavailable"
	case status.Eligibility != "enabled":
		status.State = status.Eligibility
	case !status.RelayConfigured:
		status.State = "relay_unavailable"
	default:
		status.State = "enabled"
	}
	if provider, ok := l.firstPartyDiagnostics.(firstPartyDeliveryStatusProvider); ok {
		status.Delivery = provider.DeliveryStatus()
	} else {
		status.Delivery = diagnostics.FirstPartyDeliveryStatus{LastResult: "unavailable"}
	}
	status.RunSpans = diagnostics.PiRunSpanDeliveryStatus{Configured: l.piRunLifecycle != nil, LastResult: "unavailable"}
	if provider, ok := l.piRunLifecycle.(piRunSpanStatusProvider); ok {
		status.RunSpans = provider.PiRunSpanStatus()
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(status)
}
