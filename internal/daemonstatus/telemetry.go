package daemonstatus

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/diagnostics"
)

const maxTelemetryStatusBytes = 8 << 10

// RunTelemetry reports the daemon's local first-party event gate and delivery
// state. It does not read runtime configuration or generate an event.
func RunTelemetry(args []string, stdout, stderr io.Writer) int {
	jsonOutput := false
	for _, arg := range args {
		if arg == "--json" && !jsonOutput {
			jsonOutput = true
			continue
		}
		fmt.Fprintln(stderr, "usage: kei-proxy telemetry [--json]")
		return 2
	}

	path := socketPathFromEnv()
	if daemon := probeDaemonStatus(path); daemon.state != "ready" {
		fmt.Fprintf(stderr, "telemetry status unavailable: %s\n", daemon.reason)
		return 1
	}
	status, err := queryTelemetryStatus(path)
	if err != nil {
		fmt.Fprintf(stderr, "telemetry status unavailable: %s\n", err)
		return 1
	}
	sanitizeTelemetryStatus(&status)
	if jsonOutput {
		if err := json.NewEncoder(stdout).Encode(status); err != nil {
			fmt.Fprintln(stderr, "telemetry status output failed")
			return 1
		}
		return 0
	}
	writeTelemetryStatus(stdout, status)
	return 0
}

func queryTelemetryStatus(path string) (diagnostics.FirstPartyTelemetryStatus, error) {
	ctx, cancel := context.WithTimeout(context.Background(), statusProbeTimeout)
	defer cancel()
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: statusProbeTimeout}).DialContext(ctx, "unix", path)
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: statusProbeTimeout}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://kei-proxy"+diagnostics.FirstPartyTelemetryStatusPath, nil)
	if err != nil {
		return diagnostics.FirstPartyTelemetryStatus{}, fmt.Errorf("could not create local request")
	}
	response, err := client.Do(request)
	if err != nil {
		return diagnostics.FirstPartyTelemetryStatus{}, fmt.Errorf("daemon status endpoint is unreachable")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return diagnostics.FirstPartyTelemetryStatus{}, fmt.Errorf("daemon status endpoint returned HTTP %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxTelemetryStatusBytes+1))
	if err != nil || len(body) > maxTelemetryStatusBytes {
		return diagnostics.FirstPartyTelemetryStatus{}, fmt.Errorf("daemon status response is invalid")
	}
	var status diagnostics.FirstPartyTelemetryStatus
	if err := json.Unmarshal(body, &status); err != nil || status.Schema != diagnostics.FirstPartyTelemetryStatusSchema {
		return diagnostics.FirstPartyTelemetryStatus{}, fmt.Errorf("daemon status response is invalid")
	}
	return status, nil
}

func sanitizeTelemetryStatus(status *diagnostics.FirstPartyTelemetryStatus) {
	if !oneOf(status.State, "enabled", "disabled_local_opt_out", "disabled_credential_unavailable", "disabled", "stale", "unknown", "relay_unavailable") {
		status.State = "unknown"
	}
	if !oneOf(status.Eligibility, "enabled", "disabled", "stale", "unknown") {
		status.Eligibility = "unknown"
	}
	if !oneOf(status.Delivery.LastResult, "none", "queued", "ineligible", "invalid_event", "closed", "queue_full", "attempting", "accepted", "encode_error", "request_error", "transport_error", "http_error", "unavailable") {
		status.Delivery.LastResult = "unknown"
	}
	if status.Delivery.LastHTTPStatus < 100 || status.Delivery.LastHTTPStatus > 599 {
		status.Delivery.LastHTTPStatus = 0
	}
	if !oneOf(status.RunSpans.LastResult, "none", "invalid_event", "ineligible", "duplicate_event", "run_scope_conflict", "start_rejected", "start_accepted", "unpaired_or_invalid_end", "paired", "attempting", "id_generation_error", "encode_error", "request_error", "transport_error", "http_error", "accepted", "unavailable") {
		status.RunSpans.LastResult = "unknown"
	}
	if status.RunSpans.LastHTTPStatus < 100 || status.RunSpans.LastHTTPStatus > 599 {
		status.RunSpans.LastHTTPStatus = 0
	}
}

func oneOf(value string, allowed ...string) bool {
	for _, candidate := range allowed {
		if value == candidate {
			return true
		}
	}
	return false
}

func writeTelemetryStatus(w io.Writer, status diagnostics.FirstPartyTelemetryStatus) {
	fmt.Fprintf(w, "telemetry: %s\n", status.State)
	fmt.Fprintf(w, "eligibility: %s\n", status.Eligibility)
	if status.EligibilityUpdatedAt != nil {
		fmt.Fprintf(w, "eligibility updated: %s\n", status.EligibilityUpdatedAt.UTC().Format(time.RFC3339))
	} else {
		fmt.Fprintln(w, "eligibility updated: never")
	}
	fmt.Fprintf(w, "local opt-out: %t\n", status.LocalOptOut)
	fmt.Fprintf(w, "credential configured: %t\n", status.CredentialConfigured)
	fmt.Fprintf(w, "relay configured: %t\n", status.RelayConfigured)
	fmt.Fprintf(w, "records received: %d\n", status.RecordsReceived)
	fmt.Fprintf(w, "last record received: %s\n", formatTelemetryTime(status.LastRecordReceivedAt))
	fmt.Fprintf(w, "delivery records: %d queued, %d accepted, %d failed, %d dropped\n",
		status.Delivery.RecordsQueued, status.Delivery.RecordsAccepted, status.Delivery.RecordsFailed, status.Delivery.RecordsDropped)
	fmt.Fprintf(w, "delivery attempts: %d; queue depth: %d\n", status.Delivery.Attempts, status.Delivery.QueueDepth)
	fmt.Fprintf(w, "last delivery result: %s", status.Delivery.LastResult)
	if status.Delivery.LastHTTPStatus != 0 {
		fmt.Fprintf(w, " (HTTP %d)", status.Delivery.LastHTTPStatus)
	}
	fmt.Fprintln(w)
	fmt.Fprintf(w, "last attempt: %s\n", formatTelemetryTime(status.Delivery.LastAttemptAt))
	fmt.Fprintf(w, "last accepted: %s\n", formatTelemetryTime(status.Delivery.LastSuccessAt))
	fmt.Fprintf(w, "run spans configured: %t\n", status.RunSpans.Configured)
	fmt.Fprintf(w, "run span lifecycle events: %d received, %d rejected; starts: %d accepted, %d paired ends, %d pending\n",
		status.RunSpans.EventsReceived, status.RunSpans.EventsRejected, status.RunSpans.StartsAccepted, status.RunSpans.EndsPaired, status.RunSpans.PendingStarts)
	fmt.Fprintf(w, "run span exports: %d attempted, %d accepted, %d failed; %d expired unmatched starts\n",
		status.RunSpans.ExportAttempts, status.RunSpans.ExportsAccepted, status.RunSpans.ExportsFailed, status.RunSpans.ExpiredUnmatchedRuns)
	fmt.Fprintf(w, "last run span result: %s", status.RunSpans.LastResult)
	if status.RunSpans.LastHTTPStatus != 0 {
		fmt.Fprintf(w, " (HTTP %d)", status.RunSpans.LastHTTPStatus)
	}
	fmt.Fprintln(w)
	fmt.Fprintf(w, "last run span event: %s; last export attempt: %s; last accepted: %s\n",
		formatTelemetryTime(status.RunSpans.LastEventAt), formatTelemetryTime(status.RunSpans.LastAttemptAt), formatTelemetryTime(status.RunSpans.LastSuccessAt))
	fmt.Fprintf(w, "tracking since: %s\n", formatTelemetryTime(&status.StartedAt))
}

func formatTelemetryTime(value *time.Time) string {
	if value == nil || value.IsZero() {
		return "never"
	}
	return value.UTC().Format(time.RFC3339)
}
