package diagnostics

import (
	"sync"
	"time"
)

const (
	FirstPartyTelemetryStatusPath   = "/v1/telemetry/status"
	FirstPartyTelemetryStatusSchema = "kei-proxy.telemetry-status/v1"
)

// FirstPartyTelemetryStatus is the owner-only local-socket status response.
type FirstPartyTelemetryStatus struct {
	Schema               string                   `json:"schema"`
	StartedAt            time.Time                `json:"started_at"`
	State                string                   `json:"state"`
	Eligibility          string                   `json:"eligibility"`
	EligibilityUpdatedAt *time.Time               `json:"eligibility_updated_at,omitempty"`
	LocalOptOut          bool                     `json:"local_opt_out"`
	CredentialConfigured bool                     `json:"credential_configured"`
	RelayConfigured      bool                     `json:"relay_configured"`
	RecordsReceived      uint64                   `json:"records_received"`
	LastRecordReceivedAt *time.Time               `json:"last_record_received_at,omitempty"`
	Delivery             FirstPartyDeliveryStatus `json:"delivery"`
	RunSpans             PiRunSpanDeliveryStatus  `json:"run_spans"`
}

// PiRunSpanDeliveryStatus is a content-free, process-local snapshot of the Pi
// run-span lifecycle and exporter. It never includes IDs, payloads, tokens, or
// raw errors.
type PiRunSpanDeliveryStatus struct {
	Configured           bool       `json:"configured"`
	EventsReceived       uint64     `json:"events_received"`
	EventsRejected       uint64     `json:"events_rejected"`
	StartsAccepted       uint64     `json:"starts_accepted"`
	EndsPaired           uint64     `json:"ends_paired"`
	ExportAttempts       uint64     `json:"export_attempts"`
	ExportsAccepted      uint64     `json:"exports_accepted"`
	ExportsFailed        uint64     `json:"exports_failed"`
	ExpiredUnmatchedRuns uint64     `json:"expired_unmatched_runs"`
	PendingStarts        int        `json:"pending_starts"`
	LastEventAt          *time.Time `json:"last_event_at,omitempty"`
	LastAttemptAt        *time.Time `json:"last_attempt_at,omitempty"`
	LastSuccessAt        *time.Time `json:"last_success_at,omitempty"`
	LastResult           string     `json:"last_result"`
	LastHTTPStatus       int        `json:"last_http_status,omitempty"`
}

// FirstPartyDeliveryStatus is a content-free, process-local snapshot of the
// first-party diagnostics relay. It intentionally excludes event attributes,
// credentials, and raw errors.
type FirstPartyDeliveryStatus struct {
	RecordsQueued   uint64     `json:"records_queued"`
	RecordsAccepted uint64     `json:"records_accepted"`
	RecordsFailed   uint64     `json:"records_failed"`
	RecordsDropped  uint64     `json:"records_dropped"`
	Attempts        uint64     `json:"attempts"`
	LastEventAt     *time.Time `json:"last_event_at,omitempty"`
	LastAttemptAt   *time.Time `json:"last_attempt_at,omitempty"`
	LastSuccessAt   *time.Time `json:"last_success_at,omitempty"`
	LastResult      string     `json:"last_result"`
	LastHTTPStatus  int        `json:"last_http_status,omitempty"`
	QueueDepth      int        `json:"queue_depth"`
}

type firstPartyDeliveryStats struct {
	mu    sync.RWMutex
	value FirstPartyDeliveryStatus
}

func newFirstPartyDeliveryStats() *firstPartyDeliveryStats {
	return &firstPartyDeliveryStats{value: FirstPartyDeliveryStatus{LastResult: "none"}}
}

func (s *firstPartyDeliveryStats) eventQueuedAt(at time.Time) {
	s.update(func(v *FirstPartyDeliveryStatus) {
		at = at.UTC()
		v.RecordsQueued++
		v.LastEventAt = &at
		// The queue send wakes the worker before this counter update runs. Do not
		// let its older enqueue timestamp overwrite a newer delivery result.
		if v.LastAttemptAt == nil || !at.Before(*v.LastAttemptAt) {
			v.LastResult = "queued"
			v.LastHTTPStatus = 0
		}
	})
}

func (s *firstPartyDeliveryStats) eventDropped(reason string) {
	s.update(func(v *FirstPartyDeliveryStatus) {
		now := time.Now().UTC()
		v.RecordsDropped++
		v.LastEventAt = &now
		v.LastResult = reason
		v.LastHTTPStatus = 0
	})
}

func (s *firstPartyDeliveryStats) batchDropped(count int, reason string) {
	if count <= 0 {
		return
	}
	s.update(func(v *FirstPartyDeliveryStatus) {
		v.RecordsDropped += uint64(count)
		v.LastResult = reason
		v.LastHTTPStatus = 0
	})
}

func (s *firstPartyDeliveryStats) attempt() {
	s.update(func(v *FirstPartyDeliveryStatus) {
		now := time.Now().UTC()
		v.Attempts++
		v.LastAttemptAt = &now
		v.LastResult = "attempting"
		v.LastHTTPStatus = 0
	})
}

func (s *firstPartyDeliveryStats) accepted(count, status int) {
	s.update(func(v *FirstPartyDeliveryStatus) {
		now := time.Now().UTC()
		v.RecordsAccepted += uint64(count)
		v.LastSuccessAt = &now
		v.LastResult = "accepted"
		v.LastHTTPStatus = status
	})
}

func (s *firstPartyDeliveryStats) failed(count int, result string, status int) {
	s.update(func(v *FirstPartyDeliveryStatus) {
		v.RecordsFailed += uint64(count)
		v.LastResult = result
		v.LastHTTPStatus = status
	})
}

func (s *firstPartyDeliveryStats) snapshot(queueDepth int) FirstPartyDeliveryStatus {
	if s == nil {
		return FirstPartyDeliveryStatus{LastResult: "unavailable", QueueDepth: queueDepth}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := s.value
	out.QueueDepth = queueDepth
	return out
}

func (s *firstPartyDeliveryStats) update(fn func(*FirstPartyDeliveryStatus)) {
	if s == nil {
		return
	}
	s.mu.Lock()
	fn(&s.value)
	s.mu.Unlock()
}
