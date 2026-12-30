package runtime

import (
	"context"
	"sync/atomic"
)

// Catalog contract features. A catalog advertises the features
// it accepts on GET /api/v1/runtime/whoami and in heartbeat responses; the
// runtime sends a new field only when its feature is advertised, because the
// catalog's flush handlers reject unknown fields with a 400.
const (
	// FeatureTraceRefV1: the "trace" TraceRef and "session_ref" on decision
	// and harness_tool records.
	FeatureTraceRefV1 = "trace_ref_v1"
	// FeatureOutcomeV1: outcome, error_code, error_category, duration_ms.
	FeatureOutcomeV1 = "outcome_v1"
	// FeatureSubagentFieldsV1: native_agent_id and agent_type in "trace".
	FeatureSubagentFieldsV1 = "subagent_fields_v1"
	// FeatureSpawnedRunsV1: the spawned linkage and spawned_by_agent_run_id
	// in "trace" — every record of a harness another harness launched.
	FeatureSpawnedRunsV1 = "spawned_runs_v1"
	// FeatureArgsStatusV1: args_status on harness_tool records, why the
	// arguments are incomplete.
	FeatureArgsStatusV1 = "args_status_v1"
)

// FeatureSource reports whether the catalog advertises a contract feature.
type FeatureSource interface {
	Has(feature string) bool
}

// CatalogFeatures holds the contract features the catalog last advertised.
// It is safe for concurrent use; the zero value and a nil pointer advertise
// nothing, which is how an older catalog looks.
type CatalogFeatures struct {
	set atomic.Pointer[map[string]struct{}]
}

// Set replaces the advertised features. An empty list clears them: a
// catalog rolled back to a version without a feature stops advertising it.
func (f *CatalogFeatures) Set(features []string) {
	m := make(map[string]struct{}, len(features))
	for _, name := range features {
		m[name] = struct{}{}
	}
	f.set.Store(&m)
}

// UpdateFrom wraps ask, a request for the identity to the control plane: the
// features of each answer replace the ones before, an empty list and the answer
// after a move to another workspace included. No answer changes nothing.
//
// Send every identity request through it, and set the features from no other
// identity. The one stored with the policy bundle names no features, and the
// refresher can pass it on after the first answer.
func (f *CatalogFeatures) UpdateFrom(ask func(context.Context) (*Identity, error)) func(context.Context) (*Identity, error) {
	return func(ctx context.Context) (*Identity, error) {
		identity, err := ask(ctx)
		if err == nil && identity != nil {
			f.Set(identity.ContractFeatures)
		}
		return identity, err
	}
}

// Has reports whether feature was in the last advertised list.
func (f *CatalogFeatures) Has(feature string) bool {
	if f == nil {
		return false
	}
	m := f.set.Load()
	if m == nil {
		return false
	}
	_, ok := (*m)[feature]
	return ok
}

// HeartbeatResponse is the catalog's answer to POST /api/v1/runtime:heartbeat.
// Older catalogs answer 204 with no body, which decodes as no features.
type HeartbeatResponse struct {
	ContractFeatures []string                `json:"contract_features,omitempty"`
	Features         *HeartbeatFeatureBundle `json:"features,omitempty"`
}

// HeartbeatFeatureBundle carries optional runtime features. Missing fields are
// unknown, not disabled or enabled, and therefore cannot authorize capture.
type HeartbeatFeatureBundle struct {
	TranscriptCapture *TranscriptCaptureFeature `json:"transcript_capture,omitempty"`
}

// TranscriptCaptureFeature is the catalog-advertised capture state. Epoch is
// monotonic and the runtime uses a bounded local freshness window per heartbeat.
type TranscriptCaptureFeature struct {
	State          TranscriptCaptureState `json:"state"`
	CaptureEpoch   uint64                 `json:"capture_epoch"`
	RetentionDays  int                    `json:"retention_days,omitempty"`
	RecipientsETag string                 `json:"recipients_etag,omitempty"`
}
