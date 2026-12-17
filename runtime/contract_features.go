package runtime

import "sync/atomic"

// Catalog contract features (ADR-054 §4). A catalog advertises the features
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
	ContractFeatures []string `json:"contract_features,omitempty"`
}
