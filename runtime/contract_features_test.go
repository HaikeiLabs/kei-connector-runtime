package runtime

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
)

func TestCatalogFeatures(t *testing.T) {
	var nilFeatures *CatalogFeatures
	if nilFeatures.Has(FeatureTraceRefV1) {
		t.Fatal("a nil CatalogFeatures reports a feature")
	}
	var f CatalogFeatures
	if f.Has(FeatureTraceRefV1) {
		t.Fatal("the zero CatalogFeatures reports a feature before any Set")
	}
	f.Set([]string{FeatureTraceRefV1, "future_feature"})
	if !f.Has(FeatureTraceRefV1) || f.Has(FeatureSubagentFieldsV1) {
		t.Fatalf("after Set: trace_ref_v1=%v subagent_fields_v1=%v, want true/false", f.Has(FeatureTraceRefV1), f.Has(FeatureSubagentFieldsV1))
	}
	f.Set(nil)
	if f.Has(FeatureTraceRefV1) {
		t.Fatal("Set(nil) did not clear: an older catalog stops advertising")
	}
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(2)
		go func() { defer wg.Done(); f.Set([]string{FeatureOutcomeV1}) }()
		go func() { defer wg.Done(); _ = f.Has(FeatureOutcomeV1) }()
	}
	wg.Wait()
}

// Only an answer changes the features, and each answer replaces all of them.
func TestCatalogFeaturesUpdateFrom(t *testing.T) {
	var f CatalogFeatures
	var answer *Identity
	var refused error
	ask := f.UpdateFrom(func(context.Context) (*Identity, error) { return answer, refused })
	for _, step := range []struct {
		name    string
		answer  *Identity
		refused error
		want    []string
	}{
		{"an answer", &Identity{ContractFeatures: []string{FeatureTraceRefV1}}, nil, []string{FeatureTraceRefV1}},
		{"no answer", nil, errors.New("429"), []string{FeatureTraceRefV1}},
		{"an answer without an identity", nil, nil, []string{FeatureTraceRefV1}},
		{"another list", &Identity{ContractFeatures: []string{FeatureOutcomeV1}}, nil, []string{FeatureOutcomeV1}},
		{"an empty list", &Identity{}, nil, nil},
	} {
		answer, refused = step.answer, step.refused
		if id, err := ask(t.Context()); id != step.answer || err != step.refused {
			t.Errorf("%s: got (%v, %v), want it passed on", step.name, id, err)
		}
		for _, name := range []string{FeatureTraceRefV1, FeatureOutcomeV1} {
			if got, want := f.Has(name), slices.Contains(step.want, name); got != want {
				t.Errorf("after %s: %s = %v, want %v", step.name, name, got, want)
			}
		}
	}
}

func TestWhoAmIDecodesContractFeatures(t *testing.T) {
	cases := []struct {
		name string
		body string
		want []string
	}{
		{name: "old catalog", body: `{"id":"inst-1","org_id":"org-1","platform":"local","status":"active","binding_status":"bound"}`},
		{name: "new catalog", body: `{"id":"inst-1","org_id":"org-1","platform":"local","status":"active","binding_status":"bound","contract_features":["trace_ref_v1","outcome_v1"]}`, want: []string{"trace_ref_v1", "outcome_v1"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.WriteString(w, tc.body)
			}))
			defer srv.Close()
			id, err := NewRuntimeClient(srv.URL, 0).WhoAmI(context.Background(), "token")
			if err != nil {
				t.Fatalf("WhoAmI: %v", err)
			}
			if len(id.ContractFeatures) != len(tc.want) {
				t.Fatalf("ContractFeatures = %v, want %v", id.ContractFeatures, tc.want)
			}
			for i := range tc.want {
				if id.ContractFeatures[i] != tc.want[i] {
					t.Fatalf("ContractFeatures = %v, want %v", id.ContractFeatures, tc.want)
				}
			}
		})
	}
}

func TestHeartbeatDecodesResponse(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		want   []string
	}{
		{name: "old catalog answers 204", status: http.StatusNoContent},
		{name: "new catalog advertises features", status: http.StatusOK, body: `{"contract_features":["trace_ref_v1","subagent_fields_v1"]}`, want: []string{"trace_ref_v1", "subagent_fields_v1"}},
		{name: "200 without features", status: http.StatusOK, body: `{}`},
		{name: "200 with an undecodable body still counts as alive", status: http.StatusOK, body: `not json`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer srv.Close()
			resp, err := NewRuntimeClient(srv.URL, 0).Heartbeat(context.Background(), "token", HeartbeatReport{})
			if err != nil {
				t.Fatalf("Heartbeat: %v", err)
			}
			if resp == nil {
				t.Fatal("Heartbeat returned a nil response on success")
			}
			if len(resp.ContractFeatures) != len(tc.want) {
				t.Fatalf("ContractFeatures = %v, want %v", resp.ContractFeatures, tc.want)
			}
		})
	}
}

// The catalog answers 200 with contract_features only to a request that
// accepts JSON; any other gets the 204 released runtimes expect, which
// advertises nothing.
func TestHeartbeatAsksForContractFeatures(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept") != "application/json" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		_, _ = io.WriteString(w, `{"contract_features":["trace_ref_v1"]}`)
	}))
	defer srv.Close()
	resp, err := NewRuntimeClient(srv.URL, 0).Heartbeat(context.Background(), "token", HeartbeatReport{})
	if err != nil {
		t.Fatalf("Heartbeat: %v", err)
	}
	if len(resp.ContractFeatures) != 1 || resp.ContractFeatures[0] != FeatureTraceRefV1 {
		t.Fatalf("ContractFeatures = %v, want [trace_ref_v1]: the request did not ask for JSON", resp.ContractFeatures)
	}
}

func TestHeartbeatLoopReportsResponse(t *testing.T) {
	client := &featureHeartbeatClient{resp: &HeartbeatResponse{ContractFeatures: []string{FeatureTraceRefV1}}}
	loop := testLoop(client, io.Discard)
	var got []string
	loop.OnResponse = func(r *HeartbeatResponse) { got = r.ContractFeatures }
	if failure := loop.Tick(context.Background()); failure != nil {
		t.Fatalf("Tick: %v", failure)
	}
	if len(got) != 1 || got[0] != FeatureTraceRefV1 {
		t.Fatalf("OnResponse saw %v, want [trace_ref_v1]", got)
	}
}

type featureHeartbeatClient struct{ resp *HeartbeatResponse }

func (c *featureHeartbeatClient) Heartbeat(context.Context, string, HeartbeatReport) (*HeartbeatResponse, error) {
	return c.resp, nil
}
