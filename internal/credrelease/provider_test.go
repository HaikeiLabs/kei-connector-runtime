package credrelease

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"
)

// expiring answers I11 with one gmail token and its expire_time ("" omits it).
func expiring(token, expireTime string) func(http.ResponseWriter) {
	return func(w http.ResponseWriter) {
		cred := map[string]string{"provider": "gmail", "access_token": token, "token_type": "Bearer"}
		if expireTime != "" {
			cred["expire_time"] = expireTime
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"credentials": []any{cred}})
	}
}

func useProvider(s *Store, subject string) (ProviderCredential, error) {
	var got ProviderCredential
	err := s.UseProvider(context.Background(), subject, "gmail", func(c ProviderCredential) error {
		got = c
		return nil
	})
	return got, err
}

func TestUseProviderNeverHandsOutAnExpiredToken(t *testing.T) {
	at := func(d time.Duration) string { return time.Now().Add(d).UTC().Format(time.RFC3339) }
	hour, minute, past := at(time.Hour), at(time.Minute), at(-time.Minute)
	none := credentials(nil, nil)
	for name, tc := range map[string]struct {
		loaded, refetched func(http.ResponseWriter)
		token, expiresAt  string
		reason            string // deny reason
		unavailable       bool
		calls             int
	}{
		"a valid token is used from memory":             {loaded: expiring("held", hour), refetched: none, token: "held", expiresAt: hour, calls: 1},
		"a token without an expiry is used from memory": {loaded: expiring("held", ""), refetched: none, token: "held", calls: 1},
		"an expired token is fetched again":             {loaded: expiring("held", past), refetched: expiring("new", hour), token: "new", expiresAt: hour, calls: 2},
		"a token about to expire is fetched again":      {loaded: expiring("held", minute), refetched: expiring("new", hour), token: "new", expiresAt: hour, calls: 2},
		"a fetched token that is still valid is used":   {loaded: expiring("held", past), refetched: expiring("new", minute), token: "new", expiresAt: minute, calls: 2},
		"an unreadable expiry is fetched again":         {loaded: expiring("held", "soon"), refetched: expiring("new", hour), token: "new", expiresAt: hour, calls: 2},
		"a provider connected later is fetched":         {loaded: none, refetched: expiring("new", hour), token: "new", expiresAt: hour, calls: 2},
		"a fetched token that has expired denies":       {loaded: expiring("held", past), refetched: expiring("new", past), reason: ReasonProviderUnavailable, calls: 2},
		"a fetched unreadable expiry denies":            {loaded: none, refetched: expiring("new", "soon"), reason: ReasonProviderUnavailable, calls: 2},
		"a disconnected provider denies":                {loaded: expiring("held", past), refetched: none, reason: ReasonNotConnected, calls: 2},
		"a reconnect failure denies":                    {loaded: expiring("held", past), refetched: credentials(nil, map[string]string{"gmail": ReasonReconnectRequired}), reason: ReasonReconnectRequired, calls: 2},
		"an identity service failure denies":            {loaded: expiring("held", past), refetched: status(http.StatusServiceUnavailable), unavailable: true, calls: 2},
	} {
		t.Run(name, func(t *testing.T) {
			s, i11 := newTestStore(t, tc.loaded, tc.refetched)
			if err := s.Load(context.Background(), testSubject, testSubjectToken); err != nil {
				t.Fatal(err)
			}
			got, err := useProvider(s, testSubject)
			if got.AccessToken != tc.token || got.ExpiresAt != tc.expiresAt {
				t.Errorf("credential = %+v, want token %q expiring %q", got, tc.token, tc.expiresAt)
			}
			var denied *DeniedError
			switch {
			case tc.unavailable:
				if !errors.Is(err, ErrUnavailable) {
					t.Errorf("err = %v, want ErrUnavailable", err)
				}
			case tc.reason != "":
				if !errors.As(err, &denied) || denied.Reason != tc.reason {
					t.Errorf("err = %v, want deny %s", err, tc.reason)
				}
			case err != nil:
				t.Errorf("err = %v", err)
			}
			if i11.count() != tc.calls {
				t.Errorf("I11 calls = %d, want %d", i11.count(), tc.calls)
			}
			if tc.calls == 2 && !slices.Equal(i11.calls[1].Providers, []string{"gmail"}) {
				t.Errorf("fetched providers %v, want only gmail", i11.calls[1].Providers)
			}
			if tc.token == "new" && tc.expiresAt == hour {
				if again, err := useProvider(s, testSubject); err != nil || again != got || i11.count() != 2 {
					t.Errorf("second use = %+v, %v after %d calls, want the fetched token from memory", again, err, i11.count())
				}
			}
		})
	}
}

func TestUseProviderDeniesWithoutTheSessionSubject(t *testing.T) {
	s, i11 := newTestStore(t, expiring("held", ""))
	if _, err := useProvider(s, testSubject); err == nil {
		t.Error("an empty store released a token")
	}
	if err := s.Load(context.Background(), testSubject, testSubjectToken); err != nil {
		t.Fatal(err)
	}
	for _, subject := range []string{"", "u-other"} {
		var denied *DeniedError
		if got, err := useProvider(s, subject); !errors.As(err, &denied) || denied.Reason != ReasonNoSession || got.AccessToken != "" {
			t.Errorf("subject %q: %+v, %v, want NO_SESSION", subject, got, err)
		}
	}
	s.Flush()
	if _, err := useProvider(s, testSubject); err == nil {
		t.Error("a flushed store released a token")
	}
	if i11.count() != 1 {
		t.Errorf("I11 calls = %d, want only the load", i11.count())
	}
}

// A session that ends during the fetch gets nothing.
func TestUseProviderFlushDuringFetchDenies(t *testing.T) {
	var s *Store
	s, _ = newTestStore(t, credentials(nil, nil), func(w http.ResponseWriter) {
		s.Flush()
		expiring("new", "")(w)
	})
	if err := s.Load(context.Background(), testSubject, testSubjectToken); err != nil {
		t.Fatal(err)
	}
	var denied *DeniedError
	if got, err := useProvider(s, testSubject); !errors.As(err, &denied) || denied.Reason != ReasonNoSession || got.AccessToken != "" {
		t.Fatalf("got %+v, %v, want NO_SESSION", got, err)
	}
}
