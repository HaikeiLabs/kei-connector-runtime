package auditcrypto

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"filippo.io/age"
	"pgregory.net/rapid"
)

// pauseAfterFailure is how long the provider waits after a failed fetch, and how
// often KeepFresh looks. It is written out here, so that a change in the code
// shows.
const pauseAfterFailure = 30 * time.Second

// The recipient cache against a reference model, with a fake clock.
//
// controlPlane holds the organization's keys as the control plane does.
// cacheModel says what the provider may know: the last list it fetched, until
// when, and when it may ask again. After every step the real provider must
// encrypt to exactly the keys the model names, and every listed key, and no
// other, must open the result.

// propertyKey is a key of the organization. A broken one has a public key that
// does not parse.
type propertyKey struct {
	id, kind, public string
	identity         *age.X25519Identity
	active           bool
}

type fetchFault string

const (
	faultNone    fetchFault = ""
	faultStatus  fetchFault = "status 503"
	faultDenied  fetchFault = "status 401"
	faultNetwork fetchFault = "connection refused"
	faultBody    fetchFault = "unreadable body"
	faultCut     fetchFault = "body cut short"
	faultHang    fetchFault = "no answer"
)

var fetchFaults = []fetchFault{faultNone, faultStatus, faultDenied, faultNetwork, faultBody, faultCut, faultHang}

// controlPlane is the http.RoundTripper of the provider under test.
type controlPlane struct {
	mu        sync.Mutex // KeepFresh fetches from its own goroutine
	keys      []*propertyKey
	digestKey []byte // nil when the organization has none
	digestID  string
	lifetime  time.Duration // 0 leaves expires_at out
	fault     fetchFault
	fetches   int
	sent      bytes.Buffer // everything the provider sent
}

func (c *controlPlane) recipients() []Recipient {
	list := []Recipient{}
	for _, k := range c.keys {
		if k.active {
			list = append(list, Recipient{KeyID: k.id, PublicKey: k.public, Kind: k.kind})
		}
	}
	return list
}

func (c *controlPlane) RoundTrip(r *http.Request) (*http.Response, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.fetches++
	if err := r.Write(&c.sent); err != nil {
		return nil, err
	}
	answer := func(status int, body string) (*http.Response, error) {
		return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	}
	body := fetchResponse{Recipients: c.recipients(), DigestKeyID: c.digestID, DigestKey: base64.StdEncoding.EncodeToString(c.digestKey)}
	if c.lifetime != 0 {
		body.ExpiresAt = time.Now().Add(c.lifetime).UTC().Format(time.RFC3339)
	}
	data, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	switch c.fault {
	case faultStatus:
		return answer(http.StatusServiceUnavailable, string(data))
	case faultDenied:
		return answer(http.StatusUnauthorized, string(data))
	case faultNetwork:
		return nil, errors.New("connection refused")
	case faultBody:
		return answer(http.StatusOK, "<html>")
	case faultCut:
		return answer(http.StatusOK, string(data[:len(data)-1]))
	case faultHang:
		<-r.Context().Done()
		return nil, r.Context().Err()
	}
	return answer(http.StatusOK, string(data))
}

// snapshot is one fetched list.
type snapshot struct {
	recipients []Recipient
	digestKey  []byte
	digestID   string
	expires    time.Time
}

type cacheModel struct {
	last    *snapshot
	retryAt time.Time
	escrow  bool
}

func (m *cacheModel) current() bool { return m.last != nil && time.Now().Before(m.last.expires) }

// refresh is what one call that may contact the control plane does. It returns
// how many requests the call may make.
func (m *cacheModel) refresh(c *controlPlane, started time.Time) int {
	if m.last != nil && started.Before(m.last.expires) || started.Before(m.retryAt) {
		return 0
	}
	if c.fault != faultNone {
		m.retryAt = time.Now().Add(pauseAfterFailure)
		return 1
	}
	// expires_at has whole seconds. Without one, or with one in the past, the
	// list is good for five minutes.
	expires := time.Now().Add(c.lifetime).Truncate(time.Second)
	if c.lifetime == 0 || expires.Before(time.Now()) {
		expires = time.Now().Add(5 * time.Minute)
	}
	m.last = &snapshot{recipients: c.recipients(), digestKey: c.digestKey, digestID: c.digestID, expires: expires}
	return 1
}

// readers are the keys a new record is encrypted to: none without a customer
// key, and none when a listed key cannot be used.
func (m *cacheModel) readers() []string {
	if m.last == nil {
		return nil
	}
	var ids []string
	customers := 0
	for _, r := range m.last.recipients {
		if r.Kind == "escrow" && !m.escrow {
			continue
		}
		if _, err := age.ParseX25519Recipient(r.PublicKey); err != nil {
			return nil
		}
		if r.Kind == "customer" {
			customers++
		}
		ids = append(ids, r.KeyID)
	}
	if customers == 0 {
		return nil
	}
	return ids
}

// cacheMachine drives one provider through random steps.
type cacheMachine struct {
	plane    *controlPlane
	model    cacheModel
	provider *Provider
	pool     []*age.X25519Identity
	calls    int
	trace    []string
}

func newCacheMachine(pool []*age.X25519Identity) *cacheMachine {
	plane := &controlPlane{lifetime: 5 * time.Minute, digestKey: bytes.Repeat([]byte{1}, 32), digestID: "digest-1"}
	p := NewProvider("http://control-plane.test", "test-token")
	p.httpClient.Transport = plane
	return &cacheMachine{plane: plane, provider: p, pool: pool}
}

func (m *cacheMachine) step(format string, args ...any) {
	m.trace = append(m.trace, fmt.Sprintf(format, args...))
}

func (m *cacheMachine) add(kind string, broken bool) {
	n := len(m.plane.keys)
	k := &propertyKey{id: fmt.Sprintf("%s-%d", kind, n+1), kind: kind, identity: m.pool[n%len(m.pool)], active: true}
	k.public = k.identity.Recipient().String()
	if broken {
		k.public = "age1notakey"
	}
	m.plane.keys = append(m.plane.keys, k)
	m.step("add %s (broken %v)", k.id, broken)
}

func (m *cacheMachine) disable(k *propertyKey) {
	k.active = false
	m.step("disable %s", k.id)
}

// record digests and encrypts one record's arguments and checks both.
func (m *cacheMachine) record(cachedOnly bool) {
	m.calls++
	args := []byte(fmt.Sprintf(`{"command":"plaintext-marker-%d"}`, m.calls))
	started, before, allowed := time.Now(), m.plane.fetches, 0

	var ciphertext string
	var ids []string
	if cachedOnly {
		m.step("encrypt from the cache")
		ciphertext, ids = m.provider.EncryptCached(args)
	} else {
		m.step("encrypt")
		ciphertext, ids = m.provider.Encrypt(args)
		allowed = m.model.refresh(m.plane, started)
	}
	if took := time.Since(started); took > 3*time.Second {
		m.fail("a call waited %s for the control plane", took)
	}
	if got := m.plane.fetches - before; got != allowed {
		m.fail("%d requests, want %d", got, allowed)
	}
	m.checkReaders(args, ciphertext, ids)

	started, before = time.Now(), m.plane.fetches
	digest, digestID := m.provider.Digest(args)
	allowed = m.model.refresh(m.plane, started)
	if got := m.plane.fetches - before; got != allowed {
		m.fail("the digest made %d requests, want %d", got, allowed)
	}
	m.checkDigest(args, digest, digestID)
	if bytes.Contains(m.plane.sent.Bytes(), []byte("plaintext-marker")) {
		m.fail("arguments were sent to the control plane")
	}
}

func (m *cacheMachine) checkReaders(args []byte, ciphertext string, ids []string) {
	want := m.model.readers()
	if (ciphertext == "") != (len(ids) == 0) {
		m.fail("ciphertext present %v, but it names the keys %v", ciphertext != "", ids)
	}
	if strings.Contains(ciphertext, "plaintext-marker") {
		m.fail("the ciphertext is the arguments")
	}
	if !m.model.current() && len(ids) == 0 {
		return // without a current list, a record may always be digest-only
	}
	if !slices.Equal(ids, want) {
		m.fail("encrypted to %v, want %v", ids, want)
	}
	if ciphertext == "" {
		return
	}
	readers, customers := map[*age.X25519Identity]bool{}, 0
	for _, k := range m.plane.keys {
		if slices.Contains(ids, k.id) {
			readers[k.identity] = true
			if k.kind == "customer" {
				customers++
			}
		}
	}
	if customers == 0 {
		m.fail("no customer key among the readers %v", ids)
	}
	for i, identity := range m.pool {
		plain, err := Decrypt(ciphertext, identity)
		if readers[identity] && (err != nil || !bytes.Equal(plain, args)) {
			m.fail("a listed key (pool %d) does not open the record: %v", i, err)
		}
		if !readers[identity] && err == nil {
			m.fail("a key that is not listed (pool %d) opens the record", i)
		}
	}
}

func (m *cacheMachine) checkDigest(args []byte, digest, id string) {
	sum := sha256.Sum256(args)
	want, wantID := "sha256:"+hex.EncodeToString(sum[:]), ""
	if s := m.model.last; s != nil && s.digestKey != nil {
		mac := hmac.New(sha256.New, s.digestKey)
		mac.Write(args)
		want, wantID = "hmac-sha256:"+hex.EncodeToString(mac.Sum(nil)), s.digestID
	}
	if digest != want || id != wantID {
		m.fail("digest %s with key %q, want %s with key %q", digest, id, want, wantID)
	}
}

func (m *cacheMachine) fail(format string, args ...any) {
	panic(violation(fmt.Sprintf(format, args...) + "\nafter:\n  " + strings.Join(m.trace, "\n  ")))
}

func newKeyPool(t *testing.T) []*age.X25519Identity {
	pool := make([]*age.X25519Identity, 8)
	for i := range pool {
		pool[i] = newTestIdentity(t)
	}
	return pool
}

// violation is a broken rule. It leaves the bubble as a panic.
type violation string

// checkInFakeTime checks a property with a fake clock. Every case has its own
// synctest bubble, because rapid itself needs the real clock. rapid also ends a
// case by panicking, and tells failures apart by where they come from: a
// violation is reported from one place, everything else is passed on.
func checkInFakeTime(t *testing.T, property func(*rapid.T)) {
	rapid.Check(t, func(rt *rapid.T) {
		var end any
		synctest.Test(t, func(*testing.T) {
			defer func() { end = recover() }()
			property(rt)
		})
		if broken, ok := end.(violation); ok {
			rt.Fatal(string(broken))
		}
		if end != nil {
			panic(end)
		}
	})
}

func TestRecipientCacheFollowsTheModel(t *testing.T) {
	pool := newKeyPool(t)
	checkInFakeTime(t, func(t *rapid.T) {
		m := newCacheMachine(pool)
		m.model.escrow = rapid.Bool().Draw(t, "escrow on")
		m.provider.SetEscrowEnabled(m.model.escrow)
		m.step("escrow on: %v", m.model.escrow)
		room := func(t *rapid.T) {
			if len(m.plane.keys) == len(pool) {
				t.Skip("no key left")
			}
		}
		pick := func(t *rapid.T, kind string) *propertyKey {
			var active []*propertyKey
			for _, k := range m.plane.keys {
				if k.active && k.kind == kind {
					active = append(active, k)
				}
			}
			if len(active) == 0 {
				t.Skip("no active key")
			}
			return rapid.SampledFrom(active).Draw(t, "key")
		}
		t.Repeat(map[string]func(*rapid.T){
			"add customer key": func(t *rapid.T) {
				room(t)
				m.add("customer", rapid.IntRange(0, 9).Draw(t, "broken") == 9)
			},
			"add escrow key": func(t *rapid.T) {
				room(t)
				m.add("escrow", false)
			},
			"disable customer key": func(t *rapid.T) { m.disable(pick(t, "customer")) },
			"disable escrow key":   func(t *rapid.T) { m.disable(pick(t, "escrow")) },
			"rotate customer key": func(t *rapid.T) {
				room(t)
				old := pick(t, "customer")
				m.add("customer", false)
				m.disable(old)
			},
			"rotate digest key": func(t *rapid.T) {
				n := byte(rapid.IntRange(0, 5).Draw(t, "digest key"))
				m.plane.digestKey, m.plane.digestID = nil, ""
				if n > 0 {
					m.plane.digestKey, m.plane.digestID = bytes.Repeat([]byte{n}, 32), fmt.Sprintf("digest-%d", n)
				}
				m.step("digest key %q", m.plane.digestID)
			},
			"change the control plane": func(t *rapid.T) {
				m.plane.fault = rapid.SampledFrom(fetchFaults).Draw(t, "fault")
				m.plane.lifetime = rapid.SampledFrom([]time.Duration{5 * time.Minute, time.Minute, time.Second, 0, -time.Hour}).Draw(t, "lifetime")
				m.step("control plane: fault %q, lifetime %s", m.plane.fault, m.plane.lifetime)
			},
			"wait": func(t *rapid.T) {
				d := rapid.SampledFrom([]time.Duration{time.Second, 29 * time.Second, pauseAfterFailure, time.Minute, 5*time.Minute - time.Nanosecond, 5 * time.Minute, time.Hour}).Draw(t, "for")
				m.step("wait %s", d)
				time.Sleep(d)
			},
			"record":                func(*rapid.T) { m.record(false) },
			"record from the cache": func(*rapid.T) { m.record(true) },
		})
	})
}

// TestBackgroundRefreshDropsADisabledKey: with KeepFresh running and the
// control plane reachable, a disabled key is out of use one refresh interval
// after its list expires, for callers that only read the cache.
func TestBackgroundRefreshDropsADisabledKey(t *testing.T) {
	pool := newKeyPool(t)
	checkInFakeTime(t, func(t *rapid.T) {
		m := newCacheMachine(pool)
		m.plane.lifetime = time.Duration(rapid.IntRange(1, 600).Draw(t, "lifetime in seconds")) * time.Second
		m.add("customer", false)
		if rapid.Bool().Draw(t, "second key") {
			m.add("customer", false)
		}
		stop := m.provider.KeepFresh(context.Background())
		defer stop()
		time.Sleep(time.Duration(rapid.IntRange(1, 900).Draw(t, "disabled after seconds")) * time.Second)
		synctest.Wait()

		m.plane.mu.Lock()
		m.disable(m.plane.keys[0])
		m.plane.mu.Unlock()
		m.step("lifetime %s", m.plane.lifetime)
		time.Sleep(m.plane.lifetime + pauseAfterFailure + time.Second)
		synctest.Wait()

		_, ids := m.provider.EncryptCached([]byte(`{}`))
		var want []string
		for _, r := range m.plane.recipients() {
			want = append(want, r.KeyID)
		}
		if !slices.Equal(ids, want) {
			m.fail("encrypted to %v, want %v", ids, want)
		}
	})
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestConcurrentCallersUseOneList: while lists change under many callers, each
// record is encrypted to one list the control plane sent, never to a mix, and
// the key IDs it names are the ones that open it.
func TestConcurrentCallersUseOneList(t *testing.T) {
	pool := newKeyPool(t)
	synctest.Test(t, func(t *testing.T) {
		var fetches atomic.Int64
		p := NewProvider("http://control-plane.test", "test-token")
		// The nth list holds keys n and n+1, lives for one second, and takes a
		// while to arrive.
		p.httpClient.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
			n := int(fetches.Add(1))
			time.Sleep(time.Duration(n%3) * 400 * time.Millisecond)
			list := fetchResponse{ExpiresAt: time.Now().Add(time.Second).UTC().Format(time.RFC3339)}
			for _, i := range []int{n, n + 1} {
				list.Recipients = append(list.Recipients, Recipient{KeyID: fmt.Sprint(i), PublicKey: pool[i%len(pool)].Recipient().String(), Kind: "customer"})
			}
			data, err := json.Marshal(list)
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(data)), Request: r}, err
		})
		var wg sync.WaitGroup
		for worker := range 8 {
			wg.Go(func() {
				for i := range 25 {
					args := []byte(fmt.Sprintf(`{"call":"%d-%d"}`, worker, i))
					ciphertext, ids := p.Encrypt(args)
					if len(ids) != 2 {
						t.Errorf("encrypted to %v, want two keys", ids)
						return
					}
					first, _ := strconv.Atoi(ids[0])
					if second, _ := strconv.Atoi(ids[1]); second != first+1 {
						t.Errorf("keys %v are from different lists", ids)
					}
					for _, reader := range []int{first, first + 1} {
						if plain, err := Decrypt(ciphertext, pool[reader%len(pool)]); err != nil || !bytes.Equal(plain, args) {
							t.Errorf("key %d does not open the record: %v", reader, err)
						}
					}
					time.Sleep(time.Duration(worker*70+i*30) * time.Millisecond)
				}
			})
		}
		wg.Wait()
		if fetches.Load() < 5 {
			t.Errorf("only %d lists were fetched", fetches.Load())
		}
	})
}
