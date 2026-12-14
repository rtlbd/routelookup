package providers

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rtlbd/routelookup/internal/cache"
)

func testClient(retries int) *Client {
	c := NewClient(retries)
	c.BaseDelay = time.Millisecond
	c.HTTP.Transport.(*http.Transport).Proxy = nil
	return c
}

func TestClientRetriesServerErrors(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) < 3 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		fmt.Fprint(w, `{"ok":true}`)
	}))
	defer srv.Close()
	var out struct{ OK bool }
	if err := testClient(2).GetJSON(context.Background(), Request{Provider: "t", URL: srv.URL}, &out); err != nil || !out.OK {
		t.Fatalf("err=%v out=%+v", err, out)
	}
	if calls.Load() != 3 {
		t.Fatalf("calls=%d", calls.Load())
	}
}

func TestClientGivesUpAfterMaxRetries(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	var out any
	err := testClient(1).GetJSON(context.Background(), Request{Provider: "t", URL: srv.URL}, &out)
	var se *StatusError
	if !errors.As(err, &se) || se.Code != 503 || calls.Load() != 2 {
		t.Fatalf("err=%v calls=%d", err, calls.Load())
	}
}

func TestClient429SetsBackoffWithoutRetry(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Retry-After", "30")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()
	var b Backoff
	var out any
	err := testClient(3).GetJSON(context.Background(), Request{Provider: "t", URL: srv.URL, Backoff: &b}, &out)
	var rl *RateLimitError
	if !errors.As(err, &rl) || !errors.Is(err, ErrRateLimited) || rl.RetryAfter != 30*time.Second {
		t.Fatalf("err=%v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("429 must not be retried, calls=%d", calls.Load())
	}
	if r := b.Remaining(); r < 29*time.Second {
		t.Fatalf("backoff=%s", r)
	}
}

func TestClientRedactsSecrets(t *testing.T) {
	// An unreachable URL with the key in the query string: the error must
	// not contain the URL or the key.
	key := "SECRET-KEY-123456"
	var out any
	err := testClient(0).GetJSON(context.Background(), Request{Provider: "t", URL: "http://127.0.0.1:1/x?key=" + key, Secrets: []string{key}}, &out)
	if err == nil || strings.Contains(err.Error(), key) {
		t.Fatalf("secret leaked or no error: %v", err)
	}
	if e := redact(errors.New("bad "+key), []string{key}); strings.Contains(e.Error(), key) {
		t.Fatal("redact failed")
	}
}

func TestClientAuthFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusForbidden) }))
	defer srv.Close()
	var out any
	err := testClient(2).GetJSON(context.Background(), Request{Provider: "t", URL: srv.URL}, &out)
	if err == nil || !strings.Contains(err.Error(), "authentication failed") {
		t.Fatalf("err=%v", err)
	}
}

func TestParseRetryAfter(t *testing.T) {
	if d := ParseRetryAfter("5", time.Minute); d != 5*time.Second {
		t.Error(d)
	}
	if d := ParseRetryAfter("", time.Minute); d != time.Minute {
		t.Error(d)
	}
	future := time.Now().Add(90 * time.Second).UTC().Format(http.TimeFormat)
	if d := ParseRetryAfter(future, 0); d < 80*time.Second || d > 91*time.Second {
		t.Error(d)
	}
}

func TestLimiter(t *testing.T) {
	l := NewLimiter(2, time.Minute)
	now := time.Unix(0, 0)
	l.now = func() time.Time { return now }
	l.last = now
	for i := 0; i < 2; i++ {
		if ok, _ := l.Allow(); !ok {
			t.Fatal("should allow")
		}
	}
	ok, wait := l.Allow()
	if ok || wait <= 0 || wait > 31*time.Second {
		t.Fatalf("ok=%v wait=%s", ok, wait)
	}
	now = now.Add(30 * time.Second)
	if ok, _ := l.Allow(); !ok {
		t.Fatal("token should have refilled")
	}
	var nilL *Limiter
	if ok, _ := nilL.Allow(); !ok {
		t.Fatal("nil limiter is unlimited")
	}
}

func TestParseASN(t *testing.T) {
	n, rest := ParseASN("AS15169 Google LLC")
	if n == nil || *n != 15169 || rest != "Google LLC" {
		t.Errorf("%v %q", n, rest)
	}
	if n, _ := ParseASN("13335"); n == nil || *n != 13335 {
		t.Error("bare number")
	}
	for _, bad := range []string{"", "ASX", "AS0", "AS99999999999"} {
		if n, _ := ParseASN(bad); n != nil {
			t.Errorf("%q should not parse", bad)
		}
	}
}

// fake is a scripted provider.
type fake struct {
	name    string
	info    *Info
	err     error
	calls   atomic.Int32
	backoff Backoff
}

func (f *fake) Name() string      { return f.name }
func (f *fake) Backoff() *Backoff { return &f.backoff }
func (f *fake) Lookup(context.Context, netip.Addr) (*Info, error) {
	f.calls.Add(1)
	return f.info, f.err
}

var ip = netip.MustParseAddr("8.8.8.8")

func TestManagerFallback(t *testing.T) {
	a := &fake{name: "a", err: errors.New("boom")}
	b := &fake{name: "b", info: &Info{Country: "United States", CountryCode: "US"}}
	c := &fake{name: "c", info: &Info{City: "Nowhere"}}
	m := NewManager([]Entry{{Provider: a}, {Provider: b}, {Provider: c}}, ManagerOptions{Strategy: StrategyFallback})
	merged, st := m.Lookup(context.Background(), ip)
	if merged.Info.Country != "United States" || merged.Info.City != "" {
		t.Fatalf("merged=%+v", merged.Info)
	}
	want := []string{StatusFailed, StatusOK, StatusSkipped}
	for i, s := range st {
		if s.Status != want[i] {
			t.Errorf("status[%d]=%s want %s", i, s.Status, want[i])
		}
	}
	if c.calls.Load() != 0 {
		t.Error("fallback must not call providers after success")
	}
	if !strings.Contains(st[0].Error, "boom") {
		t.Error("error not reported")
	}
}

func TestManagerMergePrecedenceAndAttribution(t *testing.T) {
	asn := int64(15169)
	a := &fake{name: "a", info: &Info{Country: "A-Country", Proxy: Ptr(false), VPN: Ptr(false)}}
	b := &fake{name: "b", info: &Info{Country: "B-Country", City: "B-City", ASN: &asn, ASNOrg: "Google LLC", VPN: Ptr(true), Tor: Ptr(false)}}
	m := NewManager([]Entry{{Provider: a}, {Provider: b}}, ManagerOptions{Strategy: StrategyMerge})
	merged, st := m.Lookup(context.Background(), ip)
	in := merged.Info
	if in.Country != "A-Country" || in.City != "B-City" || in.ASN == nil || *in.ASN != 15169 {
		t.Fatalf("merge wrong: %+v", in)
	}
	if in.VPN == nil || !*in.VPN {
		t.Error("positive detection should win")
	}
	if in.Mobile != nil {
		t.Error("unknown flag must stay nil")
	}
	if strings.Join(merged.GeoSources, ",") != "a,b" || strings.Join(merged.NetworkSources, ",") != "b" || strings.Join(merged.SecuritySources, ",") != "a,b" {
		t.Errorf("sources geo=%v net=%v sec=%v", merged.GeoSources, merged.NetworkSources, merged.SecuritySources)
	}
	if len(st) != 2 || st[0].Status != StatusOK || st[1].Status != StatusOK {
		t.Errorf("statuses %+v", st)
	}
}

func TestManagerRespectsLocalBudgetAndBackoff(t *testing.T) {
	a := &fake{name: "a", info: &Info{Country: "X"}}
	b := &fake{name: "b", info: &Info{Country: "Y"}}
	b.backoff.Set(time.Hour)
	m := NewManager([]Entry{{Provider: a, Limiter: NewLimiter(1, time.Hour)}, {Provider: b}}, ManagerOptions{Strategy: StrategyFallback})
	ctx := context.Background()
	if merged, _ := m.Lookup(ctx, ip); merged.Info.Country != "X" {
		t.Fatal("first call should use a")
	}
	merged, st := m.Lookup(ctx, netip.MustParseAddr("1.1.1.1"))
	if merged.Info.Country != "" {
		t.Fatal("no provider should have been called")
	}
	if st[0].Status != StatusRateLimited || !strings.Contains(st[0].Error, "local budget") {
		t.Errorf("a: %+v", st[0])
	}
	if st[1].Status != StatusRateLimited || b.calls.Load() != 0 {
		t.Errorf("b: %+v calls=%d", st[1], b.calls.Load())
	}
}

func TestManagerCaching(t *testing.T) {
	a := &fake{name: "a", info: &Info{Country: "X"}}
	nd := &fake{name: "nd", err: fmt.Errorf("reserved: %w", ErrNoData)}
	c := cache.NewMemory(100)
	m := NewManager([]Entry{{Provider: a}, {Provider: nd}}, ManagerOptions{Cache: c, TTL: time.Minute, NegativeTTL: time.Minute})
	ctx := context.Background()
	m.Lookup(ctx, ip)
	_, st := m.Lookup(ctx, ip)
	if a.calls.Load() != 1 || nd.calls.Load() != 1 {
		t.Fatalf("calls a=%d nd=%d", a.calls.Load(), nd.calls.Load())
	}
	if !st[0].Cached || st[0].Status != StatusOK || !st[1].Cached || st[1].Status != StatusNoData {
		t.Errorf("statuses %+v", st)
	}
}
