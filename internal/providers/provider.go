// Package providers defines the external IP-intelligence provider
// abstraction, a shared HTTP client with retry/backoff, local rate budgets,
// and the Manager that applies fallback/merge strategy and attribution.
package providers

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Provider looks up intelligence for a single public IP address.
type Provider interface {
	// Name is the stable identifier used in configuration and attribution.
	Name() string
	Lookup(ctx context.Context, ip netip.Addr) (*Info, error)
}

// Backoffer is implemented by providers that track a provider-imposed
// "do not call before" time (from 429 responses or quota headers).
type Backoffer interface {
	Backoff() *Backoff
}

// Info is the normalized data a provider returns. Pointers and empty strings
// mean "unknown"; providers must never fill a field they did not receive.
type Info struct {
	Country     string   `json:"country,omitempty"`
	CountryCode string   `json:"country_code,omitempty"`
	Region      string   `json:"region,omitempty"`
	City        string   `json:"city,omitempty"`
	PostalCode  string   `json:"postal_code,omitempty"`
	Latitude    *float64 `json:"latitude,omitempty"`
	Longitude   *float64 `json:"longitude,omitempty"`
	Timezone    string   `json:"timezone,omitempty"`

	ISP          string `json:"isp,omitempty"`
	Organization string `json:"organization,omitempty"`
	ASN          *int64 `json:"asn,omitempty"`
	ASNOrg       string `json:"asn_org,omitempty"`
	Network      string `json:"network,omitempty"`

	Hosting *bool `json:"hosting,omitempty"`
	Proxy   *bool `json:"proxy,omitempty"`
	VPN     *bool `json:"vpn,omitempty"`
	Tor     *bool `json:"tor,omitempty"`
	Mobile  *bool `json:"mobile,omitempty"`
}

// HasGeo reports whether any geolocation field is set.
func (i *Info) HasGeo() bool {
	return i.Country != "" || i.CountryCode != "" || i.Region != "" || i.City != "" || i.PostalCode != "" || i.Latitude != nil || i.Timezone != ""
}

// HasNetwork reports whether any ISP/ASN field is set.
func (i *Info) HasNetwork() bool {
	return i.ISP != "" || i.Organization != "" || i.ASN != nil || i.ASNOrg != "" || i.Network != ""
}

// HasSecurity reports whether any detection flag is known.
func (i *Info) HasSecurity() bool {
	return i.Hosting != nil || i.Proxy != nil || i.VPN != nil || i.Tor != nil || i.Mobile != nil
}

// Empty reports whether the provider returned nothing usable.
func (i *Info) Empty() bool { return i == nil || (!i.HasGeo() && !i.HasNetwork() && !i.HasSecurity()) }

// Sentinel errors.
var (
	ErrNoData      = errors.New("provider has no data for this address")
	ErrRateLimited = errors.New("provider rate limit reached")
	ErrDisabled    = errors.New("provider disabled")
)

// RateLimitError carries the provider's requested wait time.
type RateLimitError struct {
	Provider   string
	RetryAfter time.Duration
	Local      bool // true when our own configured budget is exhausted
}

func (e *RateLimitError) Error() string {
	src := "provider"
	if e.Local {
		src = "local budget"
	}
	if e.RetryAfter > 0 {
		return fmt.Sprintf("%s: rate limit reached (%s), retry after %s", e.Provider, src, e.RetryAfter.Round(time.Second))
	}
	return fmt.Sprintf("%s: rate limit reached (%s)", e.Provider, src)
}

// Unwrap lets errors.Is(err, ErrRateLimited) work.
func (e *RateLimitError) Unwrap() error { return ErrRateLimited }

// Backoff records a time before which a provider must not be called.
type Backoff struct {
	mu    sync.Mutex
	until time.Time
}

// Set blocks calls for d (only ever extends the current block).
func (b *Backoff) Set(d time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if t := time.Now().Add(d); t.After(b.until) {
		b.until = t
	}
}

// Remaining returns how long calls are still blocked.
func (b *Backoff) Remaining() time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	return time.Until(b.until)
}

// Limiter is a token bucket enforcing a local request budget, e.g. 45/1m.
type Limiter struct {
	mu       sync.Mutex
	capacity float64
	tokens   float64
	rate     float64 // tokens per second
	last     time.Time
	now      func() time.Time
}

// NewLimiter returns nil (unlimited) when n == 0.
func NewLimiter(n int, per time.Duration) *Limiter {
	if n <= 0 || per <= 0 {
		return nil
	}
	return &Limiter{capacity: float64(n), tokens: float64(n), rate: float64(n) / per.Seconds(), last: time.Now(), now: time.Now}
}

// Allow consumes a token if available. It returns the wait until the next
// token otherwise. A nil Limiter always allows.
func (l *Limiter) Allow() (bool, time.Duration) {
	if l == nil {
		return true, 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.tokens += now.Sub(l.last).Seconds() * l.rate
	if l.tokens > l.capacity {
		l.tokens = l.capacity
	}
	l.last = now
	if l.tokens >= 1 {
		l.tokens--
		return true, 0
	}
	return false, time.Duration((1 - l.tokens) / l.rate * float64(time.Second))
}

// ParseASN parses "AS15169", "AS15169 Google LLC" or "15169". It returns the
// number and any trailing description.
func ParseASN(s string) (*int64, string) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, ""
	}
	num, rest, _ := strings.Cut(s, " ")
	num = strings.TrimPrefix(strings.ToUpper(num), "AS")
	n, err := strconv.ParseInt(num, 10, 64)
	if err != nil || n <= 0 || n > 4294967295 {
		return nil, ""
	}
	return &n, strings.TrimSpace(rest)
}

// Ptr returns a pointer to v.
func Ptr[T any](v T) *T { return &v }
