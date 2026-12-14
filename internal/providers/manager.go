package providers

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"github.com/rtlbd/routelookup/internal/cache"
)

// Strategy controls how multiple providers are combined.
type Strategy string

const (
	// StrategyMerge queries every enabled provider and combines their data,
	// earlier providers in the order taking precedence per field.
	StrategyMerge Strategy = "merge"
	// StrategyFallback stops at the first provider that returns data.
	StrategyFallback Strategy = "fallback"
)

// Provider call outcomes reported in Status.Status.
const (
	StatusOK          = "ok"
	StatusNoData      = "no_data"
	StatusFailed      = "error"
	StatusRateLimited = "rate_limited"
	StatusSkipped     = "skipped"
)

// Status reports what happened with one provider for one IP.
type Status struct {
	Name       string `json:"name"`
	IP         string `json:"ip"`
	Status     string `json:"status"`
	Error      string `json:"error,omitempty"`
	Cached     bool   `json:"cached"`
	DurationMS int64  `json:"duration_ms"`
}

// Merged is the combined view across providers with per-section attribution.
type Merged struct {
	Info            Info
	GeoSources      []string
	NetworkSources  []string
	SecuritySources []string
}

// Entry is a provider with its local budget.
type Entry struct {
	Provider Provider
	Limiter  *Limiter
}

// Manager coordinates providers.
type Manager struct {
	entries     []Entry
	strategy    Strategy
	cache       cache.Cache
	ttl         time.Duration
	negativeTTL time.Duration
	log         *slog.Logger
}

// ManagerOptions configures a Manager.
type ManagerOptions struct {
	Strategy    Strategy
	Cache       cache.Cache
	TTL         time.Duration
	NegativeTTL time.Duration
	Logger      *slog.Logger
}

// NewManager creates a Manager over entries, in priority order.
func NewManager(entries []Entry, o ManagerOptions) *Manager {
	if o.Strategy == "" {
		o.Strategy = StrategyMerge
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	return &Manager{entries: entries, strategy: o.Strategy, cache: o.Cache, ttl: o.TTL, negativeTTL: o.NegativeTTL, log: o.Logger}
}

// Names returns the enabled provider names in order.
func (m *Manager) Names() []string {
	out := make([]string, 0, len(m.entries))
	for _, e := range m.entries {
		out = append(out, e.Provider.Name())
	}
	return out
}

// Len returns the number of enabled providers.
func (m *Manager) Len() int { return len(m.entries) }

type cachedResult struct {
	Info  *Info  `json:"info,omitempty"`
	Error string `json:"error,omitempty"`
	Kind  string `json:"kind,omitempty"`
}

type callResult struct {
	info   *Info
	status Status
}

// Lookup queries providers for ip according to the strategy.
func (m *Manager) Lookup(ctx context.Context, ip netip.Addr) (Merged, []Status) {
	results := make([]callResult, len(m.entries))
	switch m.strategy {
	case StrategyFallback:
		done := false
		for i, e := range m.entries {
			if done {
				results[i].status = Status{Name: e.Provider.Name(), IP: ip.String(), Status: StatusSkipped}
				continue
			}
			results[i] = m.call(ctx, e, ip)
			if results[i].status.Status == StatusOK {
				done = true
			}
		}
	default:
		var wg sync.WaitGroup
		for i, e := range m.entries {
			wg.Add(1)
			go func(i int, e Entry) {
				defer wg.Done()
				results[i] = m.call(ctx, e, ip)
			}(i, e)
		}
		wg.Wait()
	}

	var merged Merged
	statuses := make([]Status, 0, len(results))
	for _, r := range results {
		statuses = append(statuses, r.status)
		if r.info != nil {
			mergeInto(&merged, r.info, r.status.Name)
		}
	}
	return merged, statuses
}

func (m *Manager) call(ctx context.Context, e Entry, ip netip.Addr) callResult {
	name := e.Provider.Name()
	st := Status{Name: name, IP: ip.String()}
	key := "prov:" + name + ":" + ip.String()

	var cr cachedResult
	if cache.GetJSON(ctx, m.cache, key, &cr) {
		st.Cached = true
		if cr.Info != nil {
			st.Status = StatusOK
			return callResult{info: cr.Info, status: st}
		}
		st.Status, st.Error = cr.Kind, cr.Error
		return callResult{status: st}
	}

	if b, ok := e.Provider.(Backoffer); ok {
		if rem := b.Backoff().Remaining(); rem > 0 {
			st.Status = StatusRateLimited
			st.Error = (&RateLimitError{Provider: name, RetryAfter: rem}).Error()
			return callResult{status: st}
		}
	}
	if ok, wait := e.Limiter.Allow(); !ok {
		st.Status = StatusRateLimited
		st.Error = (&RateLimitError{Provider: name, RetryAfter: wait, Local: true}).Error()
		m.log.Warn("provider local budget exhausted", "provider", name, "retry_after", wait.String())
		return callResult{status: st}
	}

	start := time.Now()
	info, err := e.Provider.Lookup(ctx, ip)
	st.DurationMS = time.Since(start).Milliseconds()
	switch {
	case err == nil && !info.Empty():
		st.Status = StatusOK
		cache.SetJSON(ctx, m.cache, key, cachedResult{Info: info}, m.ttl)
		return callResult{info: info, status: st}
	case err == nil || errors.Is(err, ErrNoData):
		st.Status = StatusNoData
		if err != nil {
			st.Error = err.Error()
		}
		// "No data" is a stable answer (reserved/bogon ranges); cache it
		// briefly so repeated lookups do not burn provider quota.
		cache.SetJSON(ctx, m.cache, key, cachedResult{Kind: StatusNoData, Error: st.Error}, m.negativeTTL)
	case errors.Is(err, ErrRateLimited):
		st.Status = StatusRateLimited
		st.Error = err.Error()
		m.log.Warn("provider rate limited", "provider", name, "error", err.Error())
	default:
		st.Status = StatusFailed
		st.Error = err.Error()
		if ctx.Err() == nil {
			cache.SetJSON(ctx, m.cache, key, cachedResult{Kind: StatusFailed, Error: st.Error}, m.negativeTTL)
		}
		m.log.Debug("provider error", "provider", name, "error", err.Error())
	}
	return callResult{status: st}
}

func mergeInto(m *Merged, src *Info, name string) {
	d := &m.Info
	geo := false
	geo = setStr(&d.Country, src.Country) || geo
	geo = setStr(&d.CountryCode, src.CountryCode) || geo
	geo = setStr(&d.Region, src.Region) || geo
	geo = setStr(&d.City, src.City) || geo
	geo = setStr(&d.PostalCode, src.PostalCode) || geo
	if d.Latitude == nil && d.Longitude == nil && src.Latitude != nil && src.Longitude != nil {
		d.Latitude, d.Longitude = src.Latitude, src.Longitude
		geo = true
	}
	geo = setStr(&d.Timezone, src.Timezone) || geo
	if geo {
		m.GeoSources = append(m.GeoSources, name)
	}

	net := false
	net = setStr(&d.ISP, src.ISP) || net
	net = setStr(&d.Organization, src.Organization) || net
	net = setPtr(&d.ASN, src.ASN) || net
	net = setStr(&d.ASNOrg, src.ASNOrg) || net
	net = setStr(&d.Network, src.Network) || net
	if net {
		m.NetworkSources = append(m.NetworkSources, name)
	}

	sec := false
	sec = setBool(&d.Hosting, src.Hosting) || sec
	sec = setBool(&d.Proxy, src.Proxy) || sec
	sec = setBool(&d.VPN, src.VPN) || sec
	sec = setBool(&d.Tor, src.Tor) || sec
	sec = setBool(&d.Mobile, src.Mobile) || sec
	if sec {
		m.SecuritySources = append(m.SecuritySources, name)
	}
}

func setStr(dst *string, v string) bool {
	if *dst == "" && v != "" {
		*dst = v
		return true
	}
	return false
}

func setPtr[T any](dst **T, v *T) bool {
	if *dst == nil && v != nil {
		*dst = v
		return true
	}
	return false
}

// setBool merges detection flags. A positive detection from any provider
// wins over a negative one, since providers differ in coverage.
func setBool(dst **bool, v *bool) bool {
	if v == nil {
		return false
	}
	if *dst == nil {
		*dst = v
		return true
	}
	if !**dst && *v {
		*dst = v
		return true
	}
	return false
}

// DisabledReason explains why a configured provider is not active.
type DisabledReason struct {
	Name   string
	Reason string
}

func (d DisabledReason) String() string { return fmt.Sprintf("%s: %s", d.Name, d.Reason) }
