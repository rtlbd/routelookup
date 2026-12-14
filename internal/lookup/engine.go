// Package lookup is the single lookup engine shared by the CLI and the REST
// API. It validates and classifies input, resolves hostnames, and gathers DNS,
// IP intelligence, reverse DNS, TLS and HTTP information according to the
// selected modules.
package lookup

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rtlbd/routelookup/internal/cache"
	"github.com/rtlbd/routelookup/internal/config"
	"github.com/rtlbd/routelookup/internal/dns"
	"github.com/rtlbd/routelookup/internal/httpcheck"
	"github.com/rtlbd/routelookup/internal/netsafe"
	"github.com/rtlbd/routelookup/internal/providers"
	"github.com/rtlbd/routelookup/internal/providers/ipapi"
	"github.com/rtlbd/routelookup/internal/providers/ipapiis"
	"github.com/rtlbd/routelookup/internal/providers/ipinfo"
	"github.com/rtlbd/routelookup/internal/tlscheck"
	"github.com/rtlbd/routelookup/internal/version"
)

// Engine performs lookups. It is safe for concurrent use.
type Engine struct {
	cfg       *config.Config
	log       *slog.Logger
	resolver  *dns.Resolver
	providers *providers.Manager
	disabled  []providers.DisabledReason
	tls       *tlscheck.Checker
	http      *httpcheck.Checker
	cache     cache.Cache
	ttl       time.Duration
	negTTL    time.Duration
	defaults  Options
	tlsPort   int
}

// EngineOption customizes engine construction (mainly for tests).
type EngineOption func(*engineSettings)

type engineSettings struct {
	logger    *slog.Logger
	cache     cache.Cache
	resolver  *dns.Resolver
	policy    *netsafe.Policy
	providers []providers.Entry
	tlsRoots  *x509.CertPool
	httpPort  int
	httpsPort int
}

// WithLogger sets the logger.
func WithLogger(l *slog.Logger) EngineOption { return func(s *engineSettings) { s.logger = l } }

// WithCache replaces the cache backend (e.g. Redis).
func WithCache(c cache.Cache) EngineOption { return func(s *engineSettings) { s.cache = c } }

// WithResolver replaces the DNS resolver.
func WithResolver(r *dns.Resolver) EngineOption { return func(s *engineSettings) { s.resolver = r } }

// WithPolicy replaces the SSRF policy. Tests only.
func WithPolicy(p *netsafe.Policy) EngineOption { return func(s *engineSettings) { s.policy = p } }

// WithProviders replaces the provider list.
func WithProviders(e []providers.Entry) EngineOption {
	return func(s *engineSettings) { s.providers = e }
}

// WithTLSRoots sets trusted roots for TLS/HTTP checks. Tests only.
func WithTLSRoots(p *x509.CertPool) EngineOption { return func(s *engineSettings) { s.tlsRoots = p } }

// WithCheckPorts overrides the HTTP/HTTPS ports probed. Tests only.
func WithCheckPorts(httpPort, httpsPort int) EngineOption {
	return func(s *engineSettings) { s.httpPort, s.httpsPort = httpPort, httpsPort }
}

// New builds an Engine from configuration.
func New(cfg *config.Config, opts ...EngineOption) (*Engine, error) {
	if cfg == nil {
		cfg = config.Default()
	}
	s := &engineSettings{}
	for _, o := range opts {
		o(s)
	}
	if s.logger == nil {
		s.logger = slog.New(slog.DiscardHandler)
	}
	e := &Engine{cfg: cfg, log: s.logger, ttl: cfg.Cache.TTL.D(), negTTL: cfg.Cache.NegativeTTL.D()}

	if cfg.Cache.Enabled {
		e.cache = s.cache
		if e.cache == nil {
			e.cache = cache.NewMemory(cfg.Cache.MaxEntries)
		}
	}

	e.resolver = s.resolver
	if e.resolver == nil {
		servers := make([]string, 0, len(cfg.DNS.Servers))
		for _, sv := range cfg.DNS.Servers {
			n, err := config.NormalizeDNSServer(sv)
			if err != nil {
				return nil, err
			}
			servers = append(servers, n)
		}
		e.resolver = dns.New(servers, cfg.DNS.Timeout.D())
	}

	entries := s.providers
	if entries == nil {
		var err error
		entries, e.disabled, err = BuildProviders(cfg, e.log)
		if err != nil {
			return nil, err
		}
	}
	e.providers = providers.NewManager(entries, providers.ManagerOptions{
		Strategy:    providers.Strategy(cfg.Providers.Strategy),
		Cache:       e.cache,
		TTL:         e.ttl,
		NegativeTTL: e.negTTL,
		Logger:      e.log,
	})

	policy := s.policy
	if policy == nil {
		policy = netsafe.DefaultPolicy()
	}
	dialer := &netsafe.Dialer{Policy: policy, Resolve: e.resolver.LookupAddrs, Timeout: cfg.SSL.Timeout.D()}
	e.tls = &tlscheck.Checker{Dialer: dialer, Timeout: cfg.SSL.Timeout.D(), Roots: s.tlsRoots}
	e.http = &httpcheck.Checker{
		Dialer:       &netsafe.Dialer{Policy: policy, Resolve: e.resolver.LookupAddrs, Timeout: cfg.HTTP.Timeout.D()},
		Timeout:      cfg.HTTP.Timeout.D(),
		MaxRedirects: cfg.HTTP.MaxRedirects,
		UserAgent:    version.UserAgent(),
		RootCAs:      s.tlsRoots,
		HTTPPort:     s.httpPort,
		HTTPSPort:    s.httpsPort,
	}
	e.tlsPort = 443
	if s.httpsPort != 0 {
		e.tlsPort = s.httpsPort
	}
	e.defaults = Options{
		DNS: cfg.Lookup.DNS, Geo: cfg.Lookup.Geo, ASN: cfg.Lookup.ASN,
		ReverseDNS: cfg.Lookup.ReverseDNS, SSL: cfg.Lookup.SSL, HTTP: cfg.Lookup.HTTP,
	}
	return e, nil
}

// BuildProviders constructs the enabled providers in configured order and
// reports the ones that are configured but cannot be used.
func BuildProviders(cfg *config.Config, log *slog.Logger) ([]providers.Entry, []providers.DisabledReason, error) {
	client := providers.NewClient(cfg.Providers.MaxRetries)
	client.UserAgent = version.UserAgent()
	var entries []providers.Entry
	var disabled []providers.DisabledReason
	seen := map[string]bool{}
	for _, name := range cfg.Providers.Order {
		if seen[name] {
			continue
		}
		seen[name] = true
		var (
			pc  config.Provider
			p   providers.Provider
			err error
		)
		switch name {
		case ipapi.Name:
			pc = cfg.Providers.IPAPI
			if pc.Enabled {
				p, err = newOrNil(ipapi.New(client, ipapi.Options{APIKey: pc.APIKey.Value(), BaseURL: pc.BaseURL, Timeout: pc.Timeout.D(), CommercialUse: cfg.Providers.CommercialUse}))
			}
		case ipapiis.Name:
			pc = cfg.Providers.IPAPIIS
			if pc.Enabled {
				p = ipapiis.New(client, ipapiis.Options{APIKey: pc.APIKey.Value(), BaseURL: pc.BaseURL, Timeout: pc.Timeout.D()})
			}
		case ipinfo.Name:
			pc = cfg.Providers.IPInfo
			if pc.Enabled {
				p, err = newOrNil(ipinfo.New(client, ipinfo.Options{Token: pc.APIKey.Value(), BaseURL: pc.BaseURL, Timeout: pc.Timeout.D()}))
			}
		default:
			return nil, nil, fmt.Errorf("unknown provider %q", name)
		}
		if !pc.Enabled {
			disabled = append(disabled, providers.DisabledReason{Name: name, Reason: "disabled by configuration"})
			continue
		}
		if err != nil {
			disabled = append(disabled, providers.DisabledReason{Name: name, Reason: err.Error()})
			log.Warn("provider not enabled", "provider", name, "reason", err.Error())
			continue
		}
		n, per, err := config.ParseRate(pc.RateLimit)
		if err != nil {
			return nil, nil, err
		}
		entries = append(entries, providers.Entry{Provider: p, Limiter: providers.NewLimiter(n, per)})
	}
	return entries, disabled, nil
}

func newOrNil[T providers.Provider](p T, err error) (providers.Provider, error) {
	if err != nil {
		return nil, err
	}
	return p, nil
}

// DefaultOptions returns the configured module defaults.
func (e *Engine) DefaultOptions() Options { return e.defaults }

// Providers returns the names of enabled providers.
func (e *Engine) Providers() []string { return e.providers.Names() }

// DisabledProviders lists configured providers that are not active.
func (e *Engine) DisabledProviders() []providers.DisabledReason { return e.disabled }

// Cache returns the engine cache (nil if disabled).
func (e *Engine) Cache() cache.Cache { return e.cache }

// Resolver returns the DNS resolver.
func (e *Engine) Resolver() *dns.Resolver { return e.resolver }

// run tracks per-lookup state.
type run struct {
	opts     Options
	hits     atomic.Int32
	misses   atomic.Int32
	mu       sync.Mutex
	warnings []string
}

func (r *run) warn(format string, args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.warnings = append(r.warnings, fmt.Sprintf(format, args...))
}

// Lookup performs a lookup of input. A nil opts uses the configured
// defaults. On failure both a populated Result (Success=false) and an
// error are returned.
func (e *Engine) Lookup(ctx context.Context, input string, opts *Options) (*Result, error) {
	start := time.Now()
	t, err := Detect(input)
	if err != nil {
		le := &Error{Code: CodeInvalidTarget, Err: err}
		return e.fail(input, "", start, le), le
	}
	return e.LookupTarget(ctx, t, opts)
}

// LookupTarget performs a lookup of an already-detected target.
func (e *Engine) LookupTarget(ctx context.Context, t Target, opts *Options) (*Result, error) {
	start := time.Now()
	o := e.defaults
	if opts != nil {
		o = *opts
	}
	ctx, cancel := context.WithTimeout(ctx, e.cfg.Lookup.Timeout.D())
	defer cancel()

	r := &run{opts: o}
	res := &Result{Query: t.Input, Type: t.Type}
	data := &Data{Target: t.Value, IPAddresses: []IPAddress{}, Geo: []Geo{}, ISP: []ISP{}, ASN: []ASN{}, Security: []Security{}, ReverseDNS: []ReverseDNS{}}
	var statuses []providers.Status

	if t.Type.IsIP() {
		statuses = e.enrichIPs(ctx, r, data, []netip.Addr{t.IP})
	} else {
		data.Hostname, data.Domain = t.Value, t.Domain
		addrs, err := e.resolveHost(ctx, r, data, t.Value)
		if err != nil {
			le := classify(ctx, err)
			return e.fail(t.Input, t.Type, start, le), le
		}
		if len(addrs) > e.cfg.Lookup.MaxIPs {
			r.warn("%d addresses resolved; enriching only the first %d (lookup.max_ips)", len(addrs), e.cfg.Lookup.MaxIPs)
			addrs = addrs[:e.cfg.Lookup.MaxIPs]
		}
		if len(addrs) == 0 {
			r.warn("%s has no A or AAAA records", t.Value)
		}
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			statuses = e.enrichIPs(ctx, r, data, addrs)
		}()
		if o.SSL {
			wg.Add(1)
			go func() {
				defer wg.Done()
				data.SSL = e.checkTLS(ctx, r, t.Value, addrs)
			}()
		}
		if o.HTTP {
			wg.Add(1)
			go func() {
				defer wg.Done()
				r.opts.progress("probing HTTP/HTTPS")
				info, err := e.http.Check(ctx, t.Value)
				if err != nil {
					r.warn("http: %v", err)
				}
				data.HTTP = info
			}()
		}
		wg.Wait()
	}

	if err := ctx.Err(); err != nil && !errors.Is(err, context.Canceled) {
		r.warn("lookup timed out after %s; results may be incomplete", e.cfg.Lookup.Timeout.D())
	} else if errors.Is(err, context.Canceled) {
		le := &Error{Code: CodeCanceled, Err: err}
		return e.fail(t.Input, t.Type, start, le), le
	}

	res.Success = true
	res.Data = data
	if statuses == nil {
		statuses = []providers.Status{}
	}
	res.Meta = Meta{
		Providers:  statuses,
		Cached:     r.hits.Load() > 0 && r.misses.Load() == 0,
		DurationMS: time.Since(start).Milliseconds(),
		Timestamp:  time.Now().UTC().Format(time.RFC3339),
		Options:    &o,
		Warnings:   r.warnings,
	}
	return res, nil
}

func classify(ctx context.Context, err error) *Error {
	switch {
	case errors.Is(err, dns.ErrNXDomain):
		return &Error{Code: CodeNXDomain, Err: err}
	case errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded):
		return &Error{Code: CodeTimeout, Err: err}
	case errors.Is(err, context.Canceled):
		return &Error{Code: CodeCanceled, Err: err}
	case errors.Is(err, dns.ErrNoServer):
		return &Error{Code: CodeDNSUnavailable, Err: err}
	}
	return &Error{Code: CodeInternal, Err: err}
}

func (e *Engine) fail(query string, typ TargetType, start time.Time, le *Error) *Result {
	return &Result{
		Success: false,
		Query:   query,
		Type:    typ,
		Error:   &ErrorInfo{Code: le.Code, Message: le.Err.Error()},
		Meta: Meta{
			Providers:  []providers.Status{},
			DurationMS: time.Since(start).Milliseconds(),
			Timestamp:  time.Now().UTC().Format(time.RFC3339),
		},
	}
}

func (e *Engine) cacheGet(ctx context.Context, r *run, key string, dst any) bool {
	if e.cache == nil {
		return false
	}
	if r.opts.NoCache {
		r.misses.Add(1)
		return false
	}
	if cache.GetJSON(ctx, e.cache, key, dst) {
		r.hits.Add(1)
		return true
	}
	r.misses.Add(1)
	return false
}

func (e *Engine) cacheSet(ctx context.Context, key string, v any, ttl time.Duration) {
	cache.SetJSON(ctx, e.cache, key, v, ttl)
}

type cachedDNS struct {
	Records *dns.Records `json:"records,omitempty"`
	NX      string       `json:"nx,omitempty"`
}

// resolveHost collects DNS records (or just addresses when the DNS module is
// off) and returns the resolved addresses.
func (e *Engine) resolveHost(ctx context.Context, r *run, data *Data, host string) ([]netip.Addr, error) {
	r.opts.progress("resolving DNS records")
	key := "dns:" + host
	var c cachedDNS
	if e.cacheGet(ctx, r, key, &c) {
		if c.NX != "" {
			return nil, fmt.Errorf("%s: %w", host, dns.ErrNXDomain)
		}
		if r.opts.DNS {
			data.DNS = c.Records
		}
		return e.collectAddrs(data, c.Records), nil
	}
	recs, err := e.resolver.LookupRecords(ctx, host)
	if err != nil {
		if errors.Is(err, dns.ErrNXDomain) {
			e.cacheSet(ctx, key, cachedDNS{NX: err.Error()}, e.negTTL)
		}
		return nil, err
	}
	if len(recs.Errors) == 0 {
		e.cacheSet(ctx, key, cachedDNS{Records: recs}, e.ttl)
	} else {
		// Partial answers are cached briefly only.
		e.cacheSet(ctx, key, cachedDNS{Records: recs}, e.negTTL)
	}
	if r.opts.DNS {
		data.DNS = recs
	}
	return e.collectAddrs(data, recs), nil
}

func (e *Engine) collectAddrs(data *Data, recs *dns.Records) []netip.Addr {
	addrs := recs.Addrs()
	sort.SliceStable(addrs, func(i, j int) bool { return addrs[i].Is4() && !addrs[j].Is4() })
	return addrs
}

// enrichIPs gathers provider data and reverse DNS for each address using a
// bounded worker pool. Results keep the input order.
func (e *Engine) enrichIPs(ctx context.Context, r *run, data *Data, addrs []netip.Addr) []providers.Status {
	type ipResult struct {
		addr     IPAddress
		merged   *providers.Merged
		statuses []providers.Status
		rdns     *ReverseDNS
	}
	results := make([]ipResult, len(addrs))
	wantProviders := (r.opts.Geo || r.opts.ASN) && e.providers.Len() > 0
	if (r.opts.Geo || r.opts.ASN) && e.providers.Len() == 0 {
		r.warn("geo/ASN requested but no IP intelligence provider is enabled")
	}
	if len(addrs) > 0 && (wantProviders || r.opts.ReverseDNS) {
		r.opts.progress(fmt.Sprintf("collecting IP intelligence for %d address(es)", len(addrs)))
	}

	sem := make(chan struct{}, e.cfg.Lookup.Concurrency)
	var wg sync.WaitGroup
	for i, ip := range addrs {
		wg.Add(1)
		go func(i int, ip netip.Addr) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				results[i].addr = newIPAddress(ip, scopeOf(ip))
				return
			}
			defer func() { <-sem }()

			scope := scopeOf(ip)
			res := ipResult{addr: newIPAddress(ip, scope)}
			var inner sync.WaitGroup
			if wantProviders && scope == "public" {
				inner.Add(1)
				go func() {
					defer inner.Done()
					m, st := e.providers.Lookup(ctx, ip)
					res.merged, res.statuses = &m, st
				}()
			}
			if r.opts.ReverseDNS {
				inner.Add(1)
				go func() {
					defer inner.Done()
					res.rdns = e.reverse(ctx, r, ip)
				}()
			}
			inner.Wait()
			results[i] = res
		}(i, ip)
	}
	wg.Wait()

	var statuses []providers.Status
	skippedPrivate := 0
	for _, res := range results {
		data.IPAddresses = append(data.IPAddresses, res.addr)
		if res.rdns != nil {
			data.ReverseDNS = append(data.ReverseDNS, *res.rdns)
		}
		if !res.addr.Public {
			if wantProviders {
				skippedPrivate++
			}
			continue
		}
		statuses = append(statuses, res.statuses...)
		if res.merged == nil {
			continue
		}
		in := res.merged.Info
		ip := res.addr.IP
		if r.opts.Geo {
			data.Geo = append(data.Geo, Geo{
				IP: ip, Country: strPtr(in.Country), CountryCode: strPtr(in.CountryCode), Region: strPtr(in.Region),
				City: strPtr(in.City), PostalCode: strPtr(in.PostalCode), Latitude: in.Latitude, Longitude: in.Longitude,
				Timezone: strPtr(in.Timezone), Sources: nonNil(res.merged.GeoSources),
			})
		}
		data.Security = append(data.Security, Security{
			IP: ip, Hosting: in.Hosting, Proxy: in.Proxy, VPN: in.VPN, Tor: in.Tor, Mobile: in.Mobile,
			Sources: nonNil(res.merged.SecuritySources),
		})
		if r.opts.ASN {
			data.ISP = append(data.ISP, ISP{IP: ip, ISP: strPtr(in.ISP), Organization: strPtr(in.Organization), Sources: nonNil(res.merged.NetworkSources)})
			data.ASN = append(data.ASN, ASN{IP: ip, ASN: in.ASN, Name: strPtr(in.ASNOrg), Network: strPtr(in.Network), Sources: nonNil(res.merged.NetworkSources)})
		}
	}
	if skippedPrivate > 0 {
		r.warn("%d non-public address(es) were not sent to IP intelligence providers", skippedPrivate)
	}
	return statuses
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func scopeOf(ip netip.Addr) string {
	if reason := netsafe.Classify(ip); reason != netsafe.ReasonPublic {
		return string(reason)
	}
	return "public"
}

func (e *Engine) reverse(ctx context.Context, r *run, ip netip.Addr) *ReverseDNS {
	out := &ReverseDNS{IP: ip.String(), Names: []string{}}
	key := "rdns:" + ip.String()
	if e.cacheGet(ctx, r, key, &out.Names) {
		return out
	}
	names, err := e.resolver.Reverse(ctx, ip)
	if err != nil {
		out.Error = err.Error()
		return out
	}
	out.Names = names
	e.cacheSet(ctx, key, names, e.ttl)
	return out
}

func (e *Engine) checkTLS(ctx context.Context, r *run, host string, addrs []netip.Addr) *tlscheck.Info {
	r.opts.progress("inspecting TLS certificate")
	key := "ssl:" + host
	var info tlscheck.Info
	if e.cacheGet(ctx, r, key, &info) {
		return &info
	}
	// Only addresses permitted by the SSRF policy are dialled; the dialer
	// re-checks each one.
	var safe []netip.Addr
	for _, a := range addrs {
		if e.tls.Dialer.Policy.CheckAddr(a) == nil {
			safe = append(safe, a)
		}
	}
	if len(safe) == 0 {
		if len(addrs) > 0 {
			r.warn("ssl: skipped, no address permitted by SSRF policy")
		}
		return nil
	}
	res, err := e.tls.CheckPort(ctx, host, safe, e.tlsPort)
	if err != nil {
		r.warn("ssl: %v", err)
		return nil
	}
	ttl := e.ttl
	if rem := time.Until(res.ValidUntil); rem < ttl {
		ttl = rem
	}
	e.cacheSet(ctx, key, res, ttl)
	return res
}

// Batch looks up inputs with bounded concurrency, preserving order.
func (e *Engine) Batch(ctx context.Context, inputs []string, opts *Options, concurrency int) []*Result {
	if concurrency < 1 {
		concurrency = e.cfg.Lookup.Concurrency
	}
	out := make([]*Result, len(inputs))
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	for i, in := range inputs {
		wg.Add(1)
		go func(i int, in string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				out[i] = e.fail(in, "", time.Now(), &Error{Code: CodeCanceled, Err: ctx.Err()})
				return
			}
			defer func() { <-sem }()
			var o *Options
			if opts != nil {
				cp := *opts
				cp.Progress = nil
				o = &cp
			}
			out[i], _ = e.Lookup(ctx, in, o)
		}(i, in)
	}
	wg.Wait()
	return out
}

var (
	defaultOnce   sync.Once
	defaultEngine *Engine
	defaultErr    error
)

// Lookup performs a lookup with an engine built from environment
// configuration (see config.Load). It is a convenience for library users:
//
//	result, err := lookup.Lookup(ctx, "sg.google.com")
func Lookup(ctx context.Context, target string) (*Result, error) {
	defaultOnce.Do(func() {
		cfg, err := config.Load("")
		if err != nil {
			defaultErr = err
			return
		}
		defaultEngine, defaultErr = New(cfg)
	})
	if defaultErr != nil {
		return nil, defaultErr
	}
	return defaultEngine.Lookup(ctx, target, nil)
}
