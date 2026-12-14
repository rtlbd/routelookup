// Package dns collects DNS records using miekg/dns against configured
// recursive resolvers, falling back to the system net.Resolver for the record
// types it supports when no configured server is reachable.
package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	mdns "github.com/miekg/dns"
	"golang.org/x/net/publicsuffix"
)

// Errors returned by the resolver.
var (
	ErrNXDomain = errors.New("domain does not exist (NXDOMAIN)")
	ErrNoServer = errors.New("no DNS server reachable")
)

// MX is a mail exchanger record.
type MX struct {
	Host       string `json:"host"`
	Preference uint16 `json:"preference"`
}

// SOA is a start-of-authority record.
type SOA struct {
	Zone    string `json:"zone"`
	MName   string `json:"mname"`
	RName   string `json:"rname"`
	Serial  uint32 `json:"serial"`
	Refresh uint32 `json:"refresh"`
	Retry   uint32 `json:"retry"`
	Expire  uint32 `json:"expire"`
	MinTTL  uint32 `json:"minimum_ttl"`
}

// CAA is a certification authority authorization record. Name is the owner
// name where the record was found (CAA applies to subdomains, RFC 8659).
type CAA struct {
	Name  string `json:"name"`
	Flag  uint8  `json:"flag"`
	Tag   string `json:"tag"`
	Value string `json:"value"`
}

// Records holds the DNS records found for a name. Slices are never nil so
// JSON output always contains arrays.
type Records struct {
	A      []string          `json:"A"`
	AAAA   []string          `json:"AAAA"`
	CNAME  []string          `json:"CNAME"`
	MX     []MX              `json:"MX"`
	NS     []string          `json:"NS"`
	TXT    []string          `json:"TXT"`
	SOA    []SOA             `json:"SOA"`
	CAA    []CAA             `json:"CAA"`
	Errors map[string]string `json:"errors,omitempty"`
}

// NewRecords returns an empty, JSON-friendly Records value.
func NewRecords() *Records {
	return &Records{A: []string{}, AAAA: []string{}, CNAME: []string{}, MX: []MX{}, NS: []string{}, TXT: []string{}, SOA: []SOA{}, CAA: []CAA{}}
}

// Addrs returns the parsed A and AAAA addresses (IPv4 first).
func (r *Records) Addrs() []netip.Addr {
	var out []netip.Addr
	for _, s := range append(append([]string{}, r.A...), r.AAAA...) {
		if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, a)
		}
	}
	return out
}

// Resolver performs DNS queries.
type Resolver struct {
	servers  []string
	timeout  time.Duration
	fallback *net.Resolver
}

// New creates a Resolver. If servers is empty, the system resolv.conf is
// used, and if that fails, public resolvers (Cloudflare, Google).
func New(servers []string, timeout time.Duration) *Resolver {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	if len(servers) == 0 {
		servers = SystemServers()
	}
	return &Resolver{servers: servers, timeout: timeout, fallback: net.DefaultResolver}
}

// WithoutFallback disables the net.Resolver fallback (tests).
func (r *Resolver) WithoutFallback() *Resolver { r.fallback = nil; return r }

// Servers returns the configured servers.
func (r *Resolver) Servers() []string { return append([]string(nil), r.servers...) }

// SystemServers reads /etc/resolv.conf.
func SystemServers() []string {
	cfg, err := mdns.ClientConfigFromFile("/etc/resolv.conf")
	if err != nil || len(cfg.Servers) == 0 {
		return []string{"1.1.1.1:53", "8.8.8.8:53"}
	}
	out := make([]string, 0, len(cfg.Servers))
	for _, s := range cfg.Servers {
		out = append(out, net.JoinHostPort(s, cfg.Port))
	}
	return out
}

// Query sends a single query, trying each server in order and retrying over
// TCP when a UDP answer is truncated.
func (r *Resolver) Query(ctx context.Context, name string, qtype uint16) (*mdns.Msg, error) {
	m := new(mdns.Msg)
	m.SetQuestion(mdns.Fqdn(name), qtype)
	m.RecursionDesired = true
	m.SetEdns0(4096, false)

	var lastErr error
	var lastResp *mdns.Msg
	for _, server := range r.servers {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		resp, err := r.exchange(ctx, m, server, "udp")
		if err == nil && resp.Truncated {
			resp, err = r.exchange(ctx, m, server, "tcp")
		}
		if err != nil {
			lastErr = err
			continue
		}
		switch resp.Rcode {
		case mdns.RcodeSuccess, mdns.RcodeNameError:
			return resp, nil
		default:
			lastResp = resp
			lastErr = fmt.Errorf("server %s answered %s", server, mdns.RcodeToString[resp.Rcode])
		}
	}
	if lastResp != nil {
		return lastResp, nil
	}
	if r.fallback != nil {
		if resp, err := r.systemQuery(ctx, name, qtype); err == nil {
			return resp, nil
		}
	}
	if lastErr == nil {
		lastErr = ErrNoServer
	}
	return nil, fmt.Errorf("%w: %v", ErrNoServer, lastErr)
}

func (r *Resolver) exchange(ctx context.Context, m *mdns.Msg, server, network string) (*mdns.Msg, error) {
	c := &mdns.Client{Net: network, Timeout: r.timeout}
	qctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	resp, _, err := c.ExchangeContext(qctx, m, server)
	return resp, err
}

// systemQuery answers a query using the Go/system resolver. TTLs are unknown
// and reported as 0.
func (r *Resolver) systemQuery(ctx context.Context, name string, qtype uint16) (*mdns.Msg, error) {
	fq := mdns.Fqdn(name)
	resp := new(mdns.Msg)
	resp.SetQuestion(fq, qtype)
	hdr := func(t uint16) mdns.RR_Header { return mdns.RR_Header{Name: fq, Rrtype: t, Class: mdns.ClassINET} }
	var err error
	switch qtype {
	case mdns.TypeA, mdns.TypeAAAA:
		network := "ip4"
		if qtype == mdns.TypeAAAA {
			network = "ip6"
		}
		var ips []netip.Addr
		ips, err = r.fallback.LookupNetIP(ctx, network, name)
		for _, ip := range ips {
			if qtype == mdns.TypeA {
				resp.Answer = append(resp.Answer, &mdns.A{Hdr: hdr(qtype), A: ip.AsSlice()})
			} else {
				resp.Answer = append(resp.Answer, &mdns.AAAA{Hdr: hdr(qtype), AAAA: ip.AsSlice()})
			}
		}
	case mdns.TypeCNAME:
		var c string
		c, err = r.fallback.LookupCNAME(ctx, name)
		if err == nil && !strings.EqualFold(mdns.Fqdn(c), fq) {
			resp.Answer = append(resp.Answer, &mdns.CNAME{Hdr: hdr(qtype), Target: mdns.Fqdn(c)})
		}
	case mdns.TypeMX:
		var mx []*net.MX
		mx, err = r.fallback.LookupMX(ctx, name)
		for _, x := range mx {
			resp.Answer = append(resp.Answer, &mdns.MX{Hdr: hdr(qtype), Mx: x.Host, Preference: x.Pref})
		}
	case mdns.TypeNS:
		var ns []*net.NS
		ns, err = r.fallback.LookupNS(ctx, name)
		for _, x := range ns {
			resp.Answer = append(resp.Answer, &mdns.NS{Hdr: hdr(qtype), Ns: x.Host})
		}
	case mdns.TypeTXT:
		var txt []string
		txt, err = r.fallback.LookupTXT(ctx, name)
		for _, x := range txt {
			resp.Answer = append(resp.Answer, &mdns.TXT{Hdr: hdr(qtype), Txt: []string{x}})
		}
	case mdns.TypePTR:
		var names []string
		names, err = r.fallback.LookupAddr(ctx, strings.TrimSuffix(ptrToIP(name), "."))
		for _, x := range names {
			resp.Answer = append(resp.Answer, &mdns.PTR{Hdr: hdr(qtype), Ptr: mdns.Fqdn(x)})
		}
	default:
		return nil, fmt.Errorf("system resolver cannot query %s", mdns.TypeToString[qtype])
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		resp.Rcode = mdns.RcodeNameError
		return resp, nil
	}
	if err != nil {
		return nil, err
	}
	return resp, nil
}

func ptrToIP(name string) string {
	ip, err := ReverseNameToAddr(name)
	if err != nil {
		return name
	}
	return ip.String()
}

// ReverseNameToAddr converts an in-addr.arpa / ip6.arpa name back to an IP.
func ReverseNameToAddr(name string) (netip.Addr, error) {
	n := strings.TrimSuffix(strings.ToLower(name), ".")
	switch {
	case strings.HasSuffix(n, ".in-addr.arpa"):
		parts := strings.Split(strings.TrimSuffix(n, ".in-addr.arpa"), ".")
		if len(parts) != 4 {
			return netip.Addr{}, fmt.Errorf("bad reverse name %q", name)
		}
		for i, j := 0, len(parts)-1; i < j; i, j = i+1, j-1 {
			parts[i], parts[j] = parts[j], parts[i]
		}
		return netip.ParseAddr(strings.Join(parts, "."))
	case strings.HasSuffix(n, ".ip6.arpa"):
		nibbles := strings.Split(strings.TrimSuffix(n, ".ip6.arpa"), ".")
		if len(nibbles) != 32 {
			return netip.Addr{}, fmt.Errorf("bad reverse name %q", name)
		}
		var sb strings.Builder
		for i := len(nibbles) - 1; i >= 0; i-- {
			sb.WriteString(nibbles[i])
			if i%4 == 0 && i != 0 {
				sb.WriteByte(':')
			}
		}
		return netip.ParseAddr(sb.String())
	}
	return netip.Addr{}, fmt.Errorf("not a reverse name: %q", name)
}

func clean(name string) string { return strings.TrimSuffix(strings.ToLower(name), ".") }

// LookupRecords queries A, AAAA, CNAME, MX, NS, TXT, SOA and CAA in parallel.
// It returns ErrNXDomain if the name does not exist. Per-type failures are
// reported in Records.Errors rather than failing the whole lookup.
func (r *Resolver) LookupRecords(ctx context.Context, host string) (*Records, error) {
	host = clean(host)
	types := []uint16{mdns.TypeA, mdns.TypeAAAA, mdns.TypeCNAME, mdns.TypeMX, mdns.TypeNS, mdns.TypeTXT, mdns.TypeSOA, mdns.TypeCAA}
	resps := make([]*mdns.Msg, len(types))
	errs := make([]error, len(types))
	var wg sync.WaitGroup
	for i, t := range types {
		wg.Add(1)
		go func(i int, t uint16) {
			defer wg.Done()
			resps[i], errs[i] = r.Query(ctx, host, t)
		}(i, t)
	}
	wg.Wait()

	recs := NewRecords()
	addErr := func(t uint16, err error) {
		if recs.Errors == nil {
			recs.Errors = map[string]string{}
		}
		recs.Errors[mdns.TypeToString[t]] = err.Error()
	}
	cnames := map[string]struct{}{}
	allFailed := true
	nx := false
	for i, t := range types {
		if errs[i] != nil {
			addErr(t, errs[i])
			continue
		}
		allFailed = false
		resp := resps[i]
		if resp.Rcode == mdns.RcodeNameError && (t == mdns.TypeA || t == mdns.TypeAAAA) && !hasType(resp.Answer, mdns.TypeCNAME) {
			nx = true
		}
		if resp.Rcode != mdns.RcodeSuccess && resp.Rcode != mdns.RcodeNameError {
			addErr(t, fmt.Errorf("%s", mdns.RcodeToString[resp.Rcode]))
			continue
		}
		for _, rr := range resp.Answer {
			switch v := rr.(type) {
			case *mdns.CNAME:
				cnames[clean(v.Target)] = struct{}{}
			case *mdns.A:
				if t == mdns.TypeA {
					recs.A = appendUnique(recs.A, v.A.String())
				}
			case *mdns.AAAA:
				if t == mdns.TypeAAAA {
					recs.AAAA = appendUnique(recs.AAAA, v.AAAA.String())
				}
			case *mdns.MX:
				if t == mdns.TypeMX {
					recs.MX = append(recs.MX, MX{Host: clean(v.Mx), Preference: v.Preference})
				}
			case *mdns.NS:
				if t == mdns.TypeNS {
					recs.NS = appendUnique(recs.NS, clean(v.Ns))
				}
			case *mdns.TXT:
				if t == mdns.TypeTXT {
					recs.TXT = append(recs.TXT, strings.Join(v.Txt, ""))
				}
			case *mdns.SOA:
				if t == mdns.TypeSOA {
					recs.SOA = append(recs.SOA, soaFrom(v))
				}
			case *mdns.CAA:
				if t == mdns.TypeCAA {
					recs.CAA = append(recs.CAA, CAA{Name: clean(v.Hdr.Name), Flag: v.Flag, Tag: v.Tag, Value: v.Value})
				}
			}
		}
		// For a name below the zone apex the SOA answer is empty but the
		// authority section names the enclosing zone; report it as such.
		if t == mdns.TypeSOA && len(recs.SOA) == 0 {
			for _, rr := range resp.Ns {
				if v, ok := rr.(*mdns.SOA); ok {
					recs.SOA = append(recs.SOA, soaFrom(v))
				}
			}
		}
	}
	if allFailed {
		return nil, fmt.Errorf("%w for %s", ErrNoServer, host)
	}
	if nx && len(recs.A) == 0 && len(recs.AAAA) == 0 && len(recs.MX) == 0 && len(recs.NS) == 0 && len(recs.TXT) == 0 {
		return nil, fmt.Errorf("%s: %w", host, ErrNXDomain)
	}
	for c := range cnames {
		recs.CNAME = append(recs.CNAME, c)
	}
	sort.Strings(recs.CNAME)
	sort.Slice(recs.MX, func(i, j int) bool {
		if recs.MX[i].Preference != recs.MX[j].Preference {
			return recs.MX[i].Preference < recs.MX[j].Preference
		}
		return recs.MX[i].Host < recs.MX[j].Host
	})
	sort.Strings(recs.NS)
	sort.Strings(recs.TXT)

	// CAA is inherited from the closest ancestor that has records (RFC 8659).
	if len(recs.CAA) == 0 && errs[7] == nil {
		recs.CAA = r.climbCAA(ctx, host)
	}
	return recs, nil
}

func (r *Resolver) climbCAA(ctx context.Context, host string) []CAA {
	out := []CAA{}
	apex, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil || apex == host {
		return out
	}
	name := host
	for name != apex {
		i := strings.IndexByte(name, '.')
		if i < 0 {
			break
		}
		name = name[i+1:]
		resp, err := r.Query(ctx, name, mdns.TypeCAA)
		if err != nil || resp.Rcode != mdns.RcodeSuccess {
			continue
		}
		for _, rr := range resp.Answer {
			if v, ok := rr.(*mdns.CAA); ok {
				out = append(out, CAA{Name: clean(v.Hdr.Name), Flag: v.Flag, Tag: v.Tag, Value: v.Value})
			}
		}
		if len(out) > 0 {
			break
		}
	}
	return out
}

// LookupAddrs resolves A and AAAA records only (used for connection safety
// checks, where the whole record set is not needed).
func (r *Resolver) LookupAddrs(ctx context.Context, host string) ([]netip.Addr, error) {
	host = clean(host)
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		out  []netip.Addr
		errs []error
	)
	for _, t := range []uint16{mdns.TypeA, mdns.TypeAAAA} {
		wg.Add(1)
		go func(t uint16) {
			defer wg.Done()
			resp, err := r.Query(ctx, host, t)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errs = append(errs, err)
				return
			}
			for _, rr := range resp.Answer {
				switch v := rr.(type) {
				case *mdns.A:
					if a, ok := netip.AddrFromSlice(v.A); ok {
						out = append(out, a.Unmap())
					}
				case *mdns.AAAA:
					if a, ok := netip.AddrFromSlice(v.AAAA); ok {
						out = append(out, a)
					}
				}
			}
		}(t)
	}
	wg.Wait()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Is4() != out[j].Is4() {
			return out[i].Is4()
		}
		return out[i].Less(out[j])
	})
	if len(out) == 0 {
		if len(errs) > 0 {
			return nil, errors.Join(errs...)
		}
		return nil, fmt.Errorf("no A/AAAA records for %s", host)
	}
	return out, nil
}

// Reverse returns PTR names for ip. An empty slice (not an error) means the
// address has no PTR record.
func (r *Resolver) Reverse(ctx context.Context, ip netip.Addr) ([]string, error) {
	arpa, err := mdns.ReverseAddr(ip.Unmap().String())
	if err != nil {
		return nil, err
	}
	resp, err := r.Query(ctx, arpa, mdns.TypePTR)
	if err != nil {
		return nil, err
	}
	names := []string{}
	if resp.Rcode != mdns.RcodeSuccess && resp.Rcode != mdns.RcodeNameError {
		return nil, fmt.Errorf("PTR query failed: %s", mdns.RcodeToString[resp.Rcode])
	}
	for _, rr := range resp.Answer {
		if v, ok := rr.(*mdns.PTR); ok {
			names = appendUnique(names, clean(v.Ptr))
		}
	}
	sort.Strings(names)
	return names, nil
}

func soaFrom(v *mdns.SOA) SOA {
	return SOA{Zone: clean(v.Hdr.Name), MName: clean(v.Ns), RName: clean(v.Mbox), Serial: v.Serial, Refresh: v.Refresh, Retry: v.Retry, Expire: v.Expire, MinTTL: v.Minttl}
}

func hasType(rrs []mdns.RR, t uint16) bool {
	for _, rr := range rrs {
		if rr.Header().Rrtype == t {
			return true
		}
	}
	return false
}

func appendUnique(s []string, v string) []string {
	for _, x := range s {
		if x == v {
			return s
		}
	}
	return append(s, v)
}
