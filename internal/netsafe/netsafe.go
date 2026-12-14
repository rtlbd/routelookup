// Package netsafe implements the SSRF protection used by every outbound
// connection RouteLookup makes to user-supplied targets (TLS and HTTP checks).
//
// The model is simple: a target hostname is resolved once, every resolved
// address is validated against the policy, and the connection is made to a
// validated IP literal. The hostname is never re-resolved by the TCP stack,
// which closes the DNS-rebinding window. A net.Dialer Control hook re-checks
// the final socket address as defence in depth.
package netsafe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// ErrBlocked is returned (wrapped) whenever a destination is refused.
var ErrBlocked = errors.New("destination blocked by SSRF policy")

// Reason describes why an address is not publicly routable.
type Reason string

const (
	ReasonPublic        Reason = ""
	ReasonInvalid       Reason = "invalid address"
	ReasonUnspecified   Reason = "unspecified address"
	ReasonLoopback      Reason = "loopback address"
	ReasonPrivate       Reason = "private address"
	ReasonLinkLocal     Reason = "link-local address"
	ReasonMulticast     Reason = "multicast address"
	ReasonMetadata      Reason = "cloud metadata address"
	ReasonSharedAddress Reason = "shared address space (CGNAT)"
	ReasonReserved      Reason = "reserved or special-purpose address"
	ReasonDocumentation Reason = "documentation address"
)

// metadataAddrs are well-known cloud instance-metadata endpoints. Most are
// already covered by the ranges below; they are listed explicitly so the
// reason reported is precise and so the intent is obvious in review.
var metadataAddrs = map[netip.Addr]struct{}{
	netip.MustParseAddr("169.254.169.254"): {}, // AWS, GCP, Azure, OpenStack, DO
	netip.MustParseAddr("169.254.170.2"):   {}, // AWS ECS task metadata
	netip.MustParseAddr("169.254.169.123"): {}, // AWS time sync
	netip.MustParseAddr("100.100.100.200"): {}, // Alibaba Cloud
	netip.MustParseAddr("192.0.0.192"):     {}, // Oracle Cloud (legacy)
	netip.MustParseAddr("fd00:ec2::254"):   {}, // AWS IMDS over IPv6
	netip.MustParseAddr("fd00:ec2::23"):    {}, // AWS DNS over IPv6
}

type blockRange struct {
	prefix netip.Prefix
	reason Reason
}

func mp(s string, r Reason) blockRange { return blockRange{netip.MustParsePrefix(s), r} }

var blockedRanges = []blockRange{
	// IPv4
	mp("0.0.0.0/8", ReasonUnspecified),
	mp("10.0.0.0/8", ReasonPrivate),
	mp("100.64.0.0/10", ReasonSharedAddress),
	mp("127.0.0.0/8", ReasonLoopback),
	mp("169.254.0.0/16", ReasonLinkLocal),
	mp("172.16.0.0/12", ReasonPrivate),
	mp("192.0.0.0/24", ReasonReserved),
	mp("192.0.2.0/24", ReasonDocumentation),
	mp("192.88.99.0/24", ReasonReserved),
	mp("192.168.0.0/16", ReasonPrivate),
	mp("198.18.0.0/15", ReasonReserved),
	mp("198.51.100.0/24", ReasonDocumentation),
	mp("203.0.113.0/24", ReasonDocumentation),
	mp("224.0.0.0/4", ReasonMulticast),
	mp("240.0.0.0/4", ReasonReserved),
	// IPv6
	mp("::/128", ReasonUnspecified),
	mp("::1/128", ReasonLoopback),
	mp("::/96", ReasonReserved), // deprecated IPv4-compatible
	mp("64:ff9b:1::/48", ReasonPrivate),
	mp("100::/64", ReasonReserved),
	mp("2001::/23", ReasonReserved), // IETF protocol assignments incl. Teredo
	mp("2001:db8::/32", ReasonDocumentation),
	mp("3fff::/20", ReasonDocumentation),
	mp("5f00::/16", ReasonReserved),
	mp("fc00::/7", ReasonPrivate),
	mp("fe80::/10", ReasonLinkLocal),
	mp("fec0::/10", ReasonPrivate),
	mp("ff00::/8", ReasonMulticast),
}

var (
	nat64Prefix = netip.MustParsePrefix("64:ff9b::/96")
	sixToFour   = netip.MustParsePrefix("2002::/16")
)

// Classify returns ReasonPublic for globally routable unicast addresses and a
// non-empty reason otherwise. IPv4-mapped, NAT64 and 6to4 IPv6 addresses are
// classified by the IPv4 address they embed.
func Classify(ip netip.Addr) Reason {
	if !ip.IsValid() {
		return ReasonInvalid
	}
	if ip.Zone() != "" {
		return ReasonLinkLocal
	}
	if ip.Is4In6() {
		return Classify(ip.Unmap())
	}
	if _, ok := metadataAddrs[ip]; ok {
		return ReasonMetadata
	}
	if ip.Is6() {
		b := ip.As16()
		if nat64Prefix.Contains(ip) {
			return Classify(netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}))
		}
		if sixToFour.Contains(ip) {
			return Classify(netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]}))
		}
	}
	for _, r := range blockedRanges {
		if r.prefix.Contains(ip) {
			return r.reason
		}
	}
	if ip.Is6() && !netip.MustParsePrefix("2000::/3").Contains(ip) {
		// Only 2000::/3 is allocated as global unicast.
		return ReasonReserved
	}
	return ReasonPublic
}

// IsPublic reports whether ip is a globally routable unicast address.
func IsPublic(ip netip.Addr) bool { return Classify(ip) == ReasonPublic }

// blockedNames are hostnames (and suffixes) that must never be connected to,
// regardless of what DNS says about them.
var blockedNames = []string{"localhost", "metadata", "metadata.google.internal", "instance-data", "instance-data.ec2.internal"}
var blockedSuffixes = []string{".localhost", ".local", ".internal", ".home.arpa", ".lan", ".intranet", ".corp", ".private"}

// CheckHostname rejects hostnames that conventionally refer to the local
// machine or internal infrastructure.
func CheckHostname(host string) error {
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	if h == "" {
		return fmt.Errorf("%w: empty hostname", ErrBlocked)
	}
	for _, n := range blockedNames {
		if h == n {
			return fmt.Errorf("%w: hostname %q is internal", ErrBlocked, h)
		}
	}
	for _, s := range blockedSuffixes {
		if strings.HasSuffix(h, s) {
			return fmt.Errorf("%w: hostname %q uses internal suffix %q", ErrBlocked, h, s)
		}
	}
	if !strings.Contains(h, ".") {
		return fmt.Errorf("%w: single-label hostname %q", ErrBlocked, h)
	}
	return nil
}

// Policy decides which destinations may be connected to.
type Policy struct {
	// AllowedPorts restricts destination ports. Empty means 80 and 443.
	AllowedPorts []int
	// AllowPrefixes whitelists otherwise-blocked ranges. It exists for tests
	// against local servers and must not be set in production.
	AllowPrefixes []netip.Prefix
	// AllowInternalNames disables CheckHostname. Tests only.
	AllowInternalNames bool
}

// DefaultPolicy is the production policy.
func DefaultPolicy() *Policy { return &Policy{AllowedPorts: []int{80, 443}} }

// CheckAddr validates a single IP address.
func (p *Policy) CheckAddr(ip netip.Addr) error {
	ip = ip.Unmap()
	if r := Classify(ip); r != ReasonPublic {
		for _, pref := range p.AllowPrefixes {
			if pref.Contains(ip) {
				return nil
			}
		}
		return fmt.Errorf("%w: %s is a %s", ErrBlocked, ip, r)
	}
	return nil
}

// CheckPort validates a destination port.
func (p *Policy) CheckPort(port int) error {
	ports := p.AllowedPorts
	if len(ports) == 0 {
		ports = []int{80, 443}
	}
	for _, a := range ports {
		if a == port {
			return nil
		}
	}
	return fmt.Errorf("%w: port %d is not allowed", ErrBlocked, port)
}

// CheckHost validates a hostname (or IP literal) before resolution.
func (p *Policy) CheckHost(host string) error {
	if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return p.CheckAddr(ip)
	}
	if p.AllowInternalNames {
		return nil
	}
	return CheckHostname(host)
}

// ResolveFunc resolves a hostname to addresses.
type ResolveFunc func(ctx context.Context, host string) ([]netip.Addr, error)

// Dialer connects only to validated addresses.
type Dialer struct {
	Policy  *Policy
	Resolve ResolveFunc
	Timeout time.Duration
}

// SafeAddrs resolves host and returns only the addresses permitted by the
// policy. It fails if no permitted address remains.
func (d *Dialer) SafeAddrs(ctx context.Context, host string) ([]netip.Addr, error) {
	host = strings.Trim(host, "[]")
	if err := d.Policy.CheckHost(host); err != nil {
		return nil, err
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip.Unmap()}, nil
	}
	if d.Resolve == nil {
		return nil, errors.New("netsafe: no resolver configured")
	}
	addrs, err := d.Resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	var ok []netip.Addr
	var lastErr error
	for _, a := range addrs {
		if err := d.Policy.CheckAddr(a); err != nil {
			lastErr = err
			continue
		}
		ok = append(ok, a.Unmap())
	}
	if len(ok) == 0 {
		if lastErr == nil {
			lastErr = fmt.Errorf("no addresses found for %s", host)
		}
		return nil, lastErr
	}
	return ok, nil
}

// DialContext is a drop-in replacement for net.Dialer.DialContext. It resolves
// the host itself, validates every address, and dials an IP literal.
func (d *Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, fmt.Errorf("%w: network %q", ErrBlocked, network)
	}
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, fmt.Errorf("invalid port %q", portStr)
	}
	if err := d.Policy.CheckPort(port); err != nil {
		return nil, err
	}
	addrs, err := d.SafeAddrs(ctx, host)
	if err != nil {
		return nil, err
	}
	return d.DialAddrs(ctx, addrs, port)
}

// DialAddrs dials the first reachable validated address.
func (d *Dialer) DialAddrs(ctx context.Context, addrs []netip.Addr, port int) (net.Conn, error) {
	timeout := d.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	nd := &net.Dialer{Timeout: timeout, Control: d.control}
	var lastErr error
	for _, a := range addrs {
		if err := d.Policy.CheckAddr(a); err != nil {
			lastErr = err
			continue
		}
		conn, err := nd.DialContext(ctx, "tcp", netip.AddrPortFrom(a, uint16(port)).String())
		if err == nil {
			return conn, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	if lastErr == nil {
		lastErr = errors.New("no addresses to dial")
	}
	return nil, lastErr
}

// control re-validates the socket address immediately before connect(2).
func (d *Dialer) control(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("%w: unparseable address %q", ErrBlocked, address)
	}
	if err := d.Policy.CheckAddr(ap.Addr()); err != nil {
		return err
	}
	return d.Policy.CheckPort(int(ap.Port()))
}
