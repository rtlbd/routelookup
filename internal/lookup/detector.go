package lookup

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

// TargetType is the detected kind of input.
type TargetType string

// Target types.
const (
	TypeIPv4      TargetType = "ipv4"
	TypeIPv6      TargetType = "ipv6"
	TypeHostname  TargetType = "hostname"  // single-label or non-public-suffix name
	TypeDomain    TargetType = "domain"    // registrable domain, e.g. google.com
	TypeSubdomain TargetType = "subdomain" // below a registrable domain, e.g. sg.google.com
)

// IsIP reports whether t is an IP type.
func (t TargetType) IsIP() bool { return t == TypeIPv4 || t == TypeIPv6 }

// ErrInvalidTarget is wrapped by all validation errors.
var ErrInvalidTarget = errors.New("invalid target")

// Target is a validated, normalized lookup target.
type Target struct {
	Input string     `json:"input"`
	Value string     `json:"value"` // normalized: canonical IP or lower-case ASCII hostname
	Type  TargetType `json:"type"`
	IP    netip.Addr `json:"-"`
	// Domain is the registrable domain (eTLD+1) for hostnames, if known.
	Domain string `json:"domain,omitempty"`
}

var idnaProfile = idna.New(idna.MapForLookup(), idna.Transitional(false), idna.StrictDomainName(false))

// Detect validates input and determines its type. It accepts bare IPv4/IPv6
// addresses (optionally bracketed), and hostnames (IDNs are converted to
// punycode). URLs, ports, paths and IPv6 zones are rejected.
func Detect(input string) (Target, error) {
	raw := strings.TrimSpace(input)
	t := Target{Input: input}
	if raw == "" {
		return t, fmt.Errorf("%w: empty input", ErrInvalidTarget)
	}
	if len(raw) > 255 {
		return t, fmt.Errorf("%w: input too long", ErrInvalidTarget)
	}
	if strings.ContainsAny(raw, "/?#@ \t\r\n\\") {
		return t, fmt.Errorf("%w: %q must be a bare IP address or hostname (no scheme, path or spaces)", ErrInvalidTarget, raw)
	}

	ipStr := raw
	if strings.HasPrefix(ipStr, "[") && strings.HasSuffix(ipStr, "]") {
		ipStr = ipStr[1 : len(ipStr)-1]
	}
	if strings.Contains(ipStr, ":") {
		if strings.Contains(ipStr, "%") {
			return t, fmt.Errorf("%w: IPv6 zone identifiers are not supported", ErrInvalidTarget)
		}
		ip, err := netip.ParseAddr(ipStr)
		if err != nil {
			return t, fmt.Errorf("%w: %q is not a valid IPv6 address or hostname (ports are not accepted)", ErrInvalidTarget, raw)
		}
		if ip.Is4In6() {
			ip = ip.Unmap()
		}
		return ipTarget(t, ip), nil
	}
	if ip, err := netip.ParseAddr(ipStr); err == nil {
		return ipTarget(t, ip), nil
	}
	if looksNumeric(raw) {
		return t, fmt.Errorf("%w: %q looks like a malformed IPv4 address", ErrInvalidTarget, raw)
	}

	host, err := NormalizeHostname(raw)
	if err != nil {
		return t, err
	}
	t.Value = host
	if !strings.Contains(host, ".") {
		t.Type = TypeHostname
		return t, nil
	}
	suffix, icann := publicsuffix.PublicSuffix(host)
	if host == suffix {
		// A bare public suffix such as "com" or "co.uk".
		t.Type = TypeHostname
		return t, nil
	}
	apex, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil || (!icann && !strings.Contains(suffix, ".") && !knownTLD(suffix)) {
		// Unknown TLD (e.g. .internal, .lan): treat as a plain hostname.
		t.Type = TypeHostname
		return t, nil
	}
	t.Domain = apex
	if host == apex {
		t.Type = TypeDomain
	} else {
		t.Type = TypeSubdomain
	}
	return t, nil
}

func ipTarget(t Target, ip netip.Addr) Target {
	t.IP = ip
	t.Value = ip.String()
	if ip.Is4() {
		t.Type = TypeIPv4
	} else {
		t.Type = TypeIPv6
	}
	return t
}

// knownTLD reports whether a single-label suffix is a delegated TLD in the
// public suffix list (PublicSuffix returns icann=false for unlisted TLDs).
func knownTLD(s string) bool {
	_, icann := publicsuffix.PublicSuffix("x." + s)
	return icann
}

func looksNumeric(s string) bool {
	for _, r := range s {
		if (r < '0' || r > '9') && r != '.' {
			return false
		}
	}
	return true
}

// NormalizeHostname validates a hostname per RFC 1123 (allowing underscores,
// which appear in real DNS names such as _dmarc) and returns its lower-case
// ASCII form without a trailing dot.
func NormalizeHostname(s string) (string, error) {
	h := strings.TrimSuffix(strings.TrimSpace(s), ".")
	if h == "" {
		return "", fmt.Errorf("%w: empty hostname", ErrInvalidTarget)
	}
	ascii, err := idnaProfile.ToASCII(h)
	if err != nil {
		return "", fmt.Errorf("%w: %q is not a valid hostname: %v", ErrInvalidTarget, s, err)
	}
	h = strings.ToLower(ascii)
	if len(h) > 253 {
		return "", fmt.Errorf("%w: hostname longer than 253 characters", ErrInvalidTarget)
	}
	for _, label := range strings.Split(h, ".") {
		if l := len(label); l == 0 || l > 63 {
			return "", fmt.Errorf("%w: %q has an empty or over-long label", ErrInvalidTarget, s)
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("%w: label %q may not start or end with '-'", ErrInvalidTarget, label)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return "", fmt.Errorf("%w: %q contains invalid character %q", ErrInvalidTarget, s, c)
			}
		}
	}
	last := h[strings.LastIndexByte(h, '.')+1:]
	if looksNumeric(last) {
		return "", fmt.Errorf("%w: top-level label of %q is numeric", ErrInvalidTarget, s)
	}
	return h, nil
}
