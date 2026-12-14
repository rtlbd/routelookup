package lookup

import (
	"errors"
	"net/netip"

	"github.com/rtlbd/routelookup/internal/dns"
	"github.com/rtlbd/routelookup/internal/httpcheck"
	"github.com/rtlbd/routelookup/internal/providers"
	"github.com/rtlbd/routelookup/internal/tlscheck"
)

// Result is the normalized output shared by the CLI and the REST API.
type Result struct {
	Success bool       `json:"success"`
	Query   string     `json:"query"`
	Type    TargetType `json:"type,omitempty"`
	Data    *Data      `json:"data,omitempty"`
	Error   *ErrorInfo `json:"error,omitempty"`
	Meta    Meta       `json:"meta"`
}

// ErrorInfo is a structured error.
type ErrorInfo struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Data holds lookup results. Unknown scalar values are null; modules that
// were disabled or do not apply are null; arrays are always present.
type Data struct {
	Target      string          `json:"target"`
	Hostname    string          `json:"hostname,omitempty"`
	Domain      string          `json:"domain,omitempty"`
	IPAddresses []IPAddress     `json:"ip_addresses"`
	Geo         []Geo           `json:"geo"`
	ISP         []ISP           `json:"isp"`
	ASN         []ASN           `json:"asn"`
	Security    []Security      `json:"security"`
	DNS         *dns.Records    `json:"dns"`
	ReverseDNS  []ReverseDNS    `json:"reverse_dns"`
	SSL         *tlscheck.Info  `json:"ssl"`
	HTTP        *httpcheck.Info `json:"http"`
}

// IPAddress describes one address involved in the lookup.
type IPAddress struct {
	IP      string `json:"ip"`
	Version int    `json:"version"`
	Public  bool   `json:"public"`
	// Scope explains why a non-public address was not enriched.
	Scope string `json:"scope"`
}

// Geo is geolocation data for one IP.
type Geo struct {
	IP          string   `json:"ip"`
	Country     *string  `json:"country"`
	CountryCode *string  `json:"country_code"`
	Region      *string  `json:"region"`
	City        *string  `json:"city"`
	PostalCode  *string  `json:"postal_code"`
	Latitude    *float64 `json:"latitude"`
	Longitude   *float64 `json:"longitude"`
	Timezone    *string  `json:"timezone"`
	Sources     []string `json:"sources"`
}

// ISP is ISP/organization data for one IP.
type ISP struct {
	IP           string   `json:"ip"`
	ISP          *string  `json:"isp"`
	Organization *string  `json:"organization"`
	Sources      []string `json:"sources"`
}

// ASN is autonomous-system data for one IP.
type ASN struct {
	IP      string   `json:"ip"`
	ASN     *int64   `json:"asn"`
	Name    *string  `json:"name"`
	Network *string  `json:"network"`
	Sources []string `json:"sources"`
}

// Security holds detection flags for one IP. null means the enabled
// providers do not report that signal.
type Security struct {
	IP      string   `json:"ip"`
	Hosting *bool    `json:"hosting"`
	Proxy   *bool    `json:"proxy"`
	VPN     *bool    `json:"vpn"`
	Tor     *bool    `json:"tor"`
	Mobile  *bool    `json:"mobile"`
	Sources []string `json:"sources"`
}

// ReverseDNS holds PTR names for one IP.
type ReverseDNS struct {
	IP    string   `json:"ip"`
	Names []string `json:"names"`
	Error string   `json:"error,omitempty"`
}

// Meta describes how the result was produced.
type Meta struct {
	Providers  []providers.Status `json:"providers"`
	Cached     bool               `json:"cached"`
	DurationMS int64              `json:"duration_ms"`
	Timestamp  string             `json:"timestamp"`
	Options    *Options           `json:"options,omitempty"`
	Warnings   []string           `json:"warnings,omitempty"`
	RequestID  string             `json:"request_id,omitempty"`
}

// Options selects lookup modules.
type Options struct {
	DNS        bool `json:"dns"`
	Geo        bool `json:"geo"`
	ASN        bool `json:"asn"`
	ReverseDNS bool `json:"reverse_dns"`
	SSL        bool `json:"ssl"`
	HTTP       bool `json:"http"`
	// NoCache bypasses cache reads (results are still written).
	NoCache bool `json:"no_cache,omitempty"`
	// Progress, if set, receives human-readable stage updates.
	Progress func(stage string) `json:"-"`
}

func (o *Options) progress(s string) {
	if o.Progress != nil {
		o.Progress(s)
	}
}

// Error codes.
const (
	CodeInvalidTarget  = "INVALID_TARGET"
	CodeNXDomain       = "NXDOMAIN"
	CodeDNSUnavailable = "DNS_UNAVAILABLE"
	CodeTimeout        = "TIMEOUT"
	CodeCanceled       = "CANCELED"
	CodeInternal       = "INTERNAL"
)

// Error is a lookup failure with a stable code.
type Error struct {
	Code string
	Err  error
}

func (e *Error) Error() string { return e.Err.Error() }
func (e *Error) Unwrap() error { return e.Err }

// ErrorCode extracts the code from err (CodeInternal if unknown).
func ErrorCode(err error) string {
	var le *Error
	if errors.As(err, &le) {
		return le.Code
	}
	if errors.Is(err, ErrInvalidTarget) {
		return CodeInvalidTarget
	}
	return CodeInternal
}

func strPtr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func newIPAddress(ip netip.Addr, scope string) IPAddress {
	v := 4
	if ip.Is6() {
		v = 6
	}
	if scope == "" {
		scope = "public"
	}
	return IPAddress{IP: ip.String(), Version: v, Public: scope == "public", Scope: scope}
}
