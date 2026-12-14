// Package ipapiis implements the ipapi.is adapter (https://ipapi.is).
//
// The free tier allows a limited number of requests per day without a key;
// an API key raises the quota. Check https://ipapi.is/ for current terms.
package ipapiis

import (
	"context"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/rtlbd/routelookup/internal/providers"
)

// Name is the provider identifier.
const Name = "ipapiis"

const defaultBase = "https://api.ipapi.is"

// Options configures the adapter.
type Options struct {
	APIKey  string
	BaseURL string
	Timeout time.Duration
}

// Provider is the ipapi.is adapter.
type Provider struct {
	client  *providers.Client
	opts    Options
	base    string
	backoff providers.Backoff
}

// New creates the adapter.
func New(c *providers.Client, o Options) *Provider {
	base := o.BaseURL
	if base == "" {
		base = defaultBase
	}
	return &Provider{client: c, opts: o, base: strings.TrimRight(base, "/")}
}

// Name implements providers.Provider.
func (p *Provider) Name() string { return Name }

// Backoff implements providers.Backoffer.
func (p *Provider) Backoff() *providers.Backoff { return &p.backoff }

type response struct {
	Error        string `json:"error"`
	IsBogon      *bool  `json:"is_bogon"`
	IsMobile     *bool  `json:"is_mobile"`
	IsDatacenter *bool  `json:"is_datacenter"`
	IsTor        *bool  `json:"is_tor"`
	IsProxy      *bool  `json:"is_proxy"`
	IsVPN        *bool  `json:"is_vpn"`
	Company      *struct {
		Name    string `json:"name"`
		Type    string `json:"type"`
		Network string `json:"network"`
	} `json:"company"`
	ASN *struct {
		ASN   int64  `json:"asn"`
		Route string `json:"route"`
		Org   string `json:"org"`
		Descr string `json:"descr"`
	} `json:"asn"`
	Location *struct {
		Country     string   `json:"country"`
		CountryCode string   `json:"country_code"`
		State       string   `json:"state"`
		City        string   `json:"city"`
		Zip         string   `json:"zip"`
		Latitude    *float64 `json:"latitude"`
		Longitude   *float64 `json:"longitude"`
		Timezone    string   `json:"timezone"`
	} `json:"location"`
}

// Lookup implements providers.Provider.
func (p *Provider) Lookup(ctx context.Context, ip netip.Addr) (*providers.Info, error) {
	q := url.Values{"q": {ip.String()}}
	if p.opts.APIKey != "" {
		q.Set("key", p.opts.APIKey)
	}
	var r response
	err := p.client.GetJSON(ctx, providers.Request{
		Provider: Name,
		URL:      p.base + "/?" + q.Encode(),
		Timeout:  p.opts.Timeout,
		Secrets:  []string{p.opts.APIKey},
		Backoff:  &p.backoff,
	}, &r)
	if err != nil {
		return nil, err
	}
	if r.Error != "" {
		if strings.Contains(strings.ToLower(r.Error), "limit") {
			p.backoff.Set(time.Hour)
			return nil, &providers.RateLimitError{Provider: Name, RetryAfter: time.Hour}
		}
		return nil, fmt.Errorf("%s: %s", Name, r.Error)
	}
	if r.IsBogon != nil && *r.IsBogon {
		return nil, fmt.Errorf("%s: bogon address: %w", Name, providers.ErrNoData)
	}
	info := &providers.Info{
		Hosting: r.IsDatacenter,
		Proxy:   r.IsProxy,
		VPN:     r.IsVPN,
		Tor:     r.IsTor,
		Mobile:  r.IsMobile,
	}
	if l := r.Location; l != nil {
		info.Country, info.CountryCode = l.Country, strings.ToUpper(l.CountryCode)
		info.Region, info.City, info.PostalCode, info.Timezone = l.State, l.City, l.Zip, l.Timezone
		if l.Latitude != nil && l.Longitude != nil {
			info.Latitude, info.Longitude = l.Latitude, l.Longitude
		}
	}
	if a := r.ASN; a != nil && a.ASN > 0 {
		info.ASN = providers.Ptr(a.ASN)
		info.ASNOrg = a.Org
		if info.ASNOrg == "" {
			info.ASNOrg = a.Descr
		}
		info.Network = a.Route
	}
	if c := r.Company; c != nil {
		info.Organization = c.Name
		// ipapi.is classifies the owning company; only call it the ISP when
		// the company is classified as one.
		if strings.EqualFold(c.Type, "isp") {
			info.ISP = c.Name
		}
		if info.Network == "" {
			info.Network = c.Network
		}
	}
	return info, nil
}
