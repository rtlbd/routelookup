// Package ipapi implements the ip-api.com adapter.
//
// Licensing: the free endpoint (http://ip-api.com) is for non-commercial use
// only, is HTTP-only, and is limited to 45 requests per minute per source IP.
// Commercial use requires an ip-api Pro key (https://pro.ip-api.com).
package ipapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/rtlbd/routelookup/internal/providers"
)

// Name is the provider identifier.
const Name = "ipapi"

const (
	freeBase = "http://ip-api.com"
	proBase  = "https://pro.ip-api.com"
	fields   = "status,message,country,countryCode,regionName,city,zip,lat,lon,timezone,isp,org,as,asname,mobile,proxy,hosting,query"
)

// ErrCommercialFree is returned by New when commercial use is declared and
// no Pro key is configured.
var ErrCommercialFree = errors.New("ip-api free endpoint is licensed for non-commercial use only; set IPAPI_KEY (Pro) or disable the provider")

// Options configures the adapter.
type Options struct {
	APIKey        string
	BaseURL       string
	Timeout       time.Duration
	CommercialUse bool
}

// Provider is the ip-api.com adapter.
type Provider struct {
	client  *providers.Client
	opts    Options
	base    string
	backoff providers.Backoff
}

// New creates the adapter or returns ErrCommercialFree.
func New(c *providers.Client, o Options) (*Provider, error) {
	if o.CommercialUse && o.APIKey == "" {
		return nil, ErrCommercialFree
	}
	base := o.BaseURL
	if base == "" {
		base = freeBase
		if o.APIKey != "" {
			base = proBase
		}
	}
	return &Provider{client: c, opts: o, base: strings.TrimRight(base, "/")}, nil
}

// Name implements providers.Provider.
func (p *Provider) Name() string { return Name }

// Backoff implements providers.Backoffer.
func (p *Provider) Backoff() *providers.Backoff { return &p.backoff }

type response struct {
	Status      string   `json:"status"`
	Message     string   `json:"message"`
	Country     string   `json:"country"`
	CountryCode string   `json:"countryCode"`
	RegionName  string   `json:"regionName"`
	City        string   `json:"city"`
	Zip         string   `json:"zip"`
	Lat         *float64 `json:"lat"`
	Lon         *float64 `json:"lon"`
	Timezone    string   `json:"timezone"`
	ISP         string   `json:"isp"`
	Org         string   `json:"org"`
	AS          string   `json:"as"`
	ASName      string   `json:"asname"`
	Mobile      *bool    `json:"mobile"`
	Proxy       *bool    `json:"proxy"`
	Hosting     *bool    `json:"hosting"`
}

// Lookup implements providers.Provider.
func (p *Provider) Lookup(ctx context.Context, ip netip.Addr) (*providers.Info, error) {
	q := url.Values{"fields": {fields}}
	if p.opts.APIKey != "" {
		q.Set("key", p.opts.APIKey)
	}
	u := fmt.Sprintf("%s/json/%s?%s", p.base, url.PathEscape(ip.String()), q.Encode())
	var r response
	err := p.client.GetJSON(ctx, providers.Request{
		Provider: Name,
		URL:      u,
		Timeout:  p.opts.Timeout,
		Secrets:  []string{p.opts.APIKey},
		Backoff:  &p.backoff,
		OnResponse: func(resp *http.Response) {
			// The free API reports the remaining budget in X-Rl and the
			// seconds until it resets in X-Ttl. Honour them.
			if rl := resp.Header.Get("X-Rl"); rl == "0" {
				ttl, _ := strconv.Atoi(resp.Header.Get("X-Ttl"))
				if ttl <= 0 {
					ttl = 60
				}
				p.backoff.Set(time.Duration(ttl) * time.Second)
			}
		},
	}, &r)
	if err != nil {
		return nil, err
	}
	if r.Status != "success" {
		msg := r.Message
		if msg == "" {
			msg = "lookup failed"
		}
		switch msg {
		case "private range", "reserved range", "invalid query":
			return nil, fmt.Errorf("%s: %s: %w", Name, msg, providers.ErrNoData)
		}
		return nil, fmt.Errorf("%s: %s", Name, msg)
	}
	info := &providers.Info{
		Country:      r.Country,
		CountryCode:  r.CountryCode,
		Region:       r.RegionName,
		City:         r.City,
		PostalCode:   r.Zip,
		Timezone:     r.Timezone,
		ISP:          r.ISP,
		Organization: r.Org,
		Hosting:      r.Hosting,
		// ip-api's "proxy" flag covers proxies, VPNs and Tor exits without
		// distinguishing them, so VPN and Tor are left unknown.
		Proxy:  r.Proxy,
		Mobile: r.Mobile,
	}
	// (0,0) is how a missing location is encoded, not a real position.
	if r.Lat != nil && r.Lon != nil && !(*r.Lat == 0 && *r.Lon == 0) {
		info.Latitude, info.Longitude = r.Lat, r.Lon
	}
	info.ASN, info.ASNOrg = providers.ParseASN(r.AS)
	if info.ASNOrg == "" && info.ASN != nil {
		info.ASNOrg = r.ASName
	}
	return info, nil
}
