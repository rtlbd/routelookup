// Package ipinfo implements the IPinfo Lite adapter (https://ipinfo.io/lite).
//
// IPinfo Lite requires a (free) access token and provides country and ASN
// data only. Review IPinfo's terms, including attribution requirements.
package ipinfo

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/rtlbd/routelookup/internal/providers"
)

// Name is the provider identifier.
const Name = "ipinfo"

const defaultBase = "https://api.ipinfo.io"

// ErrNoToken is returned by New when no token is configured.
var ErrNoToken = errors.New("IPinfo Lite requires IPINFO_TOKEN")

// Options configures the adapter.
type Options struct {
	Token   string
	BaseURL string
	Timeout time.Duration
}

// Provider is the IPinfo Lite adapter.
type Provider struct {
	client  *providers.Client
	opts    Options
	base    string
	backoff providers.Backoff
}

// New creates the adapter.
func New(c *providers.Client, o Options) (*Provider, error) {
	if o.Token == "" {
		return nil, ErrNoToken
	}
	base := o.BaseURL
	if base == "" {
		base = defaultBase
	}
	return &Provider{client: c, opts: o, base: strings.TrimRight(base, "/")}, nil
}

// Name implements providers.Provider.
func (p *Provider) Name() string { return Name }

// Backoff implements providers.Backoffer.
func (p *Provider) Backoff() *providers.Backoff { return &p.backoff }

type response struct {
	Bogon       bool   `json:"bogon"`
	ASN         string `json:"asn"`
	ASName      string `json:"as_name"`
	ASDomain    string `json:"as_domain"`
	CountryCode string `json:"country_code"`
	Country     string `json:"country"`
	Error       *struct {
		Title   string `json:"title"`
		Message string `json:"message"`
	} `json:"error"`
}

// Lookup implements providers.Provider.
func (p *Provider) Lookup(ctx context.Context, ip netip.Addr) (*providers.Info, error) {
	var r response
	err := p.client.GetJSON(ctx, providers.Request{
		Provider: Name,
		URL:      fmt.Sprintf("%s/lite/%s", p.base, url.PathEscape(ip.String())),
		Header:   http.Header{"Authorization": {"Bearer " + p.opts.Token}},
		Timeout:  p.opts.Timeout,
		Secrets:  []string{p.opts.Token},
		Backoff:  &p.backoff,
	}, &r)
	if err != nil {
		return nil, err
	}
	if r.Error != nil {
		return nil, fmt.Errorf("%s: %s", Name, strings.TrimSpace(r.Error.Title+" "+r.Error.Message))
	}
	if r.Bogon {
		return nil, fmt.Errorf("%s: bogon address: %w", Name, providers.ErrNoData)
	}
	info := &providers.Info{Country: r.Country, CountryCode: strings.ToUpper(r.CountryCode)}
	info.ASN, _ = providers.ParseASN(r.ASN)
	if info.ASN != nil {
		info.ASNOrg = r.ASName
	}
	return info, nil
}
