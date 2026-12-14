// Package httpcheck probes a host's HTTP(S) front door over SSRF-safe
// connections. Every hop of a redirect chain is re-resolved and re-validated
// by the netsafe dialer, and redirects to other schemes or ports are refused.
package httpcheck

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/rtlbd/routelookup/internal/netsafe"
)

// Redirect is one hop in a redirect chain.
type Redirect struct {
	URL        string `json:"url"`
	StatusCode int    `json:"status_code"`
	Location   string `json:"location"`
}

// Probe is the result of requesting one URL.
type Probe struct {
	URL         string            `json:"url"`
	FinalURL    string            `json:"final_url,omitempty"`
	StatusCode  int               `json:"status_code,omitempty"`
	Protocol    string            `json:"protocol,omitempty"`
	Redirects   []Redirect        `json:"redirects"`
	ContentType string            `json:"content_type,omitempty"`
	Server      string            `json:"server,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
	DurationMS  int64             `json:"duration_ms"`
	Error       string            `json:"error,omitempty"`
}

// Info summarizes the HTTP and HTTPS probes.
type Info struct {
	HTTPSAvailable     bool   `json:"https_available"`
	HTTPRedirectsHTTPS *bool  `json:"http_redirects_to_https"`
	StatusCode         int    `json:"status_code,omitempty"`
	FinalURL           string `json:"final_url,omitempty"`
	ContentType        string `json:"content_type,omitempty"`
	Server             string `json:"server,omitempty"`
	HTTPS              *Probe `json:"https"`
	HTTP               *Probe `json:"http"`
}

// Checker performs HTTP probes.
type Checker struct {
	Dialer       *netsafe.Dialer
	Timeout      time.Duration
	MaxRedirects int
	UserAgent    string
	// RootCAs overrides the system trust store (tests).
	RootCAs *x509.CertPool
	// HTTPPort/HTTPSPort override 80/443 (tests).
	HTTPPort, HTTPSPort int
}

// sensitiveHeaders are omitted from reports: they carry per-visitor state,
// not information about the host.
var sensitiveHeaders = map[string]bool{"Set-Cookie": true}

// Check probes https://host/ and http://host/.
func (c *Checker) Check(ctx context.Context, host string) (*Info, error) {
	if err := c.Dialer.Policy.CheckHost(host); err != nil {
		return nil, err
	}
	hostPort := func(port, def int) string {
		h := host
		if ip, err := netip.ParseAddr(host); err == nil && ip.Is6() {
			h = "[" + host + "]"
		}
		if port != 0 && port != def {
			return h + ":" + strconv.Itoa(port)
		}
		return h
	}
	httpsURL := "https://" + hostPort(c.HTTPSPort, 443) + "/"
	httpURL := "http://" + hostPort(c.HTTPPort, 80) + "/"

	type res struct{ p *Probe }
	hs, hp := make(chan res, 1), make(chan res, 1)
	go func() { hs <- res{c.probe(ctx, httpsURL)} }()
	go func() { hp <- res{c.probe(ctx, httpURL)} }()
	info := &Info{HTTPS: (<-hs).p, HTTP: (<-hp).p}

	info.HTTPSAvailable = info.HTTPS.Error == "" && info.HTTPS.StatusCode > 0
	if info.HTTP.Error == "" || len(info.HTTP.Redirects) > 0 {
		redir := strings.HasPrefix(info.HTTP.FinalURL, "https://") ||
			(len(info.HTTP.Redirects) > 0 && strings.HasPrefix(info.HTTP.Redirects[0].Location, "https://"))
		info.HTTPRedirectsHTTPS = &redir
	}
	primary := info.HTTPS
	if !info.HTTPSAvailable {
		primary = info.HTTP
	}
	info.StatusCode, info.FinalURL = primary.StatusCode, primary.FinalURL
	info.ContentType, info.Server = primary.ContentType, primary.Server
	if info.HTTPS.Error != "" && info.HTTP.Error != "" {
		return info, fmt.Errorf("https: %s; http: %s", info.HTTPS.Error, info.HTTP.Error)
	}
	return info, nil
}

func (c *Checker) client(p *Probe) *http.Client {
	maxRedirects := c.MaxRedirects
	tr := &http.Transport{
		// No Proxy: a proxy would make the connection on our behalf and
		// defeat address validation.
		Proxy:                  nil,
		DialContext:            c.Dialer.DialContext,
		TLSClientConfig:        &tls.Config{RootCAs: c.RootCAs, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:    c.timeout(),
		ResponseHeaderTimeout:  c.timeout(),
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 64 << 10,
		ForceAttemptHTTP2:      true,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   c.timeout(),
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			prev := via[len(via)-1]
			if req.Response != nil {
				p.Redirects = append(p.Redirects, Redirect{URL: prev.URL.String(), StatusCode: req.Response.StatusCode, Location: req.Response.Header.Get("Location")})
			}
			if len(via) > maxRedirects {
				return fmt.Errorf("stopped after %d redirects", maxRedirects)
			}
			return c.checkRedirect(req.URL)
		},
	}
}

// checkRedirect restricts redirect destinations. Address validation of the
// new host happens again in the dialer at connect time.
func (c *Checker) checkRedirect(u *url.URL) error {
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("%w: redirect to scheme %q", netsafe.ErrBlocked, u.Scheme)
	}
	if u.User != nil {
		return fmt.Errorf("%w: redirect URL contains credentials", netsafe.ErrBlocked)
	}
	port := u.Port()
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil {
			return fmt.Errorf("%w: bad port", netsafe.ErrBlocked)
		}
		if err := c.Dialer.Policy.CheckPort(n); err != nil {
			return err
		}
	}
	return c.Dialer.Policy.CheckHost(u.Hostname())
}

func (c *Checker) timeout() time.Duration {
	if c.Timeout <= 0 {
		return 10 * time.Second
	}
	return c.Timeout
}

func (c *Checker) probe(ctx context.Context, rawURL string) *Probe {
	p := &Probe{URL: rawURL, Redirects: []Redirect{}}
	start := time.Now()
	defer func() { p.DurationMS = time.Since(start).Milliseconds() }()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		p.Error = err.Error()
		return p
	}
	ua := c.UserAgent
	if ua == "" {
		ua = "RouteLookup (+https://github.com/rtlbd/routelookup)"
	}
	req.Header.Set("User-Agent", ua)
	req.Header.Set("Accept", "*/*")
	resp, err := c.client(p).Do(req)
	if err != nil {
		p.Error = cleanErr(err)
		return p
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))

	p.StatusCode = resp.StatusCode
	p.Protocol = resp.Proto
	p.FinalURL = resp.Request.URL.String()
	p.ContentType = resp.Header.Get("Content-Type")
	p.Server = resp.Header.Get("Server")
	p.Headers = map[string]string{}
	keys := make([]string, 0, len(resp.Header))
	for k := range resp.Header {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if sensitiveHeaders[k] {
			continue
		}
		p.Headers[k] = strings.Join(resp.Header[k], ", ")
	}
	return p
}

func cleanErr(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err.Error()
	}
	return err.Error()
}
