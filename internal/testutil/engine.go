// Package testutil provides a fully mocked engine environment (DNS zone,
// provider APIs, TLS/HTTP servers) for integration tests.
package testutil

import (
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rtlbd/routelookup/internal/config"
	"github.com/rtlbd/routelookup/internal/dns"
	"github.com/rtlbd/routelookup/internal/lookup"
	"github.com/rtlbd/routelookup/internal/netsafe"
	"github.com/rtlbd/routelookup/internal/testutil/dnstest"
)

// Zone is the mock DNS data used by integration tests.
var Zone = []string{
	"example.com. 300 IN SOA ns1.example.com. hostmaster.example.com. 2024010101 7200 3600 1209600 300",
	"example.com. 300 IN A 93.184.216.34",
	"example.com. 300 IN AAAA 2606:2800:220:1:248:1893:25c8:1946",
	"example.com. 300 IN MX 10 mail.example.com.",
	"example.com. 300 IN NS ns1.example.com.",
	`example.com. 300 IN TXT "v=spf1 -all"`,
	`example.com. 300 IN CAA 0 issue "letsencrypt.org"`,
	"www.example.com. 300 IN CNAME example.com.",
	// Resolves to loopback: used for TLS/HTTP checks and SSRF tests.
	"secure.example.com. 300 IN A 127.0.0.1",
	// A public name pointing at the cloud metadata service.
	"metadata.example.com. 300 IN A 169.254.169.254",
	"34.216.184.93.in-addr.arpa. 300 IN PTR example.com.",
}

// MockProviders serves ip-api.com and ipapi.is compatible responses.
type MockProviders struct {
	Server      *httptest.Server
	IPAPICalls  atomic.Int32
	IPAPIISCall atomic.Int32
	// FailIPAPIIS makes the ipapi.is endpoint return HTTP 500.
	FailIPAPIIS atomic.Bool
}

// NewMockProviders starts the mock provider server.
func NewMockProviders(t testing.TB) *MockProviders {
	m := &MockProviders{}
	mux := http.NewServeMux()
	mux.HandleFunc("/ipapi/json/{ip}", func(w http.ResponseWriter, r *http.Request) {
		m.IPAPICalls.Add(1)
		ip := r.PathValue("ip")
		fmt.Fprintf(w, `{"status":"success","country":"United States","countryCode":"US","regionName":"Massachusetts","city":"Norwell","zip":"02061","lat":42.15,"lon":-70.82,"timezone":"America/New_York","isp":"Edgecast Inc.","org":"Example Org","as":"AS15133 Edgecast Inc.","asname":"EDGECAST","mobile":false,"proxy":false,"hosting":true,"query":%q}`, ip)
	})
	mux.HandleFunc("/ipapiis/", func(w http.ResponseWriter, r *http.Request) {
		m.IPAPIISCall.Add(1)
		if m.FailIPAPIIS.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		ip := r.URL.Query().Get("q")
		fmt.Fprintf(w, `{"ip":%q,"is_bogon":false,"is_mobile":false,"is_datacenter":true,"is_tor":false,"is_proxy":false,"is_vpn":false,
			"company":{"name":"Edgecast","type":"hosting","network":"93.184.216.0 - 93.184.216.255"},
			"asn":{"asn":15133,"route":"93.184.216.0/24","org":"Edgecast Inc."},
			"location":{"country":"United States","country_code":"US","state":"Massachusetts","city":"Norwell","latitude":42.15,"longitude":-70.82,"zip":"02061","timezone":"America/New_York"}}`, ip)
	})
	m.Server = httptest.NewServer(mux)
	t.Cleanup(m.Server.Close)
	return m
}

// Env is a fully mocked engine environment.
type Env struct {
	Config    *config.Config
	DNS       *dnstest.DNSServer
	Providers *MockProviders
	TLS       *httptest.Server
	HTTP      *httptest.Server
	Roots     *x509.CertPool
}

// NewEnv builds the mocked environment. mutate may adjust the config.
func NewEnv(t testing.TB, mutate func(*config.Config)) *Env {
	t.Helper()
	e := &Env{DNS: dnstest.NewDNSServer(t, Zone...), Providers: NewMockProviders(t)}
	e.TLS = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "mock")
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "ok")
	}))
	t.Cleanup(e.TLS.Close)
	e.HTTP = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://"+r.Host[:strings.LastIndexByte(r.Host, ':')]+":"+strconv.Itoa(Port(e.TLS))+"/", http.StatusMovedPermanently)
	}))
	t.Cleanup(e.HTTP.Close)
	e.Roots = x509.NewCertPool()
	e.Roots.AddCert(e.TLS.Certificate())

	c := config.Default()
	c.DNS.Servers = []string{e.DNS.Addr}
	c.DNS.Timeout = config.Duration(2 * time.Second)
	c.Lookup.Timeout = config.Duration(10 * time.Second)
	c.Providers.MaxRetries = 0
	c.Providers.Order = []string{"ipapiis", "ipapi"}
	c.Providers.IPAPI.BaseURL = e.Providers.Server.URL + "/ipapi"
	c.Providers.IPAPIIS.BaseURL = e.Providers.Server.URL + "/ipapiis"
	c.Providers.IPAPI.RateLimit = ""
	c.Providers.IPAPIIS.RateLimit = ""
	c.Log.Level = "error"
	if mutate != nil {
		mutate(c)
	}
	e.Config = c
	return e
}

// Port returns the TCP port of a test server.
func Port(s *httptest.Server) int {
	_, p, _ := net.SplitHostPort(s.Listener.Addr().String())
	n, _ := strconv.Atoi(p)
	return n
}

// EngineOptions returns engine options wired to the mocks. When
// allowLoopback is false the production SSRF policy is used.
func (e *Env) EngineOptions(allowLoopback bool) []lookup.EngineOption {
	resolver := dns.New(e.Config.DNS.Servers, e.Config.DNS.Timeout.D()).WithoutFallback()
	opts := []lookup.EngineOption{
		lookup.WithResolver(resolver),
		lookup.WithTLSRoots(e.Roots),
		lookup.WithCheckPorts(Port(e.HTTP), Port(e.TLS)),
	}
	if allowLoopback {
		opts = append(opts, lookup.WithPolicy(&netsafe.Policy{
			AllowedPorts:  []int{Port(e.HTTP), Port(e.TLS)},
			AllowPrefixes: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
		}))
	} else {
		opts = append(opts, lookup.WithPolicy(&netsafe.Policy{AllowedPorts: []int{Port(e.HTTP), Port(e.TLS)}}))
	}
	return opts
}

// Engine builds an engine over the mocks.
func (e *Env) Engine(t testing.TB, allowLoopback bool) *lookup.Engine {
	t.Helper()
	eng, err := lookup.New(e.Config, e.EngineOptions(allowLoopback)...)
	if err != nil {
		t.Fatal(err)
	}
	return eng
}
