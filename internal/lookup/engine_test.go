package lookup_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/rtlbd/routelookup/internal/config"
	"github.com/rtlbd/routelookup/internal/lookup"
	"github.com/rtlbd/routelookup/internal/testutil"
)

func TestIPLookup(t *testing.T) {
	env := testutil.NewEnv(t, nil)
	eng := env.Engine(t, false)
	res, err := eng.Lookup(context.Background(), "93.184.216.34", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Success || res.Type != lookup.TypeIPv4 || res.Data.Target != "93.184.216.34" {
		t.Fatalf("res %+v", res)
	}
	d := res.Data
	if len(d.IPAddresses) != 1 || !d.IPAddresses[0].Public || d.IPAddresses[0].Version != 4 {
		t.Errorf("ips %+v", d.IPAddresses)
	}
	if len(d.Geo) != 1 || *d.Geo[0].City != "Norwell" || *d.Geo[0].CountryCode != "US" {
		t.Errorf("geo %+v", d.Geo)
	}
	if len(d.ASN) != 1 || *d.ASN[0].ASN != 15133 || *d.ASN[0].Name != "Edgecast Inc." || d.ASN[0].Network != nil {
		t.Errorf("asn %+v (ip-api has no network range; it must stay null)", d.ASN)
	}
	if len(d.ISP) != 1 || *d.ISP[0].ISP != "Edgecast Inc." || *d.ISP[0].Organization != "Example Org" {
		t.Errorf("isp %+v", d.ISP[0])
	}
	// ip-api reports hosting/proxy/mobile but not VPN or Tor: those stay null.
	if len(d.Security) != 1 || !*d.Security[0].Hosting || *d.Security[0].Proxy || d.Security[0].VPN != nil || d.Security[0].Tor != nil {
		t.Errorf("security %+v", d.Security)
	}
	if len(d.ReverseDNS) != 1 || d.ReverseDNS[0].Names[0] != "example.com" {
		t.Errorf("rdns %+v", d.ReverseDNS)
	}
	if d.DNS != nil || d.SSL != nil || d.HTTP != nil {
		t.Error("dns/ssl/http do not apply to IP input")
	}
	if len(res.Meta.Providers) != 1 || res.Meta.Providers[0].Name != "ipapi" || res.Meta.Providers[0].Status != "ok" {
		t.Errorf("providers %+v", res.Meta.Providers)
	}
	if strings.Join(d.Geo[0].Sources, ",") != "ipapi" || strings.Join(d.ISP[0].Sources, ",") != "ipapi" {
		t.Errorf("sources %v", d.Geo[0].Sources)
	}

	// Second lookup is served from cache without new provider calls.
	before := env.Providers.IPAPICalls.Load()
	res2, _ := eng.Lookup(context.Background(), "93.184.216.34", nil)
	if !res2.Meta.Cached || env.Providers.IPAPICalls.Load() != before {
		t.Errorf("cache miss: cached=%v", res2.Meta.Cached)
	}
}

// A failing or rate-limited provider is reported, the lookup still succeeds,
// and nothing is invented in its place.
func TestProviderFailureReported(t *testing.T) {
	for name, set := range map[string]func(*testutil.MockProviders){
		"error":        func(m *testutil.MockProviders) { m.FailIPAPI.Store(true) },
		"rate_limited": func(m *testutil.MockProviders) { m.LimitIPAPI.Store(true) },
	} {
		env := testutil.NewEnv(t, nil)
		set(env.Providers)
		eng := env.Engine(t, false)
		res, err := eng.Lookup(context.Background(), "93.184.216.34", nil)
		if err != nil || !res.Success {
			t.Fatalf("%s: %v", name, err)
		}
		st := res.Meta.Providers
		if len(st) != 1 || st[0].Name != "ipapi" || st[0].Status != name {
			t.Errorf("%s: statuses %+v", name, st)
		}
		if len(res.Data.Geo) != 1 || res.Data.Geo[0].City != nil || len(res.Data.Geo[0].Sources) != 0 {
			t.Errorf("%s: geo must be all-null with no sources: %+v", name, res.Data.Geo)
		}
		if name == "rate_limited" {
			calls := env.Providers.IPAPICalls.Load()
			res, _ = eng.Lookup(context.Background(), "1.1.1.1", nil)
			if env.Providers.IPAPICalls.Load() != calls || res.Meta.Providers[0].Status != "rate_limited" {
				t.Error("after a 429 the provider must not be called again until Retry-After passes")
			}
		}
	}
}

func TestPrivateIPNotSentToProviders(t *testing.T) {
	env := testutil.NewEnv(t, nil)
	eng := env.Engine(t, false)
	res, err := eng.Lookup(context.Background(), "10.1.2.3", nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Data.IPAddresses[0].Public || res.Data.IPAddresses[0].Scope != "private address" {
		t.Errorf("ip %+v", res.Data.IPAddresses[0])
	}
	if len(res.Meta.Providers) != 0 || env.Providers.IPAPICalls.Load() != 0 {
		t.Error("private addresses must not be sent to providers")
	}
	if len(res.Data.Geo) != 0 || len(res.Meta.Warnings) == 0 {
		t.Errorf("geo=%v warnings=%v", res.Data.Geo, res.Meta.Warnings)
	}
}

func TestHostnameLookup(t *testing.T) {
	env := testutil.NewEnv(t, nil)
	eng := env.Engine(t, false)
	opts := eng.DefaultOptions()
	opts.SSL, opts.HTTP = false, false
	res, err := eng.Lookup(context.Background(), "www.example.com", &opts)
	if err != nil {
		t.Fatal(err)
	}
	d := res.Data
	if res.Type != lookup.TypeSubdomain || d.Hostname != "www.example.com" || d.Domain != "example.com" {
		t.Fatalf("res %+v", res)
	}
	if d.DNS == nil || len(d.DNS.CNAME) != 1 || d.DNS.CNAME[0] != "example.com" || len(d.DNS.A) != 1 || len(d.DNS.AAAA) != 1 {
		t.Fatalf("dns %+v", d.DNS)
	}
	if len(d.DNS.CAA) != 1 || len(d.DNS.SOA) != 1 {
		t.Errorf("inherited CAA / zone SOA missing: %+v", d.DNS)
	}
	if len(d.IPAddresses) != 2 || d.IPAddresses[0].Version != 4 || d.IPAddresses[1].Version != 6 {
		t.Errorf("addresses %+v", d.IPAddresses)
	}
	if len(d.Geo) != 2 || len(d.ASN) != 2 || len(d.ReverseDNS) != 2 {
		t.Errorf("per-IP data: geo=%d asn=%d rdns=%d", len(d.Geo), len(d.ASN), len(d.ReverseDNS))
	}
	if len(res.Meta.Providers) != 2 {
		t.Errorf("provider statuses %d", len(res.Meta.Providers))
	}
}

func TestNXDomain(t *testing.T) {
	env := testutil.NewEnv(t, nil)
	eng := env.Engine(t, false)
	res, err := eng.Lookup(context.Background(), "nope.example.com", nil)
	if lookup.ErrorCode(err) != lookup.CodeNXDomain || res.Success || res.Error.Code != lookup.CodeNXDomain {
		t.Fatalf("err=%v res=%+v", err, res)
	}
}

func TestInvalidTarget(t *testing.T) {
	eng, err := lookup.New(config.Default())
	if err != nil {
		t.Fatal(err)
	}
	res, err := eng.Lookup(context.Background(), "http://evil", nil)
	if !errors.Is(err, lookup.ErrInvalidTarget) || res.Success || res.Error.Code != lookup.CodeInvalidTarget {
		t.Fatalf("err=%v res=%+v", err, res)
	}
}

func TestTLSAndHTTPChecks(t *testing.T) {
	env := testutil.NewEnv(t, nil)
	eng := env.Engine(t, true) // test policy permits 127.0.0.1
	res, err := eng.Lookup(context.Background(), "secure.example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	d := res.Data
	if d.SSL == nil || d.SSL.IP != "127.0.0.1" || d.SSL.TLSVersion == "" || len(d.SSL.Chain) == 0 {
		t.Fatalf("ssl %+v warnings=%v", d.SSL, res.Meta.Warnings)
	}
	if d.HTTP == nil || !d.HTTP.HTTPSAvailable || d.HTTP.Server != "mock" || d.HTTP.HTTPRedirectsHTTPS == nil || !*d.HTTP.HTTPRedirectsHTTPS {
		t.Fatalf("http %+v warnings=%v", d.HTTP, res.Meta.Warnings)
	}
}

// SSRF: a public hostname whose DNS points at loopback or the metadata
// service is reported as data, but no connection is made.
func TestSSRFHostnamesNotConnected(t *testing.T) {
	env := testutil.NewEnv(t, nil)
	eng := env.Engine(t, false) // production-equivalent policy
	for _, host := range []string{"secure.example.com", "metadata.example.com"} {
		res, err := eng.Lookup(context.Background(), host, nil)
		if err != nil {
			t.Fatal(err)
		}
		d := res.Data
		if len(d.DNS.A) != 1 {
			t.Errorf("%s: DNS data should still be reported: %+v", host, d.DNS)
		}
		if d.SSL != nil {
			t.Errorf("%s: TLS connection must not be made: %+v", host, d.SSL)
		}
		if d.HTTP != nil && (d.HTTP.HTTPSAvailable || d.HTTP.StatusCode != 0) {
			t.Errorf("%s: HTTP connection must not succeed: %+v", host, d.HTTP)
		}
		if d.HTTP != nil && !strings.Contains(d.HTTP.HTTPS.Error, "blocked") {
			t.Errorf("%s: expected SSRF block, got %q", host, d.HTTP.HTTPS.Error)
		}
		if d.IPAddresses[0].Public {
			t.Errorf("%s: address must be marked non-public", host)
		}
	}
}

func TestModulesDisabled(t *testing.T) {
	env := testutil.NewEnv(t, nil)
	eng := env.Engine(t, false)
	opts := lookup.Options{} // everything off
	res, err := eng.Lookup(context.Background(), "example.com", &opts)
	if err != nil {
		t.Fatal(err)
	}
	d := res.Data
	if d.DNS != nil || d.SSL != nil || d.HTTP != nil || len(d.Geo) != 0 || len(d.ReverseDNS) != 0 || len(res.Meta.Providers) != 0 {
		t.Errorf("modules not disabled: %+v", d)
	}
	if len(d.IPAddresses) != 2 {
		t.Error("addresses are still resolved")
	}
}

func TestJSONShape(t *testing.T) {
	env := testutil.NewEnv(t, nil)
	eng := env.Engine(t, false)
	opts := lookup.Options{DNS: true}
	res, _ := eng.Lookup(context.Background(), "example.com", &opts)
	b, _ := json.Marshal(res)
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	data := m["data"].(map[string]any)
	for _, k := range []string{"hostname", "ip_addresses", "geo", "isp", "asn", "dns", "reverse_dns", "ssl", "http"} {
		if _, ok := data[k]; !ok {
			t.Errorf("data.%s missing", k)
		}
	}
	dns := data["dns"].(map[string]any)
	for _, k := range []string{"A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA"} {
		if _, ok := dns[k].([]any); !ok {
			t.Errorf("dns.%s must be an array", k)
		}
	}
	meta := m["meta"].(map[string]any)
	for _, k := range []string{"providers", "cached", "duration_ms", "timestamp"} {
		if _, ok := meta[k]; !ok {
			t.Errorf("meta.%s missing", k)
		}
	}
}

func TestBatchOrderAndCancel(t *testing.T) {
	env := testutil.NewEnv(t, nil)
	eng := env.Engine(t, false)
	opts := lookup.Options{DNS: true}
	in := []string{"example.com", "bad target", "93.184.216.34", "nope.example.com"}
	out := eng.Batch(context.Background(), in, &opts, 2)
	if len(out) != 4 {
		t.Fatal(len(out))
	}
	want := []bool{true, false, true, false}
	for i, r := range out {
		if r.Query != in[i] || r.Success != want[i] {
			t.Errorf("result %d: %+v", i, r)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, r := range eng.Batch(ctx, in, &opts, 1) {
		if r.Success {
			t.Errorf("cancelled batch should fail: %+v", r)
		}
	}
}
