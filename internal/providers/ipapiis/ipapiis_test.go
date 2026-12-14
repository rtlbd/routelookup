package ipapiis

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/rtlbd/routelookup/internal/providers"
)

func client() *providers.Client {
	c := providers.NewClient(0)
	c.HTTP.Transport.(*http.Transport).Proxy = nil
	return c
}

const sample = `{
 "ip":"107.174.138.172","rir":"ARIN","is_bogon":false,"is_mobile":false,"is_crawler":false,
 "is_datacenter":true,"is_tor":false,"is_proxy":false,"is_vpn":true,"is_abuser":true,
 "company":{"name":"HostPapa","domain":"hostpapa.com","type":"hosting","network":"107.174.138.0 - 107.174.138.255"},
 "asn":{"asn":36352,"route":"107.174.138.0/24","descr":"AS-COLOCROSSING, US","country":"us","org":"ColoCrossing","type":"hosting"},
 "location":{"continent":"NA","country":"United States","country_code":"US","state":"New York","city":"Buffalo",
   "latitude":42.88544,"longitude":-78.87846,"zip":"14205","timezone":"America/New_York"}
}`

func TestLookupParses(t *testing.T) {
	var q, key string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q, key = r.URL.Query().Get("q"), r.URL.Query().Get("key")
		fmt.Fprint(w, sample)
	}))
	defer srv.Close()
	p := New(client(), Options{BaseURL: srv.URL, APIKey: "abc"})
	info, err := p.Lookup(context.Background(), netip.MustParseAddr("107.174.138.172"))
	if err != nil {
		t.Fatal(err)
	}
	if q != "107.174.138.172" || key != "abc" {
		t.Errorf("q=%s key=%s", q, key)
	}
	if info.City != "Buffalo" || info.Region != "New York" || info.CountryCode != "US" || info.PostalCode != "14205" || info.Timezone != "America/New_York" {
		t.Errorf("geo %+v", info)
	}
	if info.ASN == nil || *info.ASN != 36352 || info.ASNOrg != "ColoCrossing" || info.Network != "107.174.138.0/24" {
		t.Errorf("asn %+v", info)
	}
	if info.Organization != "HostPapa" || info.ISP != "" {
		t.Errorf("org/isp: %q %q (hosting company must not be labelled ISP)", info.Organization, info.ISP)
	}
	if !*info.Hosting || !*info.VPN || *info.Tor || *info.Proxy || *info.Mobile {
		t.Errorf("flags %+v", info)
	}
}

func TestBogonAndErrors(t *testing.T) {
	body := `{"is_bogon":true}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, body) }))
	defer srv.Close()
	p := New(client(), Options{BaseURL: srv.URL})
	if _, err := p.Lookup(context.Background(), netip.MustParseAddr("10.0.0.1")); !errors.Is(err, providers.ErrNoData) {
		t.Fatalf("bogon: %v", err)
	}
	body = `{"error":"Daily request limit exceeded"}`
	if _, err := p.Lookup(context.Background(), netip.MustParseAddr("8.8.8.8")); !errors.Is(err, providers.ErrRateLimited) {
		t.Fatalf("limit: %v", err)
	}
	if p.Backoff().Remaining() <= 0 {
		t.Fatal("limit error should set backoff")
	}
}
