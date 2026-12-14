package ipinfo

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

func TestRequiresToken(t *testing.T) {
	if _, err := New(client(), Options{}); !errors.Is(err, ErrNoToken) {
		t.Fatal(err)
	}
}

func TestLookupParses(t *testing.T) {
	var auth, path string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, path = r.Header.Get("Authorization"), r.URL.Path
		if r.URL.Query().Get("token") != "" {
			t.Error("token must not be sent in the query string")
		}
		fmt.Fprint(w, `{"ip":"8.8.8.8","asn":"AS15169","as_name":"Google LLC","as_domain":"google.com","country_code":"US","country":"United States","continent_code":"NA","continent":"North America"}`)
	}))
	defer srv.Close()
	p, err := New(client(), Options{Token: "tok", BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	info, err := p.Lookup(context.Background(), netip.MustParseAddr("8.8.8.8"))
	if err != nil {
		t.Fatal(err)
	}
	if auth != "Bearer tok" || path != "/lite/8.8.8.8" {
		t.Errorf("auth=%q path=%q", auth, path)
	}
	if info.Country != "United States" || info.CountryCode != "US" || info.ASN == nil || *info.ASN != 15169 || info.ASNOrg != "Google LLC" {
		t.Errorf("info %+v", info)
	}
	if info.City != "" || info.Hosting != nil {
		t.Error("IPinfo Lite has no city or flags; nothing may be invented")
	}
}

func TestBogon(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"ip":"10.0.0.1","bogon":true}`)
	}))
	defer srv.Close()
	p, _ := New(client(), Options{Token: "tok", BaseURL: srv.URL})
	if _, err := p.Lookup(context.Background(), netip.MustParseAddr("10.0.0.1")); !errors.Is(err, providers.ErrNoData) {
		t.Fatal(err)
	}
}
