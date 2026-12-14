package ipapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/rtlbd/routelookup/internal/providers"
)

func client() *providers.Client {
	c := providers.NewClient(0)
	c.HTTP.Transport.(*http.Transport).Proxy = nil
	return c
}

const sample = `{"status":"success","country":"United States","countryCode":"US","regionName":"Virginia","city":"Ashburn","zip":"20149","lat":39.03,"lon":-77.5,"timezone":"America/New_York","isp":"Google LLC","org":"Google Public DNS","as":"AS15169 Google LLC","asname":"GOOGLE","mobile":false,"proxy":false,"hosting":true,"query":"8.8.8.8"}`

func TestLookupParses(t *testing.T) {
	var gotPath, gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotQuery = r.URL.Path, r.URL.RawQuery
		fmt.Fprint(w, sample)
	}))
	defer srv.Close()
	p, err := New(client(), Options{BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	info, err := p.Lookup(context.Background(), netip.MustParseAddr("8.8.8.8"))
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != "/json/8.8.8.8" || !strings.Contains(gotQuery, "fields=") || strings.Contains(gotQuery, "key=") {
		t.Errorf("request %s?%s", gotPath, gotQuery)
	}
	if info.Country != "United States" || info.CountryCode != "US" || info.Region != "Virginia" || info.City != "Ashburn" || info.PostalCode != "20149" {
		t.Errorf("geo %+v", info)
	}
	if info.ASN == nil || *info.ASN != 15169 || info.ASNOrg != "Google LLC" || info.ISP != "Google LLC" || info.Organization != "Google Public DNS" {
		t.Errorf("network %+v", info)
	}
	if info.Hosting == nil || !*info.Hosting || info.Proxy == nil || *info.Proxy || info.VPN != nil || info.Tor != nil {
		t.Errorf("flags %+v", info)
	}
	if info.Latitude == nil || *info.Latitude != 39.03 {
		t.Error("lat")
	}
}

func TestReservedRangeIsNoData(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"status":"fail","message":"reserved range","query":"192.0.2.1"}`)
	}))
	defer srv.Close()
	p, _ := New(client(), Options{BaseURL: srv.URL})
	_, err := p.Lookup(context.Background(), netip.MustParseAddr("192.0.2.1"))
	if !errors.Is(err, providers.ErrNoData) {
		t.Fatalf("err=%v", err)
	}
}

func TestQuotaHeadersSetBackoff(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Rl", "0")
		w.Header().Set("X-Ttl", "42")
		fmt.Fprint(w, sample)
	}))
	defer srv.Close()
	p, _ := New(client(), Options{BaseURL: srv.URL})
	if _, err := p.Lookup(context.Background(), netip.MustParseAddr("8.8.8.8")); err != nil {
		t.Fatal(err)
	}
	if r := p.Backoff().Remaining(); r < 40*time.Second {
		t.Fatalf("backoff not set from X-Ttl: %s", r)
	}
}

func TestCommercialUseRequiresKey(t *testing.T) {
	if _, err := New(client(), Options{CommercialUse: true}); !errors.Is(err, ErrCommercialFree) {
		t.Fatalf("err=%v", err)
	}
	p, err := New(client(), Options{CommercialUse: true, APIKey: "k"})
	if err != nil || p.base != proBase {
		t.Fatalf("pro: %v %s", err, p.base)
	}
	p, _ = New(client(), Options{})
	if p.base != freeBase {
		t.Fatalf("free base %s", p.base)
	}
}

func TestKeyNotLeakedInErrors(t *testing.T) {
	p, _ := New(client(), Options{APIKey: "PRO-SECRET-KEY", BaseURL: "http://127.0.0.1:1"})
	_, err := p.Lookup(context.Background(), netip.MustParseAddr("8.8.8.8"))
	if err == nil || strings.Contains(err.Error(), "PRO-SECRET-KEY") {
		t.Fatalf("err=%v", err)
	}
}
