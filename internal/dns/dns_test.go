package dns

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/rtlbd/routelookup/internal/testutil/dnstest"
)

func newTestResolver(t *testing.T, records ...string) *Resolver {
	t.Helper()
	srv := dnstest.NewDNSServer(t, records...)
	return New([]string{srv.Addr}, 2*time.Second).WithoutFallback()
}

var zone = []string{
	"example.com. 300 IN SOA ns1.example.com. hostmaster.example.com. 2024010101 7200 3600 1209600 300",
	"example.com. 300 IN A 93.184.216.34",
	"example.com. 300 IN A 93.184.216.35",
	"example.com. 300 IN AAAA 2606:2800:220:1:248:1893:25c8:1946",
	"example.com. 300 IN MX 20 mx2.example.com.",
	"example.com. 300 IN MX 10 mx1.example.com.",
	"example.com. 300 IN NS ns2.example.com.",
	"example.com. 300 IN NS ns1.example.com.",
	`example.com. 300 IN TXT "v=spf1 -all"`,
	`example.com. 300 IN TXT "part1" "part2"`,
	`example.com. 300 IN CAA 0 issue "letsencrypt.org"`,
	"www.example.com. 300 IN CNAME example.com.",
	"api.example.com. 300 IN A 93.184.216.40",
	"34.216.184.93.in-addr.arpa. 300 IN PTR example.com.",
}

func TestLookupRecordsApex(t *testing.T) {
	r := newTestResolver(t, zone...)
	recs, err := r.LookupRecords(context.Background(), "Example.COM.")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(recs.A, []string{"93.184.216.34", "93.184.216.35"}) {
		t.Errorf("A = %v", recs.A)
	}
	if !reflect.DeepEqual(recs.AAAA, []string{"2606:2800:220:1:248:1893:25c8:1946"}) {
		t.Errorf("AAAA = %v", recs.AAAA)
	}
	if len(recs.MX) != 2 || recs.MX[0].Host != "mx1.example.com" || recs.MX[0].Preference != 10 {
		t.Errorf("MX = %+v", recs.MX)
	}
	if !reflect.DeepEqual(recs.NS, []string{"ns1.example.com", "ns2.example.com"}) {
		t.Errorf("NS = %v", recs.NS)
	}
	if !reflect.DeepEqual(recs.TXT, []string{"part1part2", "v=spf1 -all"}) {
		t.Errorf("TXT = %v", recs.TXT)
	}
	if len(recs.SOA) != 1 || recs.SOA[0].Serial != 2024010101 || recs.SOA[0].MName != "ns1.example.com" {
		t.Errorf("SOA = %+v", recs.SOA)
	}
	if len(recs.CAA) != 1 || recs.CAA[0].Value != "letsencrypt.org" {
		t.Errorf("CAA = %+v", recs.CAA)
	}
	if len(recs.CNAME) != 0 {
		t.Errorf("CNAME = %v", recs.CNAME)
	}
	if got := recs.Addrs(); len(got) != 3 || !got[0].Is4() || !got[2].Is6() {
		t.Errorf("Addrs = %v", got)
	}
}

func TestLookupRecordsCNAMEAndInheritedCAA(t *testing.T) {
	r := newTestResolver(t, zone...)
	recs, err := r.LookupRecords(context.Background(), "www.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(recs.CNAME, []string{"example.com"}) {
		t.Errorf("CNAME = %v", recs.CNAME)
	}
	if len(recs.A) != 2 {
		t.Errorf("A via CNAME = %v", recs.A)
	}

	recs, err = r.LookupRecords(context.Background(), "api.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(recs.CAA) != 1 || recs.CAA[0].Name != "example.com" {
		t.Errorf("inherited CAA = %+v", recs.CAA)
	}
	if len(recs.SOA) != 1 || recs.SOA[0].Zone != "example.com" {
		t.Errorf("authority SOA = %+v", recs.SOA)
	}
}

func TestLookupRecordsNXDomain(t *testing.T) {
	r := newTestResolver(t, zone...)
	_, err := r.LookupRecords(context.Background(), "missing.example.com")
	if !errors.Is(err, ErrNXDomain) {
		t.Fatalf("want NXDOMAIN, got %v", err)
	}
}

func TestReverse(t *testing.T) {
	r := newTestResolver(t, zone...)
	names, err := r.Reverse(context.Background(), netip.MustParseAddr("93.184.216.34"))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(names, []string{"example.com"}) {
		t.Errorf("PTR = %v", names)
	}
	names, err = r.Reverse(context.Background(), netip.MustParseAddr("93.184.216.99"))
	if err != nil || len(names) != 0 {
		t.Errorf("missing PTR: %v %v", names, err)
	}
}

func TestLookupAddrs(t *testing.T) {
	r := newTestResolver(t, zone...)
	addrs, err := r.LookupAddrs(context.Background(), "www.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) != 3 || !addrs[0].Is4() {
		t.Errorf("addrs = %v", addrs)
	}
}

func TestUnreachableServer(t *testing.T) {
	r := New([]string{"127.0.0.1:1"}, 200*time.Millisecond).WithoutFallback()
	_, err := r.LookupRecords(context.Background(), "example.com")
	if !errors.Is(err, ErrNoServer) {
		t.Fatalf("want ErrNoServer, got %v", err)
	}
}

func TestReverseNameToAddr(t *testing.T) {
	for in, want := range map[string]string{
		"34.216.184.93.in-addr.arpa.": "93.184.216.34",
		"8.8.8.8.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.6.8.4.0.6.8.4.1.0.0.2.ip6.arpa.": "2001:4860:4860::8888",
	} {
		got, err := ReverseNameToAddr(in)
		if err != nil || got.String() != want {
			t.Errorf("%s -> %v %v", in, got, err)
		}
	}
	if _, err := ReverseNameToAddr("example.com"); err == nil {
		t.Error("expected error")
	}
}
