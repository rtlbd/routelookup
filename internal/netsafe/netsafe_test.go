package netsafe

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
)

func TestClassify(t *testing.T) {
	cases := map[string]Reason{
		"8.8.8.8":                ReasonPublic,
		"1.1.1.1":                ReasonPublic,
		"2001:4860:4860::8888":   ReasonPublic,
		"2606:4700:4700::1111":   ReasonPublic,
		"127.0.0.1":              ReasonLoopback,
		"127.255.255.254":        ReasonLoopback,
		"::1":                    ReasonLoopback,
		"0.0.0.0":                ReasonUnspecified,
		"::":                     ReasonUnspecified,
		"10.1.2.3":               ReasonPrivate,
		"172.16.0.1":             ReasonPrivate,
		"172.31.255.255":         ReasonPrivate,
		"192.168.1.1":            ReasonPrivate,
		"100.64.0.1":             ReasonSharedAddress,
		"169.254.1.1":            ReasonLinkLocal,
		"169.254.169.254":        ReasonMetadata,
		"169.254.170.2":          ReasonMetadata,
		"100.100.100.200":        ReasonMetadata,
		"fd00:ec2::254":          ReasonMetadata,
		"fc00::1":                ReasonPrivate,
		"fd12:3456::1":           ReasonPrivate,
		"fe80::1":                ReasonLinkLocal,
		"ff02::1":                ReasonMulticast,
		"224.0.0.1":              ReasonMulticast,
		"240.0.0.1":              ReasonReserved,
		"255.255.255.255":        ReasonReserved,
		"192.0.2.1":              ReasonDocumentation,
		"2001:db8::1":            ReasonDocumentation,
		"198.18.0.1":             ReasonReserved,
		"::ffff:127.0.0.1":       ReasonLoopback,  // IPv4-mapped
		"::ffff:169.254.169.254": ReasonMetadata,  // IPv4-mapped metadata
		"::ffff:8.8.8.8":         ReasonPublic,    // IPv4-mapped public
		"64:ff9b::7f00:1":        ReasonLoopback,  // NAT64 of 127.0.0.1
		"64:ff9b::a9fe:a9fe":     ReasonMetadata,  // NAT64 of 169.254.169.254
		"2002:7f00:1::1":         ReasonLoopback,  // 6to4 of 127.0.0.1
		"2002:0808:0808::1":      ReasonPublic,    // 6to4 of 8.8.8.8
		"2001:0:4136:e378::1":    ReasonReserved,  // Teredo
		"::127.0.0.1":            ReasonReserved,  // deprecated IPv4-compatible
		"4000::1":                ReasonReserved,  // outside 2000::/3
		"fe80::1%eth0":           ReasonLinkLocal, // zoned
	}
	for in, want := range cases {
		ip, err := netip.ParseAddr(in)
		if err != nil {
			t.Fatalf("parse %s: %v", in, err)
		}
		if got := Classify(ip); got != want {
			t.Errorf("Classify(%s) = %q, want %q", in, got, want)
		}
	}
	if Classify(netip.Addr{}) != ReasonInvalid {
		t.Error("zero Addr must be invalid")
	}
}

func TestCheckHostname(t *testing.T) {
	blocked := []string{"localhost", "LOCALHOST.", "foo.localhost", "metadata.google.internal", "metadata", "printer.local", "db.internal", "router.lan", "intranet", ""}
	for _, h := range blocked {
		if err := CheckHostname(h); !errors.Is(err, ErrBlocked) {
			t.Errorf("CheckHostname(%q) = %v, want blocked", h, err)
		}
	}
	for _, h := range []string{"example.com", "sg.google.com", "a.b.c.example.co.uk"} {
		if err := CheckHostname(h); err != nil {
			t.Errorf("CheckHostname(%q) = %v", h, err)
		}
	}
}

func TestPolicyPorts(t *testing.T) {
	p := DefaultPolicy()
	for _, port := range []int{80, 443} {
		if err := p.CheckPort(port); err != nil {
			t.Errorf("port %d: %v", port, err)
		}
	}
	for _, port := range []int{22, 25, 6379, 8080, 0} {
		if err := p.CheckPort(port); !errors.Is(err, ErrBlocked) {
			t.Errorf("port %d should be blocked", port)
		}
	}
}

func staticResolver(addrs ...string) ResolveFunc {
	return func(context.Context, string) ([]netip.Addr, error) {
		var out []netip.Addr
		for _, a := range addrs {
			out = append(out, netip.MustParseAddr(a))
		}
		return out, nil
	}
}

func TestDialerBlocksPrivateResolution(t *testing.T) {
	// A public-looking name that resolves to internal addresses (the classic
	// SSRF / DNS-rebinding setup) must never be dialled.
	for _, addr := range []string{"127.0.0.1", "10.0.0.5", "169.254.169.254", "::1", "fd00:ec2::254", "0.0.0.0"} {
		d := &Dialer{Policy: DefaultPolicy(), Resolve: staticResolver(addr)}
		_, err := d.DialContext(context.Background(), "tcp", "evil.example.com:443")
		if !errors.Is(err, ErrBlocked) {
			t.Errorf("resolution to %s: got %v, want ErrBlocked", addr, err)
		}
	}
}

func TestDialerFiltersMixedResolution(t *testing.T) {
	d := &Dialer{Policy: DefaultPolicy(), Resolve: staticResolver("127.0.0.1", "93.184.216.34", "10.0.0.1")}
	addrs, err := d.SafeAddrs(context.Background(), "mixed.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) != 1 || addrs[0].String() != "93.184.216.34" {
		t.Fatalf("got %v", addrs)
	}
}

func TestDialerBlocksLiteralsNamesAndPorts(t *testing.T) {
	d := &Dialer{Policy: DefaultPolicy(), Resolve: staticResolver("93.184.216.34")}
	ctx := context.Background()
	for _, addr := range []string{"127.0.0.1:80", "[::1]:443", "169.254.169.254:80", "localhost:80", "metadata.google.internal:80", "example.com:22", "[::ffff:127.0.0.1]:80"} {
		if _, err := d.DialContext(ctx, "tcp", addr); !errors.Is(err, ErrBlocked) {
			t.Errorf("%s: got %v, want ErrBlocked", addr, err)
		}
	}
	if _, err := d.DialContext(ctx, "udp", "example.com:443"); !errors.Is(err, ErrBlocked) {
		t.Errorf("udp should be blocked: %v", err)
	}
}

func TestControlHookRevalidates(t *testing.T) {
	d := &Dialer{Policy: DefaultPolicy()}
	if err := d.control("tcp4", "127.0.0.1:443", nil); !errors.Is(err, ErrBlocked) {
		t.Errorf("control should block loopback: %v", err)
	}
	if err := d.control("tcp4", "8.8.8.8:22", nil); !errors.Is(err, ErrBlocked) {
		t.Errorf("control should block port 22: %v", err)
	}
	if err := d.control("tcp4", "8.8.8.8:443", nil); err != nil {
		t.Errorf("control should allow public 443: %v", err)
	}
}

func TestDialAllowedByTestPrefix(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	p := &Policy{AllowedPorts: []int{port}, AllowPrefixes: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, AllowInternalNames: true}
	d := &Dialer{Policy: p, Resolve: staticResolver("127.0.0.1")}
	conn, err := d.DialContext(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("allowed dial failed: %v", err)
	}
	conn.Close()

	// Without the allowance the same dial is refused before connecting.
	d.Policy = &Policy{AllowedPorts: []int{port}}
	if _, err := d.DialContext(context.Background(), "tcp", ln.Addr().String()); !errors.Is(err, ErrBlocked) {
		t.Fatalf("expected block, got %v", err)
	}
}
