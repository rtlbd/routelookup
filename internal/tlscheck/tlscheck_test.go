package tlscheck

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/rtlbd/routelookup/internal/netsafe"
)

func setup(t *testing.T) (*httptest.Server, int, *netsafe.Policy) {
	t.Helper()
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	_, p, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(p)
	pol := &netsafe.Policy{AllowedPorts: []int{port}, AllowPrefixes: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}}
	return srv, port, pol
}

var loopback = []netip.Addr{netip.MustParseAddr("127.0.0.1")}

func TestTrustedCertificate(t *testing.T) {
	srv, port, pol := setup(t)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	c := &Checker{Dialer: &netsafe.Dialer{Policy: pol}, Timeout: 3 * time.Second, Roots: pool}
	// The httptest certificate is issued for example.com.
	info, err := c.CheckPort(context.Background(), "example.com", loopback, port)
	if err != nil {
		t.Fatal(err)
	}
	if !info.Trusted || !info.HostnameMatch || info.VerificationError != "" {
		t.Errorf("trust: %+v", info)
	}
	if info.TLSVersion == "" || info.CipherSuite == "" || len(info.Chain) == 0 || info.Chain[0].FingerprintSHA256 == "" {
		t.Errorf("details: %+v", info)
	}
	if info.IP != "127.0.0.1" || info.ExpirationStatus == "" {
		t.Errorf("ip/status: %s %s", info.IP, info.ExpirationStatus)
	}
}

func TestUntrustedAndMismatchedReported(t *testing.T) {
	_, port, pol := setup(t)
	c := &Checker{Dialer: &netsafe.Dialer{Policy: pol}, Timeout: 3 * time.Second, Roots: x509.NewCertPool()}
	info, err := c.CheckPort(context.Background(), "other.example.org", loopback, port)
	if err != nil {
		t.Fatal(err)
	}
	if info.Trusted || info.HostnameMatch || info.VerificationError == "" {
		t.Errorf("should be untrusted and mismatched: %+v", info)
	}
}

func TestExpiryStatus(t *testing.T) {
	srv, port, pol := setup(t)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	future := srv.Certificate().NotAfter.Add(24 * time.Hour)
	c := &Checker{Dialer: &netsafe.Dialer{Policy: pol}, Roots: pool, Now: func() time.Time { return future }}
	info, err := c.CheckPort(context.Background(), "example.com", loopback, port)
	if err != nil {
		t.Fatal(err)
	}
	if !info.Expired || info.ExpirationStatus != "expired" || info.Trusted {
		t.Errorf("expiry: %+v", info)
	}
}

func TestBlockedByDefaultPolicy(t *testing.T) {
	_, port, _ := setup(t)
	c := &Checker{Dialer: &netsafe.Dialer{Policy: netsafe.DefaultPolicy()}}
	if _, err := c.CheckPort(context.Background(), "example.com", loopback, 443); !errors.Is(err, netsafe.ErrBlocked) {
		t.Errorf("loopback must be blocked: %v", err)
	}
	if _, err := c.CheckPort(context.Background(), "example.com", loopback, port); !errors.Is(err, netsafe.ErrBlocked) {
		t.Errorf("non-443 port must be blocked: %v", err)
	}
	if _, err := c.Check(context.Background(), "localhost", nil); !errors.Is(err, netsafe.ErrBlocked) {
		t.Errorf("localhost must be blocked: %v", err)
	}
}
