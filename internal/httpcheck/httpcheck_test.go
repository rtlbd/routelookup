package httpcheck

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rtlbd/routelookup/internal/netsafe"
)

func port(t *testing.T, s *httptest.Server) int {
	t.Helper()
	_, p, _ := net.SplitHostPort(s.Listener.Addr().String())
	n, _ := strconv.Atoi(p)
	return n
}

// resolver maps names to fixed addresses.
func resolver(m map[string]string) netsafe.ResolveFunc {
	return func(_ context.Context, host string) ([]netip.Addr, error) {
		if a, ok := m[host]; ok {
			return []netip.Addr{netip.MustParseAddr(a)}, nil
		}
		return nil, errors.New("no such host")
	}
}

func testChecker(t *testing.T, httpSrv, httpsSrv *httptest.Server, names map[string]string) *Checker {
	t.Helper()
	pol := &netsafe.Policy{
		AllowedPorts:  []int{port(t, httpSrv), port(t, httpsSrv)},
		AllowPrefixes: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
	}
	pool := x509.NewCertPool()
	pool.AddCert(httpsSrv.Certificate())
	return &Checker{
		Dialer:       &netsafe.Dialer{Policy: pol, Resolve: resolver(names), Timeout: 2 * time.Second},
		Timeout:      3 * time.Second,
		MaxRedirects: 5,
		RootCAs:      pool,
		HTTPPort:     port(t, httpSrv),
		HTTPSPort:    port(t, httpsSrv),
	}
}

func TestCheckHTTPSAndRedirect(t *testing.T) {
	httpsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "test-server")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Add("Set-Cookie", "session=secret")
		w.WriteHeader(http.StatusOK)
	}))
	defer httpsSrv.Close()
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://example.com:"+strconv.Itoa(port(t, httpsSrv))+"/", http.StatusMovedPermanently)
	}))
	defer httpSrv.Close()

	c := testChecker(t, httpSrv, httpsSrv, map[string]string{"example.com": "127.0.0.1"})
	info, err := c.Check(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if !info.HTTPSAvailable || info.StatusCode != 200 || info.Server != "test-server" || !strings.HasPrefix(info.ContentType, "text/html") {
		t.Errorf("info %+v", info)
	}
	if info.HTTPRedirectsHTTPS == nil || !*info.HTTPRedirectsHTTPS {
		t.Error("http should redirect to https")
	}
	if len(info.HTTP.Redirects) != 1 || info.HTTP.Redirects[0].StatusCode != 301 {
		t.Errorf("redirects %+v", info.HTTP.Redirects)
	}
	if _, ok := info.HTTPS.Headers["Set-Cookie"]; ok {
		t.Error("Set-Cookie must not be reported")
	}
}

func TestRedirectToInternalTargetsBlocked(t *testing.T) {
	var target string
	httpsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target, http.StatusFound)
	}))
	defer httpsSrv.Close()
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target, http.StatusFound)
	}))
	defer httpSrv.Close()

	c := testChecker(t, httpSrv, httpsSrv, map[string]string{
		"example.com":        "127.0.0.1",
		"rebind.example.com": "10.0.0.7", // public name, private address
	})
	p := strconv.Itoa(port(t, httpSrv))
	for _, tgt := range []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://[::1]:" + p + "/",
		"http://localhost:" + p + "/",
		"http://metadata.google.internal/",
		"http://rebind.example.com:" + p + "/",
		"http://example.com:22/",
		"file:///etc/passwd",
		"gopher://example.com/",
		"http://user:pass@example.com:" + p + "/",
	} {
		target = tgt
		info, _ := c.Check(context.Background(), "example.com")
		for _, pr := range []*Probe{info.HTTPS, info.HTTP} {
			if pr.Error == "" || pr.StatusCode != 0 {
				t.Errorf("redirect to %s was followed: %+v", tgt, pr)
			}
		}
	}
}

func TestDefaultPolicyBlocksLoopbackTargets(t *testing.T) {
	c := &Checker{Dialer: &netsafe.Dialer{Policy: netsafe.DefaultPolicy(), Resolve: resolver(map[string]string{"evil.example.com": "127.0.0.1"})}, Timeout: time.Second}
	if _, err := c.Check(context.Background(), "localhost"); !errors.Is(err, netsafe.ErrBlocked) {
		t.Errorf("localhost: %v", err)
	}
	info, err := c.Check(context.Background(), "evil.example.com")
	if err == nil || !strings.Contains(info.HTTPS.Error, "blocked") || !strings.Contains(info.HTTP.Error, "blocked") {
		t.Errorf("evil.example.com -> 127.0.0.1 must be blocked: %v %+v", err, info)
	}
}

func TestTooManyRedirects(t *testing.T) {
	var self string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, self, http.StatusFound)
	}))
	defer srv.Close()
	tls := httptest.NewTLSServer(http.NotFoundHandler())
	defer tls.Close()
	self = "http://example.com:" + strconv.Itoa(port(t, srv)) + "/loop"
	c := testChecker(t, srv, tls, map[string]string{"example.com": "127.0.0.1"})
	c.MaxRedirects = 2
	info, _ := c.Check(context.Background(), "example.com")
	if !strings.Contains(info.HTTP.Error, "redirects") || len(info.HTTP.Redirects) != 3 {
		t.Errorf("http probe %+v", info.HTTP)
	}
}
