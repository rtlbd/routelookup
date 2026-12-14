package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/rtlbd/routelookup/internal/api"
	"github.com/rtlbd/routelookup/internal/config"
	"github.com/rtlbd/routelookup/internal/lookup"
	"github.com/rtlbd/routelookup/internal/testutil"
)

const testKey = "test-api-key-0123456789"

type harness struct {
	t   *testing.T
	srv *httptest.Server
	env *testutil.Env
	log *bytes.Buffer
}

func newHarness(t *testing.T, mutate func(*config.Config)) *harness {
	t.Helper()
	env := testutil.NewEnv(t, func(c *config.Config) {
		c.Lookup.SSL, c.Lookup.HTTP = false, false
		c.Server.RateLimit = 1000
		c.Server.RateBurst = 1000
		if mutate != nil {
			mutate(c)
		}
	})
	logBuf := &bytes.Buffer{}
	log := slog.New(slog.NewJSONHandler(logBuf, nil))
	eng, err := lookup.New(env.Config, append(env.EngineOptions(false), lookup.WithLogger(log))...)
	if err != nil {
		t.Fatal(err)
	}
	s := api.New(env.Config, eng, log)
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	return &harness{t: t, srv: srv, env: env, log: logBuf}
}

func (h *harness) do(method, path, body string, hdr map[string]string) (*http.Response, map[string]any) {
	h.t.Helper()
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req, _ := http.NewRequest(method, h.srv.URL+path, rdr)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	return resp, m
}

func errCode(m map[string]any) string {
	if e, ok := m["error"].(map[string]any); ok {
		s, _ := e["code"].(string)
		return s
	}
	return ""
}

func TestHealthReadyOpenAPI(t *testing.T) {
	h := newHarness(t, nil)
	resp, m := h.do("GET", "/health", "", nil)
	if resp.StatusCode != 200 || m["status"] != "ok" {
		t.Errorf("health %d %v", resp.StatusCode, m)
	}
	resp, m = h.do("GET", "/ready", "", nil)
	if resp.StatusCode != 200 || m["status"] != "ready" {
		t.Errorf("ready %d %v", resp.StatusCode, m)
	}
	resp, _ = h.do("GET", "/openapi.yaml", "", nil)
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "application/yaml" {
		t.Errorf("openapi %d", resp.StatusCode)
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" || resp.Header.Get("X-Request-ID") == "" {
		t.Error("security headers / request id missing")
	}
}

func TestLookupEndpoints(t *testing.T) {
	h := newHarness(t, nil)
	resp, m := h.do("GET", "/api/v1/lookup/93.184.216.34", "", nil)
	if resp.StatusCode != 200 || m["success"] != true || m["type"] != "ipv4" {
		t.Fatalf("ip lookup %d %v", resp.StatusCode, m)
	}
	data := m["data"].(map[string]any)
	if len(data["geo"].([]any)) != 1 {
		t.Errorf("geo %v", data["geo"])
	}
	if meta := m["meta"].(map[string]any); meta["request_id"] == "" {
		t.Error("request id missing in meta")
	}

	resp, m = h.do("GET", "/api/v1/lookup/2606:2800:220:1:248:1893:25c8:1946", "", nil)
	if resp.StatusCode != 200 || m["type"] != "ipv6" {
		t.Errorf("ipv6 lookup %d %v", resp.StatusCode, m)
	}

	resp, m = h.do("GET", "/api/v1/lookup/www.example.com?geo=false", "", nil)
	if resp.StatusCode != 200 || m["type"] != "subdomain" {
		t.Fatalf("hostname lookup %d %v", resp.StatusCode, m)
	}
	data = m["data"].(map[string]any)
	if len(data["geo"].([]any)) != 0 || data["dns"] == nil {
		t.Errorf("geo override ignored or dns missing: %v", data)
	}

	resp, m = h.do("POST", "/api/v1/lookup", `{"target":"example.com","options":{"dns":true,"geo":false,"asn":false,"reverse_dns":false,"ssl":false,"http":false}}`, nil)
	if resp.StatusCode != 200 || m["success"] != true {
		t.Fatalf("post %d %v", resp.StatusCode, m)
	}
	if opts := m["meta"].(map[string]any)["options"].(map[string]any); opts["geo"] != false || opts["dns"] != true {
		t.Errorf("options %v", opts)
	}
}

func TestSpecializedEndpoints(t *testing.T) {
	h := newHarness(t, nil)
	resp, _ := h.do("GET", "/api/v1/ip/93.184.216.34", "", nil)
	if resp.StatusCode != 200 {
		t.Errorf("ip %d", resp.StatusCode)
	}
	resp, m := h.do("GET", "/api/v1/ip/example.com", "", nil)
	if resp.StatusCode != 400 || errCode(m) != "INVALID_TARGET" {
		t.Errorf("ip endpoint must reject hostnames: %d %v", resp.StatusCode, m)
	}
	resp, _ = h.do("GET", "/api/v1/hostname/8.8.8.8", "", nil)
	if resp.StatusCode != 400 {
		t.Errorf("hostname endpoint must reject IPs: %d", resp.StatusCode)
	}
	resp, m = h.do("GET", "/api/v1/hostname/example.com", "", nil)
	if resp.StatusCode != 200 || m["data"].(map[string]any)["dns"] == nil {
		t.Errorf("hostname %d %v", resp.StatusCode, m)
	}
	resp, m = h.do("GET", "/api/v1/dns/example.com", "", nil)
	data := m["data"].(map[string]any)
	if resp.StatusCode != 200 || data["dns"] == nil || len(data["geo"].([]any)) != 0 || len(m["meta"].(map[string]any)["providers"].([]any)) != 0 {
		t.Errorf("dns endpoint must only do DNS: %d %v", resp.StatusCode, data)
	}
	resp, m = h.do("GET", "/api/v1/reverse/93.184.216.34", "", nil)
	data = m["data"].(map[string]any)
	rd := data["reverse_dns"].([]any)
	if resp.StatusCode != 200 || len(rd) != 1 || len(data["geo"].([]any)) != 0 {
		t.Errorf("reverse %d %v", resp.StatusCode, data)
	}
	if names := rd[0].(map[string]any)["names"].([]any); len(names) != 1 || names[0] != "example.com" {
		t.Errorf("ptr %v", names)
	}
}

func TestErrorStatuses(t *testing.T) {
	h := newHarness(t, nil)
	cases := []struct {
		method, path, body string
		status             int
		code               string
	}{
		{"GET", "/api/v1/lookup/nope.example.com", "", 404, "NXDOMAIN"},
		{"GET", "/api/v1/lookup/bad_host!", "", 400, "INVALID_TARGET"},
		{"GET", "/api/v1/lookup/8.8.8.8?ssl=maybe", "", 400, "INVALID_OPTIONS"},
		{"POST", "/api/v1/lookup", `{"target":""}`, 400, "INVALID_TARGET"},
		{"POST", "/api/v1/lookup", `{"target":"x.com","extra":1}`, 400, "INVALID_JSON"},
		{"POST", "/api/v1/lookup", `not json`, 400, "INVALID_JSON"},
		{"POST", "/api/v1/lookup", `{"target":"a.com"}{"target":"b.com"}`, 400, "INVALID_JSON"},
		{"GET", "/api/v1/nothing", "", 404, "NOT_FOUND"},
	}
	for _, c := range cases {
		resp, m := h.do(c.method, c.path, c.body, nil)
		if resp.StatusCode != c.status || errCode(m) != c.code || m["success"] != false {
			t.Errorf("%s %s: %d %v", c.method, c.path, resp.StatusCode, m)
		}
	}
	resp, _ := h.do("PUT", "/api/v1/lookup", "", nil)
	if resp.StatusCode != 405 && resp.StatusCode != 404 {
		t.Errorf("PUT should be rejected, got %d", resp.StatusCode)
	}
	resp, _ = h.do("POST", "/api/v1/lookup", "", map[string]string{"Content-Type": "text/plain"})
	if resp.StatusCode != 415 && resp.StatusCode != 400 {
		t.Errorf("wrong content-type: %d", resp.StatusCode)
	}
}

func TestBodyLimit(t *testing.T) {
	h := newHarness(t, func(c *config.Config) { c.Server.MaxBodyBytes = 1024 })
	big := `{"target":"` + strings.Repeat("a", 5000) + `"}`
	resp, m := h.do("POST", "/api/v1/lookup", big, nil)
	if resp.StatusCode != 413 || errCode(m) != "BODY_TOO_LARGE" {
		t.Errorf("%d %v", resp.StatusCode, m)
	}
}

func TestBatch(t *testing.T) {
	h := newHarness(t, func(c *config.Config) { c.Server.MaxBatch = 3 })
	resp, m := h.do("POST", "/api/v1/batch", `{"targets":["93.184.216.34","example.com","nope.example.com"],"options":{"geo":false}}`, nil)
	if resp.StatusCode != 200 || m["success"] != true {
		t.Fatalf("%d %v", resp.StatusCode, m)
	}
	meta := m["meta"].(map[string]any)
	if meta["count"].(float64) != 3 || meta["succeeded"].(float64) != 2 || meta["failed"].(float64) != 1 {
		t.Errorf("meta %v", meta)
	}
	results := m["results"].([]any)
	if results[2].(map[string]any)["error"].(map[string]any)["code"] != "NXDOMAIN" {
		t.Errorf("third result %v", results[2])
	}
	resp, m = h.do("POST", "/api/v1/batch", `{"targets":["a.com","b.com","c.com","d.com"]}`, nil)
	if resp.StatusCode != 413 || errCode(m) != "BATCH_TOO_LARGE" {
		t.Errorf("too large: %d %v", resp.StatusCode, m)
	}
	resp, _ = h.do("POST", "/api/v1/batch", `{"targets":[]}`, nil)
	if resp.StatusCode != 400 {
		t.Errorf("empty batch: %d", resp.StatusCode)
	}
}

func TestAuthentication(t *testing.T) {
	h := newHarness(t, func(c *config.Config) { c.Server.APIKeys = []config.Secret{testKey} })
	resp, m := h.do("GET", "/api/v1/lookup/93.184.216.34", "", nil)
	if resp.StatusCode != 401 || errCode(m) != "UNAUTHORIZED" || resp.Header.Get("WWW-Authenticate") == "" {
		t.Errorf("missing key: %d %v", resp.StatusCode, m)
	}
	resp, _ = h.do("GET", "/api/v1/lookup/93.184.216.34", "", map[string]string{"X-API-Key": "wrong-key-wrong-key"})
	if resp.StatusCode != 401 {
		t.Errorf("wrong key: %d", resp.StatusCode)
	}
	resp, _ = h.do("GET", "/api/v1/lookup/93.184.216.34?api_key="+testKey, "", nil)
	if resp.StatusCode != 401 {
		t.Errorf("query-string keys must not be accepted: %d", resp.StatusCode)
	}
	resp, _ = h.do("GET", "/api/v1/lookup/93.184.216.34", "", map[string]string{"X-API-Key": testKey})
	if resp.StatusCode != 200 {
		t.Errorf("valid header key: %d", resp.StatusCode)
	}
	resp, _ = h.do("GET", "/api/v1/lookup/93.184.216.34", "", map[string]string{"Authorization": "Bearer " + testKey})
	if resp.StatusCode != 200 {
		t.Errorf("valid bearer: %d", resp.StatusCode)
	}
	resp, _ = h.do("GET", "/health", "", nil)
	if resp.StatusCode != 200 {
		t.Errorf("health must stay public: %d", resp.StatusCode)
	}
	// Cache purge needs authentication.
	resp, _ = h.do("DELETE", "/api/v1/cache", "", map[string]string{"X-API-Key": testKey})
	if resp.StatusCode != 200 {
		t.Errorf("purge: %d", resp.StatusCode)
	}
	// The audit log never contains the key.
	if strings.Contains(h.log.String(), testKey) {
		t.Fatal("API key leaked into logs")
	}
	if !strings.Contains(h.log.String(), `"api_key_id"`) {
		t.Error("audit log should record key id")
	}
}

func TestCachePurgeForbiddenWhenPublic(t *testing.T) {
	h := newHarness(t, nil)
	resp, m := h.do("DELETE", "/api/v1/cache", "", nil)
	if resp.StatusCode != 403 || errCode(m) != "FORBIDDEN" {
		t.Errorf("%d %v", resp.StatusCode, m)
	}
}

func TestRateLimit(t *testing.T) {
	h := newHarness(t, func(c *config.Config) {
		c.Server.RateLimit = 60
		c.Server.RateBurst = 3
	})
	ok := 0
	var last *http.Response
	for i := 0; i < 5; i++ {
		resp, m := h.do("GET", "/api/v1/dns/example.com", "", nil)
		last = resp
		if resp.StatusCode == 200 {
			ok++
		} else if resp.StatusCode != 429 || errCode(m) != "RATE_LIMITED" {
			t.Fatalf("unexpected %d %v", resp.StatusCode, m)
		}
	}
	if ok != 3 || last.Header.Get("Retry-After") == "" || last.Header.Get("X-RateLimit-Limit") != "60" {
		t.Errorf("ok=%d headers=%v", ok, last.Header)
	}
	resp, _ := h.do("GET", "/health", "", nil)
	if resp.StatusCode != 200 {
		t.Error("health must not be rate limited")
	}
}

func TestBatchConsumesRateLimit(t *testing.T) {
	h := newHarness(t, func(c *config.Config) {
		c.Server.RateLimit = 60
		c.Server.RateBurst = 3
	})
	resp, m := h.do("POST", "/api/v1/batch", `{"targets":["a.example.com","b.example.com","c.example.com","d.example.com"]}`, nil)
	if resp.StatusCode != 429 {
		t.Errorf("batch of 4 with burst 3 must be limited: %d %v", resp.StatusCode, m)
	}
}

func TestCORS(t *testing.T) {
	h := newHarness(t, func(c *config.Config) { c.Server.CORSOrigins = []string{"https://app.example.org"} })
	resp, _ := h.do("OPTIONS", "/api/v1/lookup", "", map[string]string{"Origin": "https://app.example.org", "Access-Control-Request-Method": "POST"})
	if resp.StatusCode != 204 || resp.Header.Get("Access-Control-Allow-Origin") != "https://app.example.org" {
		t.Errorf("preflight %d %v", resp.StatusCode, resp.Header)
	}
	resp, _ = h.do("GET", "/health", "", map[string]string{"Origin": "https://evil.example.net"})
	if resp.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Error("unlisted origin must not be allowed")
	}
}

func TestServerRefusesPublicBindWithoutKey(t *testing.T) {
	c := config.Default()
	c.Server.Host = "0.0.0.0"
	eng, _ := lookup.New(c)
	if err := api.New(c, eng, nil).ListenAndServe(context.Background(), nil); err == nil {
		t.Fatal("expected refusal")
	}
}

func TestGracefulShutdown(t *testing.T) {
	c := config.Default()
	c.Server.ShutdownTimeout = config.Duration(2 * time.Second)
	eng, _ := lookup.New(c)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- api.New(c, eng, nil).ListenAndServe(ctx, ln) }()
	url := "http://" + ln.Addr().String() + "/health"
	var resp *http.Response
	for i := 0; i < 50; i++ {
		if resp, err = http.Get(url); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("server not up: %v", err)
	}
	resp.Body.Close()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("shutdown error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown timed out")
	}
}
