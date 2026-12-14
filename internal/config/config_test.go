package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func envMap(m map[string]string) LookupEnvFunc {
	return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
}

func TestDefaults(t *testing.T) {
	c, err := LoadWithEnv("", envMap(nil))
	if err != nil {
		t.Fatal(err)
	}
	if c.Server.Host != "127.0.0.1" || c.Server.Port != 8080 {
		t.Errorf("default bind %s:%d", c.Server.Host, c.Server.Port)
	}
	if !c.Providers.IPAPI.Enabled || len(c.Providers.Order) != 1 || c.Providers.Order[0] != "ipapi" || c.Providers.IPAPI.RateLimit != "45/1m" {
		t.Errorf("unexpected provider defaults: %+v", c.Providers)
	}
	if c.PrivateAccess() {
		t.Error("no keys: should be public on loopback")
	}
	if err := c.CheckExposure(); err != nil {
		t.Errorf("loopback exposure: %v", err)
	}
}

func TestEnvOverrides(t *testing.T) {
	c, err := LoadWithEnv("", envMap(map[string]string{
		"ROUTELOOKUP_HOST":    "0.0.0.0",
		"ROUTELOOKUP_PORT":    "9090",
		"ROUTELOOKUP_API_KEY": "aaaaaaaaaaaaaaaa1, bbbbbbbbbbbbbbbb2",
		"IPAPI_ENABLED":       "false",
		"IPAPI_KEY":           "pro-123",
		"IPAPI_TIMEOUT":       "2s",
		"LOOKUP_TIMEOUT":      "7s",
		"CACHE_ENABLED":       "false",
		"CACHE_TTL":           "1m",
		"SSL_ENABLED":         "false",
		"HTTP_ENABLED":        "false",
		"DNS_SERVERS":         "1.1.1.1,[2606:4700::1111]:53",
		"PROVIDER_STRATEGY":   "fallback",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if c.Server.Host != "0.0.0.0" || c.Server.Port != 9090 || len(c.Server.APIKeys) != 2 {
		t.Errorf("server: %+v", c.Server)
	}
	if c.Providers.IPAPI.Enabled || c.Providers.IPAPI.APIKey.Value() != "pro-123" {
		t.Error("provider env not applied")
	}
	if c.Providers.IPAPI.Timeout.D() != 2*time.Second || c.Lookup.Timeout.D() != 7*time.Second {
		t.Error("durations not applied")
	}
	if c.Cache.Enabled || c.Cache.TTL.D() != time.Minute || c.Lookup.SSL || c.Lookup.HTTP {
		t.Error("toggles not applied")
	}
	if len(c.DNS.Servers) != 2 || c.Providers.Strategy != "fallback" {
		t.Errorf("dns/strategy: %v %s", c.DNS.Servers, c.Providers.Strategy)
	}
	if !c.PrivateAccess() {
		t.Error("API keys configured: access should be private")
	}
	if err := c.CheckExposure(); err != nil {
		t.Errorf("exposure with key: %v", err)
	}
}

func TestInvalidEnv(t *testing.T) {
	for k, v := range map[string]string{
		"ROUTELOOKUP_PORT":   "abc",
		"CACHE_ENABLED":      "maybe",
		"LOOKUP_TIMEOUT":     "soon",
		"PROVIDER_STRATEGY":  "random",
		"IPAPI_RATE_LIMIT":   "45 per minute",
		"DNS_SERVERS":        "dns.google",
		"ROUTELOOKUP_ACCESS": "private",
		"PROVIDER_ORDER":     "ipapi,ipinfo",
	} {
		if _, err := LoadWithEnv("", envMap(map[string]string{k: v})); err == nil {
			t.Errorf("%s=%q should fail", k, v)
		}
	}
	if _, err := LoadWithEnv("", envMap(map[string]string{"ROUTELOOKUP_API_KEY": "short"})); err == nil {
		t.Error("short API key should fail")
	}
}

func TestExposureGuard(t *testing.T) {
	c := Default()
	c.Server.Host = "0.0.0.0"
	if err := c.CheckExposure(); err == nil {
		t.Fatal("public bind without key must be refused")
	}
	c.Server.AllowPublic = true
	if err := c.CheckExposure(); err != nil {
		t.Fatalf("explicit allow: %v", err)
	}
	for _, h := range []string{"127.0.0.1", "localhost", "::1", "[::1]"} {
		if !IsLoopbackHost(h) {
			t.Errorf("%s should be loopback", h)
		}
	}
}

func TestConfigFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	if err := os.WriteFile(path, []byte(`
server:
  port: 9999
lookup:
  timeout: 3s
  http: false
providers:
  order: [ipapi]
  ipapi:
    enabled: true
    api_key: from-file
`), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := LoadWithEnv(path, envMap(map[string]string{"ROUTELOOKUP_PORT": "7000"}))
	if err != nil {
		t.Fatal(err)
	}
	if c.Server.Port != 7000 {
		t.Error("env must override file")
	}
	if c.Lookup.Timeout.D() != 3*time.Second || c.Lookup.HTTP || c.Providers.Order[0] != "ipapi" || c.Providers.IPAPI.APIKey.Value() != "from-file" {
		t.Errorf("file values not applied: %+v", c.Providers)
	}

	if err := os.WriteFile(path, []byte("server:\n  bogus: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadWithEnv(path, envMap(nil)); err == nil {
		t.Error("unknown keys must be rejected")
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadWithEnv(path, envMap(nil)); err != nil {
		t.Errorf("empty file: %v", err)
	}
}

func TestExampleConfigParses(t *testing.T) {
	path := filepath.Join("..", "..", "configs", "config.example.yaml")
	if _, err := os.Stat(path); err != nil {
		t.Skip("example config not present")
	}
	if _, err := LoadWithEnv(path, envMap(nil)); err != nil {
		t.Fatalf("example config: %v", err)
	}
}

func TestSecretRedaction(t *testing.T) {
	s := Secret("super-secret-value")
	for _, out := range []string{s.String(), fmt.Sprintf("%v", s), fmt.Sprintf("%#v", s)} {
		if strings.Contains(out, "super-secret") {
			t.Errorf("secret leaked: %q", out)
		}
	}
	c := Default()
	c.Providers.IPAPI.APIKey = s
	b, _ := json.Marshal(c)
	if strings.Contains(string(b), "super-secret") {
		t.Error("secret leaked in JSON")
	}
	if fmt.Sprintf("%+v", c.Providers.IPAPI) == "" || strings.Contains(fmt.Sprintf("%+v", c.Providers.IPAPI), "super-secret") {
		t.Error("secret leaked in struct formatting")
	}
}

func TestParseRate(t *testing.T) {
	n, per, err := ParseRate("45/1m")
	if err != nil || n != 45 || per != time.Minute {
		t.Errorf("got %d %s %v", n, per, err)
	}
	if n, _, err := ParseRate(""); err != nil || n != 0 {
		t.Error("empty should be unlimited")
	}
	for _, bad := range []string{"45", "x/1m", "45/x", "-1/1m", "5/0s"} {
		if _, _, err := ParseRate(bad); err == nil {
			t.Errorf("%q should fail", bad)
		}
	}
}

func TestNormalizeDNSServer(t *testing.T) {
	for in, want := range map[string]string{"1.1.1.1": "1.1.1.1:53", "1.1.1.1:5353": "1.1.1.1:5353", "2606:4700::1111": "[2606:4700::1111]:53", "[::1]:53": "[::1]:53"} {
		got, err := NormalizeDNSServer(in)
		if err != nil || got != want {
			t.Errorf("%s -> %s %v", in, got, err)
		}
	}
}
