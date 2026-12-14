// Package config loads RouteLookup configuration from defaults, an optional
// YAML file, and environment variables (in increasing order of precedence).
package config

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Duration is a time.Duration that unmarshals from strings such as "5s".
type Duration time.Duration

// UnmarshalYAML implements yaml.Unmarshaler.
func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	v, err := time.ParseDuration(n.Value)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", n.Value, err)
	}
	*d = Duration(v)
	return nil
}

// MarshalYAML implements yaml.Marshaler.
func (d Duration) MarshalYAML() (any, error) { return time.Duration(d).String(), nil }

// D returns the time.Duration value.
func (d Duration) D() time.Duration { return time.Duration(d) }

// Secret is a string that never prints its value.
type Secret string

func (s Secret) String() string {
	if s == "" {
		return ""
	}
	return "[REDACTED]"
}

// GoString implements fmt.GoStringer so %#v does not leak either.
func (s Secret) GoString() string { return s.String() }

// MarshalYAML redacts secrets when the config is dumped.
func (s Secret) MarshalYAML() (any, error) { return s.String(), nil }

// MarshalJSON redacts secrets when the config is dumped.
func (s Secret) MarshalJSON() ([]byte, error) { return []byte(strconv.Quote(s.String())), nil }

// Value returns the underlying secret. Call only where the secret is used.
func (s Secret) Value() string { return string(s) }

// Provider configures one external IP intelligence provider.
type Provider struct {
	Enabled bool     `yaml:"enabled"`
	APIKey  Secret   `yaml:"api_key"`
	Timeout Duration `yaml:"timeout"`
	// RateLimit is a local request budget such as "45/1m" or "1000/24h".
	// Empty or "0" disables the local limiter (the provider's own limit
	// responses are still honoured).
	RateLimit string `yaml:"rate_limit"`
	// BaseURL overrides the provider endpoint (tests, self-hosted mirrors).
	BaseURL string `yaml:"base_url"`
}

// Config is the full application configuration.
type Config struct {
	Server struct {
		Host string `yaml:"host"`
		Port int    `yaml:"port"`
		// AllowPublic must be true to bind a non-loopback address without an
		// API key configured.
		AllowPublic bool `yaml:"allow_public"`
		// Access is "auto" (private when API keys exist), "public" or "private".
		Access          string   `yaml:"access"`
		APIKeys         []Secret `yaml:"api_keys"`
		RateLimit       int      `yaml:"rate_limit"` // requests per minute per client; 0 disables
		RateBurst       int      `yaml:"rate_burst"`
		TrustProxy      bool     `yaml:"trust_proxy"` // honour X-Forwarded-For / X-Real-IP
		CORSOrigins     []string `yaml:"cors_origins"`
		MaxBodyBytes    int64    `yaml:"max_body_bytes"`
		MaxBatch        int      `yaml:"max_batch"`
		RequestTimeout  Duration `yaml:"request_timeout"`
		ShutdownTimeout Duration `yaml:"shutdown_timeout"`
	} `yaml:"server"`

	Lookup struct {
		Timeout     Duration `yaml:"timeout"`
		Concurrency int      `yaml:"concurrency"`
		MaxIPs      int      `yaml:"max_ips"`
		DNS         bool     `yaml:"dns"`
		Geo         bool     `yaml:"geo"`
		ASN         bool     `yaml:"asn"`
		ReverseDNS  bool     `yaml:"reverse_dns"`
		SSL         bool     `yaml:"ssl"`
		HTTP        bool     `yaml:"http"`
	} `yaml:"lookup"`

	DNS struct {
		Servers []string `yaml:"servers"`
		Timeout Duration `yaml:"timeout"`
	} `yaml:"dns"`

	SSL struct {
		Timeout Duration `yaml:"timeout"`
	} `yaml:"ssl"`

	HTTP struct {
		Timeout      Duration `yaml:"timeout"`
		MaxRedirects int      `yaml:"max_redirects"`
	} `yaml:"http"`

	Providers struct {
		// Strategy is "merge" (query all enabled providers and combine) or
		// "fallback" (stop at the first successful provider).
		Strategy string   `yaml:"strategy"`
		Order    []string `yaml:"order"`
		// CommercialUse disables providers whose free tier forbids
		// commercial use (ip-api.com without a Pro key).
		CommercialUse bool     `yaml:"commercial_use"`
		MaxRetries    int      `yaml:"max_retries"`
		IPAPI         Provider `yaml:"ipapi"`
		IPAPIIS       Provider `yaml:"ipapiis"`
		IPInfo        Provider `yaml:"ipinfo"`
	} `yaml:"providers"`

	Cache struct {
		Enabled     bool     `yaml:"enabled"`
		TTL         Duration `yaml:"ttl"`
		NegativeTTL Duration `yaml:"negative_ttl"`
		MaxEntries  int      `yaml:"max_entries"`
	} `yaml:"cache"`

	Log struct {
		Level  string `yaml:"level"`
		Format string `yaml:"format"` // json or text
	} `yaml:"log"`
}

// Default returns the built-in defaults.
func Default() *Config {
	c := &Config{}
	c.Server.Host = "127.0.0.1"
	c.Server.Port = 8080
	c.Server.Access = "auto"
	c.Server.RateLimit = 60
	c.Server.RateBurst = 20
	c.Server.MaxBodyBytes = 64 << 10
	c.Server.MaxBatch = 50
	c.Server.RequestTimeout = Duration(60 * time.Second)
	c.Server.ShutdownTimeout = Duration(15 * time.Second)

	c.Lookup.Timeout = Duration(20 * time.Second)
	c.Lookup.Concurrency = 8
	c.Lookup.MaxIPs = 32
	c.Lookup.DNS = true
	c.Lookup.Geo = true
	c.Lookup.ASN = true
	c.Lookup.ReverseDNS = true
	c.Lookup.SSL = true
	c.Lookup.HTTP = true

	c.DNS.Timeout = Duration(3 * time.Second)
	c.SSL.Timeout = Duration(8 * time.Second)
	c.HTTP.Timeout = Duration(10 * time.Second)
	c.HTTP.MaxRedirects = 5

	c.Providers.Strategy = "merge"
	c.Providers.Order = []string{"ipapiis", "ipapi", "ipinfo"}
	c.Providers.MaxRetries = 2
	c.Providers.IPAPI = Provider{Enabled: true, Timeout: Duration(5 * time.Second), RateLimit: "45/1m"}
	c.Providers.IPAPIIS = Provider{Enabled: true, Timeout: Duration(5 * time.Second), RateLimit: "1000/24h"}
	c.Providers.IPInfo = Provider{Enabled: false, Timeout: Duration(5 * time.Second)}

	c.Cache.Enabled = true
	c.Cache.TTL = Duration(10 * time.Minute)
	c.Cache.NegativeTTL = Duration(30 * time.Second)
	c.Cache.MaxEntries = 10000

	c.Log.Level = "info"
	c.Log.Format = "json"
	return c
}

// Load builds a Config from defaults, the YAML file at path (if non-empty),
// and environment variables. If path is empty, ROUTELOOKUP_CONFIG is used.
func Load(path string) (*Config, error) {
	return LoadWithEnv(path, os.LookupEnv)
}

// LookupEnvFunc matches os.LookupEnv.
type LookupEnvFunc func(string) (string, bool)

// LoadWithEnv is Load with an injectable environment (for tests).
func LoadWithEnv(path string, env LookupEnvFunc) (*Config, error) {
	c := Default()
	if path == "" {
		path, _ = env("ROUTELOOKUP_CONFIG")
	}
	if path != "" {
		f, err := os.Open(path)
		if err != nil {
			return nil, fmt.Errorf("read config: %w", err)
		}
		defer f.Close()
		dec := yaml.NewDecoder(f)
		dec.KnownFields(true)
		if err := dec.Decode(c); err != nil && !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("parse config %s: %w", path, err)
		}
	}
	if err := applyEnv(c, env); err != nil {
		return nil, err
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return c, nil
}

type envApplier struct {
	env  LookupEnvFunc
	errs []error
}

func (a *envApplier) str(key string, dst *string) {
	if v, ok := a.env(key); ok {
		*dst = strings.TrimSpace(v)
	}
}

func (a *envApplier) secret(key string, dst *Secret) {
	if v, ok := a.env(key); ok {
		*dst = Secret(strings.TrimSpace(v))
	}
}

func (a *envApplier) list(key string, dst *[]string) {
	if v, ok := a.env(key); ok {
		*dst = splitList(v)
	}
}

func (a *envApplier) boolean(key string, dst *bool) {
	if v, ok := a.env(key); ok && strings.TrimSpace(v) != "" {
		b, err := strconv.ParseBool(strings.TrimSpace(v))
		if err != nil {
			a.errs = append(a.errs, fmt.Errorf("%s: invalid boolean %q", key, v))
			return
		}
		*dst = b
	}
}

func (a *envApplier) integer(key string, dst *int) {
	if v, ok := a.env(key); ok && strings.TrimSpace(v) != "" {
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			a.errs = append(a.errs, fmt.Errorf("%s: invalid integer %q", key, v))
			return
		}
		*dst = n
	}
}

func (a *envApplier) int64(key string, dst *int64) {
	if v, ok := a.env(key); ok && strings.TrimSpace(v) != "" {
		n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		if err != nil {
			a.errs = append(a.errs, fmt.Errorf("%s: invalid integer %q", key, v))
			return
		}
		*dst = n
	}
}

func (a *envApplier) duration(key string, dst *Duration) {
	if v, ok := a.env(key); ok && strings.TrimSpace(v) != "" {
		d, err := time.ParseDuration(strings.TrimSpace(v))
		if err != nil {
			a.errs = append(a.errs, fmt.Errorf("%s: invalid duration %q", key, v))
			return
		}
		*dst = Duration(d)
	}
}

func (a *envApplier) provider(prefix string, p *Provider) {
	a.boolean(prefix+"_ENABLED", &p.Enabled)
	a.secret(prefix+"_KEY", &p.APIKey)
	a.duration(prefix+"_TIMEOUT", &p.Timeout)
	a.str(prefix+"_RATE_LIMIT", &p.RateLimit)
	a.str(prefix+"_BASE_URL", &p.BaseURL)
}

func applyEnv(c *Config, env LookupEnvFunc) error {
	a := &envApplier{env: env}
	a.str("ROUTELOOKUP_HOST", &c.Server.Host)
	a.integer("ROUTELOOKUP_PORT", &c.Server.Port)
	a.boolean("ROUTELOOKUP_ALLOW_PUBLIC", &c.Server.AllowPublic)
	a.str("ROUTELOOKUP_ACCESS", &c.Server.Access)
	if v, ok := env("ROUTELOOKUP_API_KEY"); ok {
		c.Server.APIKeys = nil
		for _, k := range splitList(v) {
			c.Server.APIKeys = append(c.Server.APIKeys, Secret(k))
		}
	}
	a.integer("ROUTELOOKUP_RATE_LIMIT", &c.Server.RateLimit)
	a.integer("ROUTELOOKUP_RATE_BURST", &c.Server.RateBurst)
	a.boolean("ROUTELOOKUP_TRUST_PROXY", &c.Server.TrustProxy)
	a.list("ROUTELOOKUP_CORS_ORIGINS", &c.Server.CORSOrigins)
	a.int64("ROUTELOOKUP_MAX_BODY_BYTES", &c.Server.MaxBodyBytes)
	a.integer("ROUTELOOKUP_MAX_BATCH", &c.Server.MaxBatch)
	a.duration("ROUTELOOKUP_REQUEST_TIMEOUT", &c.Server.RequestTimeout)
	a.duration("ROUTELOOKUP_SHUTDOWN_TIMEOUT", &c.Server.ShutdownTimeout)

	a.duration("LOOKUP_TIMEOUT", &c.Lookup.Timeout)
	a.integer("LOOKUP_CONCURRENCY", &c.Lookup.Concurrency)
	a.integer("LOOKUP_MAX_IPS", &c.Lookup.MaxIPs)
	a.boolean("DNS_ENABLED", &c.Lookup.DNS)
	a.boolean("GEO_ENABLED", &c.Lookup.Geo)
	a.boolean("ASN_ENABLED", &c.Lookup.ASN)
	a.boolean("RDNS_ENABLED", &c.Lookup.ReverseDNS)
	a.boolean("SSL_ENABLED", &c.Lookup.SSL)
	a.boolean("HTTP_ENABLED", &c.Lookup.HTTP)

	a.list("DNS_SERVERS", &c.DNS.Servers)
	a.duration("DNS_TIMEOUT", &c.DNS.Timeout)
	a.duration("SSL_TIMEOUT", &c.SSL.Timeout)
	a.duration("HTTP_TIMEOUT", &c.HTTP.Timeout)
	a.integer("HTTP_MAX_REDIRECTS", &c.HTTP.MaxRedirects)

	a.str("PROVIDER_STRATEGY", &c.Providers.Strategy)
	a.list("PROVIDER_ORDER", &c.Providers.Order)
	a.boolean("ROUTELOOKUP_COMMERCIAL_USE", &c.Providers.CommercialUse)
	a.integer("PROVIDER_MAX_RETRIES", &c.Providers.MaxRetries)
	a.provider("IPAPI", &c.Providers.IPAPI)
	a.provider("IPAPIIS", &c.Providers.IPAPIIS)
	a.provider("IPINFO", &c.Providers.IPInfo)
	// IPinfo calls its credential a token.
	a.secret("IPINFO_TOKEN", &c.Providers.IPInfo.APIKey)

	a.boolean("CACHE_ENABLED", &c.Cache.Enabled)
	a.duration("CACHE_TTL", &c.Cache.TTL)
	a.duration("CACHE_NEGATIVE_TTL", &c.Cache.NegativeTTL)
	a.integer("CACHE_MAX_ENTRIES", &c.Cache.MaxEntries)

	a.str("ROUTELOOKUP_LOG_LEVEL", &c.Log.Level)
	a.str("ROUTELOOKUP_LOG_FORMAT", &c.Log.Format)
	return errors.Join(a.errs...)
}

func splitList(v string) []string {
	var out []string
	for _, p := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' }) {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// Validate checks the configuration for errors and unsafe combinations.
func (c *Config) Validate() error {
	var errs []error
	if c.Server.Port < 0 || c.Server.Port > 65535 {
		errs = append(errs, fmt.Errorf("server.port %d out of range", c.Server.Port))
	}
	switch c.Server.Access {
	case "auto", "public", "private":
	default:
		errs = append(errs, fmt.Errorf("server.access must be auto, public or private, got %q", c.Server.Access))
	}
	if c.Server.Access == "private" && len(c.Server.APIKeys) == 0 {
		errs = append(errs, errors.New("server.access is private but no API key is configured (ROUTELOOKUP_API_KEY)"))
	}
	for _, k := range c.Server.APIKeys {
		if len(k) < 16 {
			errs = append(errs, errors.New("API keys must be at least 16 characters"))
			break
		}
	}
	if c.Server.MaxBatch < 1 {
		errs = append(errs, errors.New("server.max_batch must be >= 1"))
	}
	if c.Server.MaxBodyBytes < 1024 {
		errs = append(errs, errors.New("server.max_body_bytes must be >= 1024"))
	}
	if c.Lookup.Timeout.D() <= 0 {
		errs = append(errs, errors.New("lookup.timeout must be positive"))
	}
	if c.Lookup.Concurrency < 1 || c.Lookup.Concurrency > 256 {
		errs = append(errs, errors.New("lookup.concurrency must be between 1 and 256"))
	}
	if c.Lookup.MaxIPs < 1 {
		errs = append(errs, errors.New("lookup.max_ips must be >= 1"))
	}
	if c.HTTP.MaxRedirects < 0 || c.HTTP.MaxRedirects > 20 {
		errs = append(errs, errors.New("http.max_redirects must be between 0 and 20"))
	}
	switch c.Providers.Strategy {
	case "merge", "fallback":
	default:
		errs = append(errs, fmt.Errorf("providers.strategy must be merge or fallback, got %q", c.Providers.Strategy))
	}
	for _, n := range c.Providers.Order {
		switch n {
		case "ipapi", "ipapiis", "ipinfo":
		default:
			errs = append(errs, fmt.Errorf("providers.order: unknown provider %q", n))
		}
	}
	if c.Providers.MaxRetries < 0 || c.Providers.MaxRetries > 5 {
		errs = append(errs, errors.New("providers.max_retries must be between 0 and 5"))
	}
	for name, p := range map[string]Provider{"ipapi": c.Providers.IPAPI, "ipapiis": c.Providers.IPAPIIS, "ipinfo": c.Providers.IPInfo} {
		if _, _, err := ParseRate(p.RateLimit); err != nil {
			errs = append(errs, fmt.Errorf("providers.%s.rate_limit: %w", name, err))
		}
	}
	for _, s := range c.DNS.Servers {
		if _, err := NormalizeDNSServer(s); err != nil {
			errs = append(errs, err)
		}
	}
	if c.Cache.MaxEntries < 1 {
		errs = append(errs, errors.New("cache.max_entries must be >= 1"))
	}
	return errors.Join(errs...)
}

// CheckExposure refuses to bind a non-loopback address without either API
// keys or an explicit ROUTELOOKUP_ALLOW_PUBLIC=true.
func (c *Config) CheckExposure() error {
	if IsLoopbackHost(c.Server.Host) {
		return nil
	}
	if len(c.Server.APIKeys) > 0 || c.Server.AllowPublic {
		return nil
	}
	return fmt.Errorf("refusing to bind non-loopback address %q without an API key; set ROUTELOOKUP_API_KEY or ROUTELOOKUP_ALLOW_PUBLIC=true", c.Server.Host)
}

// PrivateAccess reports whether API requests require an API key.
func (c *Config) PrivateAccess() bool {
	switch c.Server.Access {
	case "private":
		return true
	case "public":
		return false
	default:
		return len(c.Server.APIKeys) > 0
	}
}

// IsLoopbackHost reports whether host is a loopback name or address.
func IsLoopbackHost(host string) bool {
	h := strings.Trim(strings.ToLower(host), "[]")
	if h == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(h)
	return err == nil && ip.IsLoopback()
}

// NormalizeDNSServer turns "1.1.1.1" or "[2606:4700::1111]:53" into host:port.
func NormalizeDNSServer(s string) (string, error) {
	if ip, err := netip.ParseAddr(s); err == nil {
		return netip.AddrPortFrom(ip, 53).String(), nil
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return "", fmt.Errorf("dns server %q: %w", s, err)
	}
	if _, err := netip.ParseAddr(host); err != nil {
		return "", fmt.Errorf("dns server %q must be an IP address", s)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return "", fmt.Errorf("dns server %q has invalid port", s)
	}
	return net.JoinHostPort(host, port), nil
}

// ParseRate parses "N/duration" (e.g. "45/1m"). Empty or "0" means unlimited
// and returns n=0.
func ParseRate(s string) (n int, per time.Duration, err error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "0" {
		return 0, 0, nil
	}
	parts := strings.SplitN(s, "/", 2)
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("invalid rate %q, expected N/duration such as 45/1m", s)
	}
	n, err = strconv.Atoi(parts[0])
	if err != nil || n < 0 {
		return 0, 0, fmt.Errorf("invalid rate count in %q", s)
	}
	per, err = time.ParseDuration(parts[1])
	if err != nil || per <= 0 {
		return 0, 0, fmt.Errorf("invalid rate window in %q", s)
	}
	return n, per, nil
}
