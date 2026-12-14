# RouteLookup

RouteLookup is an open-source IP and hostname intelligence tool written in Go. Give it an IPv4 address, an IPv6 address, a domain, a subdomain or a hostname. It works out what the input is and collects the information that is available:

- DNS records
- reverse DNS
- geolocation
- ISP and ASN data
- hosting, proxy, VPN, Tor and mobile detection flags
- TLS certificate details
- HTTP front-door behaviour

The CLI (`routelookup`) and the REST API (`routelookup serve`) share one lookup engine, so they return the same normalized data.

```
$ routelookup example.com --no-http        # abbreviated; values illustrative
● example.com (domain)

Addresses
  93.184.215.14 IPv4
    Reverse DNS:   none
    Location:      Norwell, Massachusetts, United States (US)
    Timezone:      America/New_York
    ...
```

RouteLookup has no web dashboard, frontend, admin panel or database. It never fabricates data: if a value is not available it is `null` (JSON) or `unknown` (text).

---

## Contents

- [Features](#features)
- [Installation](#installation)
- [CLI usage](#cli-usage)
- [REST API](#rest-api)
- [Response format](#response-format)
- [Configuration](#configuration)
- [Providers, limits and licensing](#providers-limits-and-licensing)
- [Docker deployment](#docker-deployment)
- [Security considerations](#security-considerations)
- [Architecture](#architecture)
- [Development](#development)
- [Contributing](#contributing)
- [License](#license)

---

## Features

**Automatic input detection.** RouteLookup recognises these input types:
- `ipv4` and `ipv6` addresses (bracketed and IPv4-mapped forms are accepted).
- `domain`, meaning a registrable domain. For example, `google.com` and `example.co.uk`, detected with the Public Suffix List.
- `subdomain`, for example `sg.google.com`.
- `hostname`, meaning single-label names or names with an unknown TLD.

IDNs are converted to punycode. URLs, ports, paths and IPv6 zone IDs are rejected.

**DNS intelligence:**
- Collects A, AAAA, CNAME (the full chain), MX, NS, TXT, SOA and CAA records. Queries run in parallel.
- For names below the zone apex, it reports the enclosing zone's SOA.
- CAA is inherited from the closest ancestor (RFC 8659).
- Uses [miekg/dns](https://github.com/miekg/dns) against your resolvers. Truncated replies are retried over TCP.
- Falls back to Go's `net.Resolver` when no configured server is reachable.

**IP intelligence.** For every resolved address, RouteLookup reports:
- country, region, city, postal code, coordinates and timezone
- ISP and organization
- ASN, AS name and network range
- reverse DNS
- hosting, proxy, VPN, Tor and mobile flags

**Provider abstraction:**
- Ships with one provider, [ip-api.com](https://ip-api.com).
- The provider has its own timeout, retry with exponential backoff and jitter, `Retry-After` and quota-header handling, and a local request budget.
- The provider layer is pluggable: more adapters can be added and combined with a **merge** or **fallback** strategy, and every section records which providers it came from.

**TLS inspection:**
- Subject, issuer and SAN names.
- Validity window, expiry status and days remaining.
- Negotiated TLS version, cipher suite and ALPN.
- Hostname match and chain trust.
- The full presented chain with SHA-256 fingerprints.

Invalid certificates are still described rather than hidden.

**HTTP inspection:**
- HTTPS availability, and whether HTTP redirects to HTTPS.
- The redirect chain and final URL.
- Status code, content type and response headers.
- The `Server` header exactly as sent. RouteLookup never infers server software.

**SSRF-safe by design.** Every outbound connection to a user-supplied target is validated before connecting and again at `connect(2)` time. See [Security](#security-considerations).

**Built for production:**
- In-memory TTL+LRU cache behind a replaceable interface.
- Bounded worker pools and context cancellation everywhere.
- Structured `slog` logging.
- API keys, per-client rate limiting and CORS.
- Graceful shutdown.
- Distroless non-root container.

## Installation

You need Go 1.26 or newer.

```bash
go install github.com/rtlbd/routelookup@latest
```

From source:

```bash
git clone https://github.com/rtlbd/routelookup.git
cd routelookup
make build
```

The binary is written to `./bin/routelookup`. For Docker, see [Docker deployment](#docker-deployment).

## CLI usage

```bash
routelookup 3.1.73.113                       # IPv4
routelookup 2001:4860:4860::8888             # IPv6
routelookup google.com                       # domain
routelookup sg.google.com                    # subdomain
routelookup google.com --full                # everything: all records, headers, cert chain, provider status
routelookup google.com --json                # compact JSON
routelookup google.com --pretty              # indented JSON
routelookup google.com --output text         # plain text (default)
routelookup google.com --output markdown     # Markdown tables
routelookup google.com --no-http --no-ssl    # skip the connection-making modules
routelookup batch targets.txt                # one target per line, # comments allowed
cat targets.txt | routelookup batch -        # batch from stdin
echo 8.8.8.8 | routelookup                   # stdin also works for the default command
routelookup serve                            # start the REST API
```

| Flag | Meaning |
|---|---|
| `--full` | Detailed output. Shows a progress spinner on a terminal. |
| `--json`, `--pretty`, `-o/--output text\|json\|pretty\|markdown` | Output format. |
| `--no-dns`, `--no-geo`, `--no-asn`, `--no-rdns`, `--no-ssl`, `--no-http` | Disable modules. With `--no-dns`, addresses are still resolved. |
| `--no-cache` | Bypass cache reads. |
| `-t/--timeout 20s` | Overall lookup timeout. |
| `--dns-server 1.1.1.1` | Resolver(s) to query. Repeatable. |
| `-c/--config file.yaml` | Config file. |
| `--no-color`, `--progress`, `--no-progress`, `-v/--verbose` | Terminal behaviour. `NO_COLOR` is honoured. |
| `batch --concurrency N` | Parallel lookups. |

Text output is coloured only when stdout is a terminal. Progress goes to stderr, so piping JSON is always clean. Ctrl-C cancels in-flight lookups.

**Exit codes**

| Code | Meaning |
|---|---|
| 0 | Success. |
| 1 | Unexpected error. |
| 2 | Invalid usage or invalid target. |
| 3 | Lookup failed (NXDOMAIN, DNS unavailable, timeout). |
| 4 | Multiple targets: some failed. |
| 5 | Configuration error. |
| 130 | Interrupted. |

## REST API

The server binds `127.0.0.1:8080` by default. The OpenAPI document is in [`docs/openapi.yaml`](docs/openapi.yaml) and is also served at `GET /openapi.yaml`.

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/v1/lookup/{target}` | Auto-detected lookup. Module query overrides: `?ssl=false&http=false&geo=…&asn=…&dns=…&reverse_dns=…&no_cache=true`. |
| POST | `/api/v1/lookup` | Lookup with an explicit `options` body. |
| GET | `/api/v1/ip/{ip}` | IP intelligence. Rejects hostnames. |
| GET | `/api/v1/hostname/{hostname}` | Full hostname lookup. Rejects IPs. |
| GET | `/api/v1/dns/{hostname}` | DNS records only. |
| GET | `/api/v1/reverse/{ip}` | PTR records only. |
| POST | `/api/v1/batch` | Up to `max_batch` targets. Each extra target costs one rate-limit token. |
| DELETE | `/api/v1/cache` | Purge the cache. Needs API key authentication. |
| GET | `/health` | Liveness. Never authenticated or rate limited. |
| GET | `/ready` | Readiness. Returns `503` while shutting down. |

```bash
curl -s http://127.0.0.1:8080/api/v1/lookup/3.1.73.113
curl -s http://127.0.0.1:8080/api/v1/lookup/sg.google.com?http=false
curl -s http://127.0.0.1:8080/api/v1/dns/example.com
curl -s http://127.0.0.1:8080/api/v1/reverse/8.8.8.8

curl -s -X POST http://127.0.0.1:8080/api/v1/lookup \
  -H 'Content-Type: application/json' \
  -d '{"target":"sg.google.com","options":{"dns":true,"geo":true,"asn":true,"reverse_dns":true,"ssl":true,"http":true}}'

curl -s -X POST http://127.0.0.1:8080/api/v1/batch \
  -H 'Content-Type: application/json' \
  -d '{"targets":["8.8.8.8","example.com"],"options":{"ssl":false,"http":false}}'

# With authentication enabled:
curl -s -H "X-API-Key: $ROUTELOOKUP_API_KEY" http://127.0.0.1:8080/api/v1/lookup/1.1.1.1
curl -s -H "Authorization: Bearer $ROUTELOOKUP_API_KEY" http://127.0.0.1:8080/api/v1/lookup/1.1.1.1
```

**Status codes**

| Status | Meaning |
|---|---|
| `200` | Success. Also returned when some modules or providers failed: see `meta.providers` and `meta.warnings`. |
| `400` | `INVALID_TARGET`, `INVALID_JSON` or `INVALID_OPTIONS`. |
| `401` | `UNAUTHORIZED`. |
| `403` | `FORBIDDEN`. |
| `404` | `NXDOMAIN` or `NOT_FOUND`. |
| `413` | `BODY_TOO_LARGE` or `BATCH_TOO_LARGE`. |
| `415` | Unsupported media type. |
| `429` | `RATE_LIMITED`, with a `Retry-After` header. |
| `502` | `DNS_UNAVAILABLE`. |
| `504` | `TIMEOUT`. |

Errors use one envelope:

```json
{"success": false, "error": {"code": "NXDOMAIN", "message": "nope.example.com: domain does not exist (NXDOMAIN)"}, "meta": {"request_id": "4f1c…", "timestamp": "2026-01-01T00:00:00Z"}}
```

## Response format

CLI `--json` output and API responses are the same `Result` object. The example below is abbreviated and its values are illustrative:

```json
{
  "success": true,
  "query": "www.example.com",
  "type": "subdomain",
  "data": {
    "target": "www.example.com",
    "hostname": "www.example.com",
    "domain": "example.com",
    "ip_addresses": [
      {"ip": "93.184.215.14", "version": 4, "public": true, "scope": "public"},
      {"ip": "2606:2800:21f:cb07:6820:80da:af6b:8b2c", "version": 6, "public": true, "scope": "public"}
    ],
    "geo": [
      {"ip": "93.184.215.14", "country": "United States", "country_code": "US", "region": "Massachusetts",
       "city": "Norwell", "postal_code": "02061", "latitude": 42.15, "longitude": -70.82,
       "timezone": "America/New_York", "sources": ["ipapi"]}
    ],
    "isp": [{"ip": "93.184.215.14", "isp": "Edgecast Inc.", "organization": "Edgecast Inc.", "sources": ["ipapi"]}],
    "asn": [{"ip": "93.184.215.14", "asn": 15133, "name": "Edgecast Inc.", "network": null, "sources": ["ipapi"]}],
    "security": [{"ip": "93.184.215.14", "hosting": true, "proxy": false, "vpn": null, "tor": null, "mobile": false, "sources": ["ipapi"]}],
    "dns": {
      "A": ["93.184.215.14"], "AAAA": ["2606:2800:21f:cb07:6820:80da:af6b:8b2c"], "CNAME": ["example.com"],
      "MX": [], "NS": [], "TXT": [],
      "SOA": [{"zone": "example.com", "mname": "ns.icann.org", "rname": "noc.dns.icann.org", "serial": 2024081457, "refresh": 7200, "retry": 3600, "expire": 1209600, "minimum_ttl": 3600}],
      "CAA": []
    },
    "reverse_dns": [{"ip": "93.184.215.14", "names": []}],
    "ssl": {
      "host": "www.example.com", "ip": "93.184.215.14", "port": 443, "tls_version": "TLS 1.3",
      "cipher_suite": "TLS_AES_256_GCM_SHA384", "subject": "CN=www.example.org,…", "issuer": "CN=DigiCert …",
      "dns_names": ["www.example.org", "example.com", "www.example.com"],
      "valid_from": "2024-01-30T00:00:00Z", "valid_until": "2025-03-01T23:59:59Z",
      "days_remaining": 75, "expired": false, "expiration_status": "valid",
      "hostname_match": true, "trusted": true, "chain": [ … ]
    },
    "http": {
      "https_available": true, "http_redirects_to_https": false, "status_code": 200,
      "final_url": "https://www.example.com/", "content_type": "text/html; charset=UTF-8",
      "server": "ECAcc (nyd/D184)", "https": { … }, "http": { … }
    }
  },
  "meta": {
    "providers": [
      {"name": "ipapi", "ip": "93.184.215.14", "status": "ok", "cached": false, "duration_ms": 98}
    ],
    "cached": false,
    "duration_ms": 431,
    "timestamp": "2026-01-01T00:00:00Z",
    "options": {"dns": true, "geo": true, "asn": true, "reverse_dns": true, "ssl": true, "http": true},
    "warnings": [],
    "request_id": "8d0c2b9a1f3e4d55"
  }
}
```

Notes:
- Arrays are always present. A module that is disabled or does not apply is `null`. For example, `dns`, `ssl` and `http` are `null` for IP input.
- `sources` lists the providers that *contributed values* to that section. With the default ip-api-only setup this is `["ipapi"]`, or `[]` when the provider failed or was rate limited.
- `meta.providers[].status` is one of `ok`, `no_data`, `error`, `rate_limited` or `skipped`.
- Non-public addresses (private, loopback, link-local, CGNAT, documentation, metadata, …) are listed with their `scope`. They are **not** sent to providers.
- `meta.cached` is `true` when every cacheable component came from the cache.

## Configuration

Settings are applied in this order of precedence: built-in defaults, then a YAML file (`--config` or `ROUTELOOKUP_CONFIG`), then environment variables, then CLI flags. Every option is documented in [`configs/config.example.yaml`](configs/config.example.yaml). Unknown keys and invalid values are rejected at startup.

| Variable | Default | Description |
|---|---|---|
| `ROUTELOOKUP_HOST` / `ROUTELOOKUP_PORT` | `127.0.0.1` / `8080` | Listen address. |
| `ROUTELOOKUP_API_KEY` | *(empty)* | Comma-separated API keys, each at least 16 characters. Setting this makes access private. |
| `ROUTELOOKUP_ACCESS` | `auto` | `auto`, `public` or `private`. `private` requires keys. |
| `ROUTELOOKUP_ALLOW_PUBLIC` | `false` | Required to bind a non-loopback address **without** an API key. |
| `ROUTELOOKUP_RATE_LIMIT` / `ROUTELOOKUP_RATE_BURST` | `60` / `20` | Per-client requests per minute, and burst. `0` disables. |
| `ROUTELOOKUP_TRUST_PROXY` | `false` | Use `X-Real-IP` or the last `X-Forwarded-For` hop as the client identity. |
| `ROUTELOOKUP_CORS_ORIGINS` | *(none)* | Allowed origins. `*` allows any. |
| `ROUTELOOKUP_MAX_BODY_BYTES` / `ROUTELOOKUP_MAX_BATCH` | `65536` / `50` | Request size limits. |
| `ROUTELOOKUP_REQUEST_TIMEOUT` / `ROUTELOOKUP_SHUTDOWN_TIMEOUT` | `60s` / `15s` | Server timeouts. |
| `LOOKUP_TIMEOUT` / `LOOKUP_CONCURRENCY` / `LOOKUP_MAX_IPS` | `20s` / `8` / `32` | Engine limits. |
| `DNS_ENABLED`, `GEO_ENABLED`, `ASN_ENABLED`, `RDNS_ENABLED`, `SSL_ENABLED`, `HTTP_ENABLED` | `true` | Default modules. |
| `DNS_SERVERS` / `DNS_TIMEOUT` | resolv.conf / `3s` | Resolvers, for example `1.1.1.1,8.8.8.8:53`. |
| `SSL_TIMEOUT` / `HTTP_TIMEOUT` / `HTTP_MAX_REDIRECTS` | `8s` / `10s` / `5` | Connection checks. |
| `PROVIDER_STRATEGY` / `PROVIDER_ORDER` | `merge` / `ipapi` | Provider strategy and priority (only matters once you add more providers). |
| `PROVIDER_MAX_RETRIES` | `2` | Retries for transient errors. `429` is never retried. |
| `ROUTELOOKUP_COMMERCIAL_USE` | `false` | Declare commercial use. This disables the ip-api free tier. |
| `IPAPI_ENABLED` / `IPAPI_KEY` / `IPAPI_TIMEOUT` / `IPAPI_RATE_LIMIT` | `true` / – / `5s` / `45/1m` | ip-api.com. |
| `CACHE_ENABLED` / `CACHE_TTL` / `CACHE_NEGATIVE_TTL` / `CACHE_MAX_ENTRIES` | `true` / `10m` / `30s` / `10000` | Cache settings. |
| `ROUTELOOKUP_LOG_LEVEL` / `ROUTELOOKUP_LOG_FORMAT` | `info` / `json` | Server logging. |

Never commit real keys. `.env`, `config.yaml` and `.env.*` are git-ignored. A template is provided in [`.env.example`](.env.example).

## Providers, limits and licensing

Native DNS, reverse DNS, TLS and HTTP inspection work without any external provider. The provider only supplies geolocation, ISP/ASN data and detection flags.

RouteLookup ships with a single provider, **ip-api.com**:

| | |
|---|---|
| Data | Country, region, city, postal code, coordinates, timezone, ISP, organization, ASN and AS name, and `mobile`, `proxy`\* and `hosting` flags |
| Credential | None for the free endpoint. Optional Pro key (`IPAPI_KEY`), which switches to `https://pro.ip-api.com`. |
| Default local budget | `45/1m`. The `X-Rl` / `X-Ttl` quota headers are also honoured. |
| Terms | The free endpoint is **non-commercial only** and **HTTP only**. Commercial use needs [ip-api Pro](https://members.ip-api.com/). |

What ip-api does **not** provide, so these fields stay `null`:
- The network range (`asn[].network`).
- `vpn` and `tor` flags. \*ip-api's `proxy` flag covers "proxy, VPN or Tor exit" without distinguishing them, so RouteLookup reports it only as `proxy`.

How RouteLookup respects provider limits:

- **Commercial use.** If you use RouteLookup commercially, set `ROUTELOOKUP_COMMERCIAL_USE=true` and `IPAPI_KEY`. Without a Pro key the ip-api adapter then refuses to start, so requests can never go to the free endpoint by mistake. Since it is the only provider, geo/ASN data is then simply unavailable (reported in `meta.warnings`); DNS, TLS and HTTP checks keep working.
- **No silent bypassing.** Local budgets, provider `429`/`Retry-After` responses and ip-api's quota headers put the provider into backoff. Calls are skipped and reported as `rate_limited` in `meta.providers`. They are never rerouted around the limit.
- **Local budgets are per process.** They are not persisted across restarts and not shared between replicas. Size them for your deployment.
- **Turning the provider off.** Set `IPAPI_ENABLED=false` to run with no external provider at all. `serve` logs which providers are active and why the others are not.
- **Keys stay out of output and logs.** Keys are never written to logs or API responses, and error messages are scrubbed of them.
- **Check the terms yourself.** You are responsible for complying with each provider's terms. Read them before deploying.

**Adding a provider.** The provider layer is kept pluggable. Implement `providers.Provider`: `Name()` and `Lookup(ctx, netip.Addr) (*providers.Info, error)`. Optionally implement `providers.Backoffer`. Use the shared `providers.Client` so you get retries and redaction. Then register the provider in `lookup.BuildProviders` and add its config block.

## Docker deployment

**Published images.** Pushing a version tag (`git tag v1.2.3 && git push origin v1.2.3`) runs `.github/workflows/release.yml`. It runs the tests, then builds `linux/amd64` and `linux/arm64` images and publishes them to GitHub Container Registry with an SBOM and build provenance.

| Tag pushed | Image tags |
|---|---|
| `v1.2.3` | `1.2.3`, `1.2`, `1`, `latest` |
| `v0.4.1` | `0.4.1`, `0.4`, `latest` (no bare major tag for 0.x) |
| `v1.3.0-rc.1` | `1.3.0-rc.1` only (pre-releases never move `latest`) |

```bash
docker pull ghcr.io/rtlbd/routelookup:latest
docker run --rm ghcr.io/rtlbd/routelookup:latest 8.8.8.8 --json
```

An existing tag can be re-published from the Actions tab ("Release Docker image" → *Run workflow*).

**Building locally:**

```bash
docker build -t routelookup .
docker run --rm -p 127.0.0.1:8080:8080 -e ROUTELOOKUP_ALLOW_PUBLIC=true routelookup
# or, with authentication:
docker run --rm -p 8080:8080 -e ROUTELOOKUP_API_KEY="$(openssl rand -hex 24)" routelookup

docker compose up -d          # uses docker-compose.yml (loopback-only port mapping)
docker run --rm routelookup 8.8.8.8 --json   # the image also runs the CLI
```

About the image:
- It is a multi-stage build that produces a static binary on `gcr.io/distroless/static-debian12:nonroot`. The image has no shell and runs as a non-root user.
- `HEALTHCHECK` runs `routelookup healthcheck`.
- `SIGTERM` triggers a graceful shutdown: readiness flips to `503`, then in-flight requests drain for up to `ROUTELOOKUP_SHUTDOWN_TIMEOUT`.
- The Compose file adds `read_only`, `cap_drop: [ALL]` and `no-new-privileges`.
- If Docker Hub rate-limits you, pass `--build-arg GO_IMAGE=<mirror>/golang:1.27-alpine`.

## Security considerations

**SSRF protection.** Users can submit arbitrary hostnames, and RouteLookup connects to them for the TLS and HTTP checks. That makes server-side request forgery the main risk, so every outbound connection to a target goes through `internal/netsafe`:

- **Blocked destinations:**
  - Loopback, unspecified, private (RFC 1918 and ULA), link-local, CGNAT, multicast, documentation, benchmarking and reserved ranges.
  - Deprecated IPv4-compatible IPv6, Teredo, and IPv6 outside `2000::/3`.
  - IPv4-mapped, NAT64 and 6to4 addresses are judged by the IPv4 address they embed.
  - Cloud metadata endpoints are listed explicitly: `169.254.169.254`, `169.254.170.2`, `100.100.100.200`, `fd00:ec2::254`, …
- **Blocked names:** `localhost`, `*.localhost`, `*.local`, `*.internal`, `metadata.google.internal`, `*.home.arpa`, `*.lan` and single-label names.
- **Validated DNS results.** The hostname is resolved by RouteLookup, every address is validated, and the TCP connection is made to the validated IP literal. The OS never re-resolves the name, which **prevents DNS rebinding**. A `net.Dialer` `Control` hook re-checks the final socket address just before `connect(2)`.
- **Redirects:**
  - Only `http` and `https` are allowed, on ports 80 and 443, with no embedded credentials.
  - Redirects are capped at `HTTP_MAX_REDIRECTS`.
  - Each hop is re-resolved and re-validated by the same dialer.
- **No proxy for target connections.** Environment proxies are ignored for target connections, because a proxy would make the connection on RouteLookup's behalf and bypass validation. Provider calls go to fixed hosts and do honour `HTTPS_PROXY`.
- **Private addresses are data, not destinations.** DNS lookups may *return* private addresses, and they are reported as data with a `scope`. They are never connected to and never sent to providers.

The tests that cover this live in `internal/netsafe`, `internal/httpcheck`, `internal/tlscheck` and `internal/lookup`. They include a public hostname pointing at `127.0.0.1` and at `169.254.169.254`, and redirects to metadata, loopback, internal names, other ports and other schemes.

**API hardening:**
- **Safe binding.** The default bind is loopback. A non-loopback bind is refused unless an API key or `ROUTELOOKUP_ALLOW_PUBLIC=true` is configured.
- **API keys.** Keys are accepted only in a header (`X-API-Key` or `Authorization: Bearer`), never in the query string. They are compared in constant time over SHA-256 digests. Logs contain only a short key fingerprint (`api_key_id`).
- **Rate limiting.** Per-client token buckets are bounded in memory. `X-Forwarded-For` is honoured only with `ROUTELOOKUP_TRUST_PROXY=true`.
- **Request limits.** Body size limit, strict JSON (unknown fields rejected), batch size limit, per-request timeout, and server read/write/idle timeouts.
- **Audit logging.** One structured line per request. Bodies, headers and query strings are never logged.
- **Defensive headers.** `nosniff`, `no-store`, `X-Frame-Options: DENY` and a restrictive CSP.

Report vulnerabilities privately; see [SECURITY.md](SECURITY.md).

## Architecture

```
main.go                     entry point → cmd.Execute
cmd/                        Cobra CLI: root (lookup), lookup, batch, serve, healthcheck, version
internal/
  lookup/                   the shared engine: detector, engine, result model
  dns/                      miekg/dns resolver (+ net.Resolver fallback), records, PTR
  providers/                Provider interface, HTTP client (retry/backoff/redaction), limiter, merge manager
    ipapi/                  ip-api.com adapter
  netsafe/                  SSRF policy and validating dialer
  tlscheck/                 TLS certificate inspection
  httpcheck/                HTTP/HTTPS probing with safe redirects
  cache/                    Cache interface + in-memory TTL/LRU implementation
  api/                      router + server, handlers/, middleware/
  config/                   defaults → YAML → env, validation, secret redaction
  output/                   text (colour), markdown, JSON renderers
  testutil/                 mock DNS server, mock providers, local TLS/HTTP servers (tests only)
configs/config.example.yaml
docs/openapi.yaml           OpenAPI 3.2 (3.1-compatible), embedded and served at /openapi.yaml
tests/                      end-to-end tests that build and drive the real binary
```

The library entry point:

```go
// Configured from the environment:
result, err := lookup.Lookup(ctx, "sg.google.com")

// Or explicitly:
engine, err := lookup.New(cfg, lookup.WithLogger(logger))
result, err := engine.Lookup(ctx, "sg.google.com", &lookup.Options{DNS: true, Geo: true, ASN: true, ReverseDNS: true})
```

**Replacing the cache.** The cache stores encoded bytes behind `cache.Cache`. A Redis implementation can be plugged in with `lookup.WithCache(...)` without touching callers. What is cached and for how long:
- Per-provider IP data, DNS records, PTR names and TLS results use `CACHE_TTL`. TLS results are cached for no longer than the certificate's remaining validity.
- NXDOMAIN answers, provider errors and partial DNS answers use only `CACHE_NEGATIVE_TTL`.
- HTTP probes are never cached.

## Development

```bash
make check      # gofmt check, go vet, go test, go test -race
make lint       # staticcheck
make smoke-live # live smoke test against the real internet (see below)
make build      # ./bin/routelookup with version ldflags
make docker     # container image
```

Equivalent raw commands:

```bash
go test ./...
go test -race ./...
go vet ./...
go build ./...
```

**Tests never touch live services.** DNS is served by an in-process `miekg/dns` server (`internal/testutil/dnstest`). Providers are `httptest` servers that return recorded-format responses. TLS and HTTP checks run against local `httptest` servers, under a test-only policy that allow-lists `127.0.0.1`.

The test suites cover:
- the detector, SSRF policy and dialer, and DNS parsing
- every provider adapter, plus retry, backoff, redaction and merge/fallback
- the engine end to end
- every API endpoint, auth, rate limiting, CORS and body limits
- output formats and CLI exit codes
- an e2e suite that builds the binary and runs `serve`

### Live smoke test

`scripts/smoke-live.sh` runs the real binary against the real internet: DNS, TLS, HTTP and, when allowed, ip-api.com. It runs the main CLI commands (`lookup`, `batch`, exit codes) and starts `serve` to call every API endpoint with a random API key. It checks the structure of each response, not exact values, because live data changes. It also checks that a name resolving to `127.0.0.1` is reported but never connected to, and that no key appears in the logs.

```bash
make build
SMOKE_GEO=off scripts/smoke-live.sh ./bin/routelookup                      # no ip-api requests
SMOKE_GEO=key IPAPI_KEY=... scripts/smoke-live.sh ./bin/routelookup        # ip-api Pro
SMOKE_GEO=free scripts/smoke-live.sh ./bin/routelookup                     # free endpoint, non-commercial only
```

`SMOKE_GEO` sets how IP intelligence is checked. `off` checks that the missing provider is reported and no data is invented. `key` and `free` check that ip-api returns geo/ASN/ISP data with `ipapi` as the source. A run sends at most a few requests to ip-api.

On GitHub the **Live smoke test** workflow (`.github/workflows/smoke-live.yml`) runs daily, on demand (Actions → Live smoke test → Run workflow), and when the script or workflow changes. It is separate from CI, so ordinary pushes never depend on outside services. The geo mode is `auto` by default: it uses the `IPAPI_KEY` repository secret if one is set, and otherwise `off`. The free endpoint is used only when `free` is chosen by hand.

## Contributing

Contributions are welcome.

1. Open an issue to discuss larger changes first.
2. Keep dependencies minimal. Current direct dependencies are `cobra`, `miekg/dns`, `golang.org/x/net` and `yaml.v3`.
3. Add tests with every change. Tests must not depend on live external services.
4. Run `make check lint` before sending a pull request.
5. Never commit API keys or real provider responses that contain personal data.
6. New providers must document their data, credentials, rate limits and licence terms in this README, and must not bypass provider limits.

## License

MIT. See [LICENSE](LICENSE). Third-party data is subject to each provider's own terms.
