#!/usr/bin/env bash
# Live smoke test: runs the real routelookup binary against the real
# internet (DNS, TLS, HTTP and, when allowed, ip-api.com) and checks the
# shape of what comes back. Values that change over time (cities, ISP
# names, certificate dates) are only checked for presence, never for an
# exact value.
#
# Usage: scripts/smoke-live.sh [path/to/routelookup]
#
# SMOKE_GEO selects how IP intelligence is checked:
#   key   IPAPI_KEY is set (ip-api Pro); provider data must come back.
#   free  use the ip-api free endpoint (non-commercial use only).
#   off   no provider is used; checks that this is reported, not faked.
#
# The run sends at most a handful of requests to ip-api.com: 8.8.8.8 and
# 1.1.1.1, once each, with the server cache absorbing repeats.
set -euo pipefail

BIN=${1:-./bin/routelookup}
SMOKE_GEO=${SMOKE_GEO:-off}
PORT=${SMOKE_PORT:-18080}
BASE="http://127.0.0.1:${PORT}"
WORK=$(mktemp -d)
SERVER_PID=""

cleanup() {
	if [ -n "$SERVER_PID" ] && kill -0 "$SERVER_PID" 2>/dev/null; then
		kill "$SERVER_PID" 2>/dev/null || true
		wait "$SERVER_PID" 2>/dev/null || true
	fi
	rm -rf "$WORK"
}
trap cleanup EXIT

case "$SMOKE_GEO" in
key)
	: "${IPAPI_KEY:?SMOKE_GEO=key needs IPAPI_KEY}"
	export ROUTELOOKUP_COMMERCIAL_USE=true
	;;
free)
	export ROUTELOOKUP_COMMERCIAL_USE=false
	unset IPAPI_KEY || true
	;;
off)
	# Declaring commercial use without a key keeps the free endpoint off.
	export ROUTELOOKUP_COMMERCIAL_USE=true
	unset IPAPI_KEY || true
	;;
*)
	echo "SMOKE_GEO must be key, free or off (got: $SMOKE_GEO)" >&2
	exit 2
	;;
esac

command -v jq >/dev/null || { echo "jq is required" >&2; exit 2; }
[ -x "$BIN" ] || { echo "binary not found: $BIN" >&2; exit 2; }

PASS=0
FAIL=0
pass() { PASS=$((PASS + 1)); echo "  ok   $*"; }
fail() { FAIL=$((FAIL + 1)); echo "  FAIL $*"; }

# check <file> <description> <jq filter that must be true>
check() {
	local file=$1 desc=$2 filter=$3
	if jq -e "$filter" "$file" >/dev/null 2>&1; then
		pass "$desc"
	else
		fail "$desc"
		echo "       filter: $filter"
		head -c 2000 "$file" | sed 's/^/       /'
		echo
	fi
}

# cli <name> <expected exit> <args...>: runs the CLI, saves stdout to $WORK/<name>.json
cli() {
	local name=$1 want=$2
	shift 2
	local got=0
	"$BIN" "$@" >"$WORK/$name.json" 2>"$WORK/$name.err" || got=$?
	if [ "$got" -eq "$want" ]; then
		pass "cli $name: exit $got"
	else
		fail "cli $name: exit $got, want $want"
		sed 's/^/       /' "$WORK/$name.err"
	fi
}

# api <name> <expected status> <curl args...>: saves the body to $WORK/<name>.json
api() {
	local name=$1 want=$2
	shift 2
	local got
	got=$(curl -sS --noproxy '*' -o "$WORK/$name.json" -w '%{http_code}' "$@") || got="curl-error"
	if [ "$got" = "$want" ]; then
		pass "api $name: HTTP $got"
	else
		fail "api $name: HTTP $got, want $want"
		head -c 1000 "$WORK/$name.json" 2>/dev/null | sed 's/^/       /'
		echo
	fi
}

# Checks for an IP result, depending on SMOKE_GEO. $2 is a jq path prefix to
# the result ("" for a top-level result).
check_intel() {
	local file=$1 r=$2 label=$3
	if [ "$SMOKE_GEO" = off ]; then
		check "$file" "$label: no provider data invented" \
			"($r.data.geo | length) == 0 and ($r.data.asn | length) == 0"
		check "$file" "$label: missing provider is reported" \
			"any($r.meta.warnings[]?; test(\"no IP intelligence provider\"))"
	else
		check "$file" "$label: ipapi status ok" \
			"any($r.meta.providers[]; .name == \"ipapi\" and .status == \"ok\")"
		check "$file" "$label: country code present" \
			"$r.data.geo[0].country_code | type == \"string\" and length == 2"
		check "$file" "$label: ASN present" "$r.data.asn[0].asn | type == \"number\" and . > 0"
		check "$file" "$label: ISP present" "$r.data.isp[0].isp | type == \"string\""
		check "$file" "$label: source attributed" "$r.data.geo[0].sources == [\"ipapi\"]"
		check "$file" "$label: network/vpn/tor stay null" \
			"$r.data.asn[0].network == null and $r.data.security[0].vpn == null and $r.data.security[0].tor == null"
	fi
}

echo "== routelookup live smoke test (geo mode: $SMOKE_GEO)"
"$BIN" version

echo "== CLI"
cli ip 0 lookup 8.8.8.8 --json --no-ssl --no-http
check "$WORK/ip.json" "ip: success" '.success == true and .type == "ipv4"'
check "$WORK/ip.json" "ip: public address" '.data.ip_addresses[0] | .ip == "8.8.8.8" and .public == true'
check "$WORK/ip.json" "ip: reverse DNS" 'any(.data.reverse_dns[].names[]; test("dns\\.google\\.?$"))'
check_intel "$WORK/ip.json" "" "ip"

cli domain 0 lookup example.com --full --json --no-geo --no-asn
check "$WORK/domain.json" "domain: success" '.success == true and .type == "domain"'
check "$WORK/domain.json" "domain: A records" '(.data.dns.A | length) > 0'
check "$WORK/domain.json" "domain: NS records" '(.data.dns.NS | length) > 0'
check "$WORK/domain.json" "domain: SOA record" '.data.dns.SOA != null'
check "$WORK/domain.json" "domain: public addresses" 'all(.data.ip_addresses[]; .public)'
check "$WORK/domain.json" "domain: TLS inspected" '.data.ssl.tls_version | type == "string" and length > 0'
check "$WORK/domain.json" "domain: certificate trusted" '.data.ssl.trusted == true and .data.ssl.hostname_match == true'
check "$WORK/domain.json" "domain: certificate chain" '(.data.ssl.chain | length) > 0'
check "$WORK/domain.json" "domain: HTTP probed" '.data.http != null'
check "$WORK/domain.json" "domain: no provider calls" '(.meta.providers | length) == 0'

cli mx 0 lookup gmail.com --json --no-geo --no-asn --no-ssl --no-http --no-rdns
check "$WORK/mx.json" "mx: MX records" '(.data.dns.MX | length) > 0'
check "$WORK/mx.json" "mx: TXT records" '(.data.dns.TXT | length) > 0'

cli rdns 0 lookup 1.1.1.1 --json --no-ssl --no-http
check "$WORK/rdns.json" "rdns: one.one.one.one" 'any(.data.reverse_dns[].names[]; test("one\\.one\\.one\\.one\\.?$"))'
check_intel "$WORK/rdns.json" "" "rdns"

# .invalid is reserved (RFC 6761), so the root always answers NXDOMAIN.
# A random name under a zone like example.com is not enough: some DNS hosts
# answer NOERROR/NODATA for names that do not exist (compact denial).
cli nxdomain 3 lookup "routelookup-smoke-$RANDOM$RANDOM.invalid" --json --no-ssl --no-http
check "$WORK/nxdomain.json" "nxdomain: error code" '.success == false and .error.code == "NXDOMAIN"'

cli invalid 2 lookup "http://example.com/path" --json
check "$WORK/invalid.json" "invalid: error code" '.error.code == "INVALID_TARGET"'

# localtest.me publicly resolves to 127.0.0.1: the lookup may report the
# address, but must never connect to it.
cli ssrf 0 lookup localtest.me --json --no-geo --no-asn --no-rdns
check "$WORK/ssrf.json" "ssrf: loopback reported as data" 'any(.data.ip_addresses[]; .public == false)'
check "$WORK/ssrf.json" "ssrf: no TLS connection made" '.data.ssl == null'
check "$WORK/ssrf.json" "ssrf: no HTTP response fetched" \
	'.data.http == null or ([.data.http | .. | objects | select(has("status_code")) | .status_code | select(. > 0)] | length) == 0'

printf 'example.com\n1.1.1.1\n' >"$WORK/targets.txt"
cli batch 0 batch "$WORK/targets.txt" --json --no-geo --no-asn --no-ssl --no-http
check "$WORK/batch.json" "batch: two results in order" \
	'length == 2 and .[0].query == "example.com" and .[1].query == "1.1.1.1" and all(.success)'

echo "== API"
API_KEY=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')
ROUTELOOKUP_API_KEY=$API_KEY ROUTELOOKUP_HOST=127.0.0.1 ROUTELOOKUP_PORT=$PORT \
	ROUTELOOKUP_LOG_FORMAT=json "$BIN" serve >"$WORK/server.log" 2>&1 &
SERVER_PID=$!

for _ in $(seq 1 50); do
	curl -fsS --noproxy '*' -o /dev/null "$BASE/health" 2>/dev/null && break
	sleep 0.2
done

AUTH=(-H "X-API-Key: $API_KEY")
JSON=(-H "Content-Type: application/json")

api health 200 "$BASE/health"
api ready 200 "$BASE/ready"
api openapi 200 "$BASE/openapi.yaml"
api unauthorized 401 "$BASE/api/v1/ip/8.8.8.8"
check "$WORK/unauthorized.json" "unauthorized: error code" '.error.code == "UNAUTHORIZED"'

api ip 200 "${AUTH[@]}" "$BASE/api/v1/ip/8.8.8.8"
check "$WORK/ip.json" "api ip: success" '.success == true and .type == "ipv4"'
check_intel "$WORK/ip.json" "" "api ip"

api bearer 200 -H "Authorization: Bearer $API_KEY" "$BASE/api/v1/ip/8.8.8.8"
check "$WORK/bearer.json" "api bearer: served from cache" \
	'.meta.cached == true or all(.meta.providers[]; .cached)'

api lookup 200 "${AUTH[@]}" "$BASE/api/v1/lookup/example.com?geo=false&asn=false"
check "$WORK/lookup.json" "api lookup: domain" '.success == true and .type == "domain" and (.data.dns.A | length) > 0'

api hostname 200 "${AUTH[@]}" "$BASE/api/v1/hostname/www.example.com"
check "$WORK/hostname.json" "api hostname: success" '.success == true'

api dns 200 "${AUTH[@]}" "$BASE/api/v1/dns/example.com"
check "$WORK/dns.json" "api dns: records" '(.data.dns.A | length) > 0 and (.data.dns.NS | length) > 0'

api reverse 200 "${AUTH[@]}" "$BASE/api/v1/reverse/1.1.1.1"
check "$WORK/reverse.json" "api reverse: names" 'any(.data.reverse_dns[].names[]; test("one\\.one\\.one\\.one\\.?$"))'

api post 200 "${AUTH[@]}" "${JSON[@]}" -X POST \
	-d '{"target":"cloudflare.com","options":{"geo":false,"asn":false,"http":false}}' "$BASE/api/v1/lookup"
check "$WORK/post.json" "api post: TLS inspected" '.success == true and .data.ssl.trusted == true'

api batch 200 "${AUTH[@]}" "${JSON[@]}" -X POST \
	-d '{"targets":["example.com","1.1.1.1"],"options":{"geo":false,"asn":false,"ssl":false,"http":false}}' \
	"$BASE/api/v1/batch"
check "$WORK/batch.json" "api batch: counts" '.meta.count == 2 and .meta.succeeded == 2 and (.results | length) == 2'

api nxdomain 404 "${AUTH[@]}" "$BASE/api/v1/lookup/routelookup-smoke-$RANDOM$RANDOM.invalid"
check "$WORK/nxdomain.json" "api nxdomain: error code" '.error.code == "NXDOMAIN"'

api badtarget 400 "${AUTH[@]}" "$BASE/api/v1/ip/not-an-ip"

if grep -qF "$API_KEY" "$WORK/server.log"; then
	fail "server log contains the API key"
else
	pass "server log does not contain the API key"
fi
if [ -n "${IPAPI_KEY:-}" ] && grep -rqF "$IPAPI_KEY" "$WORK"; then
	fail "output or log contains IPAPI_KEY"
elif [ -n "${IPAPI_KEY:-}" ]; then
	pass "IPAPI_KEY not in any output or log"
fi

kill -TERM "$SERVER_PID"
if wait "$SERVER_PID"; then
	pass "server shut down cleanly"
else
	fail "server exit status $? after SIGTERM"
fi
SERVER_PID=""

echo "== $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
