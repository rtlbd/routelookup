# Security Policy

## Reporting a vulnerability

Please report security issues privately, using GitHub's **"Report a vulnerability"** button on the repository's Security tab. Do not open a public issue.

Include:
- the affected version or commit
- a description of the issue
- reproduction steps

Proof-of-concept inputs are welcome, especially for SSRF bypasses: hostnames, redirect chains or address encodings that reach an internal destination.

We aim to acknowledge reports within 5 working days.

## Scope

These are in scope:

- SSRF:
  - any way to make RouteLookup open a connection to a loopback, private, link-local, metadata or otherwise non-public address
  - any way to reach a port other than 80 or 443
- API key disclosure in responses or logs, or authentication bypass.
- Rate-limit bypass.
- Resource exhaustion that defeats the configured limits.

These are out of scope:

- Results that are wrong because a third-party provider returned wrong data.
- Deployments that deliberately disable protections, for example by binding publicly without an API key while `ROUTELOOKUP_ALLOW_PUBLIC=true` is set.
