# Changelog

All notable changes to mailchecker.

Versioning: bug fixes bump the last number (0.1.1, 0.1.2, …); significant new
features bump the middle number (0.2.0, …) and reset the last.

## 0.1.0 — 2026-11-28

First release.

### Added
- **Checks:** domain existence and RDAP registration (expiry, holds,
  transfer lock); nameservers (count, addresses, subnet diversity, direct
  authority and SOA-serial checks, parent delegation and glue, open
  recursion, open zone transfer, SOA values); DNSSEC and DANE; MX (null MX,
  implicit MX, host problems, forward-confirmed reverse DNS, inbound mail
  service); SPF; DKIM; DMARC; MTA-STS; TLS-RPT; BIMI (logo profile, mark
  certificate); SMTP (greeting, EHLO, STARTTLS, TLS version, certificate,
  plaintext AUTH, VRFY); DNS blocklists for IPs and domains; cross-check
  posture.
- **DKIM selector discovery.** Selectors are drawn from the services the
  domain uses, identified from MX hosts, MX network owners, the full SPF
  include tree, apex verification records and wildcard CNAME targets. Also
  from user-supplied, generated date-style and common selectors, and
  optionally Certificate Transparency logs. All candidates are tried, not
  just until the first hit.
  - RFC 8020: an absent `_domainkey` node proves that no keys exist.
  - Wildcard detection.
  - Dangling-CNAME and takeover-risk detection.
  - Exact key analysis (RSA modulus size, Ed25519, revocation, testing
    flag, SHA-1, service restrictions).
  - Cloud tenant name disclosure.
- **SPF evaluated recursively:** the 10-lookup and 2-void-lookup limits are
  counted across the whole include/redirect tree. Also detected: include
  loops, include/redirect targets without SPF, more than 10 MX names behind
  an `mx` term, duplicate includes, terms after `all`, an ignored redirect,
  and broad ranges.
- **DMARC:** `sp`/`np` weaker than `p`, `pct`, DMARCbis `t=y`, external
  report-destination authorization, organizational-domain inheritance, and
  full syntax checks.
- **MTA-STS per RFC 8461:** no redirects, `text/plain` only, valid
  certificate, one-label wildcard matching against every MX host, `max_age`
  range.
- **Domains without MX** are evaluated for spoofing protection
  (`v=spf1 -all`, DMARC `p=reject`).
- **Open-relay probe** (`--relay-test`, opt-in). It stops at RCPT TO and
  never sends DATA. Five address variants are tried.
- **Port-25 egress test:** a blocked network is reported as such, not as
  servers being down.
- **Blocklist zone health checks** and refusal-code handling. Optional
  Spamhaus DQS and Abusix keys, and a separate blocklist resolver.
- **DNS backends:** the system resolver (dnspython) or DNS-over-HTTPS.
- **Output:** console (default; panels plus a summary table), CSV (one row
  per domain with per-check status and findings columns) and JSON
  (everything).
- **Run options:** parallel workers, a progress display, `--passive`, and
  `--fail-on` exit codes.
- **Start-of-run banner** on stderr, matching domainfinder's style.
- `start-venv.sh` creates and activates the virtual environment.
