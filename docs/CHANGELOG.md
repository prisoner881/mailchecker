# Changelog

All notable changes to mailchecker.

Versioning: bug fixes bump the last number (0.1.1, 0.1.2, …); significant new
features bump the middle number (0.2.0, …) and reset the last.

## 0.2.1 — 2026-11-29

### Fixed
- **SPF third-party relays reported as the domain's own addresses.** `a:` and
  `mx:` terms that name hosts outside the domain are third-party (often
  shared) relays. They are now kept apart (`relay_ips` in SPF data) and
  checked as such. A listing names the relay host, is one level lower in
  severity, and says only the provider can delist it.
- **Sender Score switched off by the health check.** The check treated a
  score returned for 127.0.0.1 as "answers for everything". For reputation
  services, only a refusal or no answer now disqualifies.
- **Blocklist lookups failing under load** (seen with UCEPROTECT). Lookups
  are limited to 4 at a time per list. Failures are retried twice, 1 and 3
  seconds apart, without reusing the cached failure. A list that still
  fails is dropped for the rest of the run.
- **Port 25 wrongly reported as blocked.** The port-25 test host was tried
  over IPv6 first. On a machine with an IPv6 address but no working IPv6
  route, the attempt hung until the timeout. The test now uses IPv4, like
  the MX probes. A failed test no longer stops the MX probes: the
  "probably blocked" error is reported only when the MX hosts don't answer
  either.

## 0.2.0 — 2026-11-28

### Added
- **CNAME check** (new report row and CSV columns `cname_status`,
  `cname_findings`): flags a CNAME at a registered domain's apex, a subdomain
  that is an alias (it silently uses the target's MX and SPF), and nameservers
  that are aliases. Mail-related names delegated by CNAME are reported as
  information. When direct queries are possible, the zone's own nameservers
  are asked about multiple CNAMEs and CNAMEs alongside other records.
- **Primary nameserver listed at the parent:** the SOA's primary must appear
  in the parent zone's NS set. Without direct queries, it is compared with
  the zone's NS records instead.
- **WHOIS fallback** (port 43) for registration data when a registry has no
  RDAP. The server is discovered through IANA, and the registrar's server is
  followed. Parses expiry dates in the common registry formats and the
  status values. `--no-whois` / `MAILCHECKER_WHOIS=0` turn it off.
- **19 more blocklists:** 0SPAM (BL, RBL), Spam Eating Monkey (BLACK,
  BACKSCATTER, IPv6), Suomispam, ZapBL, Mailspike Z, JIPPG, KEMPTBL, Schulte,
  NoSolicitado, Fabel Sources, Anonmails, Services.net, Tor exit nodes, and
  Spamrats (Dyna, NoPtr, Spam). 37 IP lists in all.
- **Sender Score reputation**, reported as a score (WARN under 70) in
  `reputation_scores`.
- **BIMI logo validation** against the official SVG Tiny Portable/Secure
  RELAX NG schema (bundled; new dependency `lxml`), with plain-language
  hints. The parser does not expand entities or fetch anything.
- **BIMI mark certificate chain validation** against the bundled roots of
  the BIMI Group's recognized Mark Verifying Authorities, checking
  signatures, validity periods and CA flags. `--bimi-roots FILE` /
  `MAILCHECKER_BIMI_ROOTS` add roots.
- **BIMI certificate logo:** the logo embedded in the mark certificate is
  extracted, validated, and compared with the `l=` logo. The certificate
  type (VMC or CMC) and mark type are reported.

### Changed
- The blocklist health check also sets aside a list that refuses, or fails
  to answer, the 127.0.0.1 probe. Lists without a test entry previously
  slipped through.

### Fixed
- Blocklist lookups of IPv4-mapped IPv6 addresses built an invalid query name.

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
