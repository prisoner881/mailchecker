# Changelog

All notable changes to mailchecker.

Versioning (from 1.0.0): bug fixes and severity or wording corrections bump
the last number (1.0.1, …). New checks and features bump the middle number
(1.1.0, …). Changes that break the CSV or JSON layout, or rename finding
identifiers, bump the first number (2.0.0).

## Unreleased (sourcecache branch feature/one-cache)

### Added
- **The shared source cache by default.** With no addresses given, mailchecker asks sourcecache's
  `/discover` (sourcecache 0.17.1) and uses its proxy, web port, DNS listener (unless `--resolver`)
  and CA certificate; when it is not running, everything is asked directly. `--no-source-cache` /
  `MAILCHECKER_SOURCE_CACHE=off` turns it off.
- **`--fresh`** (`MAILCHECKER_FRESH=1`): sourcecache fetches again every answer the run needs, even
  unexpired ones (header `X-Source-Cache-Fresh-After`, also on WHOIS's CONNECT; EDNS option 65432 on
  DNS questions), for a domain that has just changed hands or registrar.
- **BIMI logos and mark certificates through the shared cache's web port** (sourcecache 0.12.0),
  off unless set: `--web-proxy` / `MAILCHECKER_WEB_PROXY`. Redirects are followed hop by hop through
  it; its error for a site it could not reach (`X-Source-Cache: ERROR`) counts as a connection
  error, not as the site's status. The MTA-STS policy is always fetched directly: its check reads
  the policy host's live TLS certificate.

## 1.2.0 — 2026-12-15

### Added
- **Public sources through a shared cache** ([sourcecache](https://github.com/prisoner881/sourcecache)), off unless set: `--source-proxy` / `MAILCHECKER_SOURCE_PROXY` and `--source-ca` / `MAILCHECKER_SOURCE_CA`. RDAP, WHOIS, Certificate Transparency and DNS over HTTPS then go through it; hosts it does not serve are asked directly. The domain's own servers never go through it: MTA-STS and BIMI files, SMTP and TLS checks of the MX hosts, and the questions put to the domain's own nameservers. Point `--resolver` at its DNS listener for recursive lookups. A run stops at the start if the cache does not answer.

## 1.1.2 — 2026-11-30

### Changed
- **No guessing after a complete NSEC walk.** When the zone's NSEC chain
  has named every selector under `_domainkey`, the generated and common
  selector lists (about 200 lookups) are skipped; selectors you supply and
  those derived from the services in use are still looked up. Results are
  unchanged; the run is faster and `selectors_tried` is smaller.

## 1.1.1 — 2026-11-30

### Fixed
- **"Other selectors may exist" after a complete NSEC walk.** When the
  zone's NSEC chain is followed past the last name under `_domainkey`, the
  selectors read from it are every name there, so the note was wrong. It is
  now left out, and `dkim.nsec_selectors` says the list is complete. The
  JSON data records the names and whether the walk was complete
  (`nsec_selectors`, `nsec_complete`).

## 1.1.0 — 2026-11-30

### Added
- **DKIM selectors read from DNSSEC records.** A zone signed with plain
  NSEC proves names missing by naming the next name that exists, so the
  names under `_domainkey` can be read in order. The tool now walks that
  chain (asked of one of the domain's nameservers directly, at most 40
  steps) and tries every selector it names (`found_via: dnssec_nsec`,
  reported as `dkim.nsec_selectors`, INFO). Unsigned zones, NSEC3 and
  compact denial reveal nothing, and underscore names such as `_adsp` are
  skipped. In the 400-domain test, one government domain's key was under a
  selector that 220 guesses missed. `--no-dkim-nsec` (or
  `MAILCHECKER_DKIM_NSEC=0`) turns this off; the JSON settings record it.

### Changed
- **Swapped glue is a WARN** (`nameservers.swapped_glue`). Glue that holds
  another of the zone's nameservers' addresses instead of the host's own
  (typically swapped between two hosts) was a FAIL (`bad_glue`); lookups
  still reach a server for the zone, so it is now a WARN. Glue pointing
  anywhere else is still a FAIL.

### Fixed
- **Failed network-owner lookups were silent.** When the RDAP lookup of the
  MX addresses' network owner failed, the "belong(s) to" line was simply
  left out. It is now reported (`mx.rdap_unavailable`, INFO), and failed
  lookups are no longer cached for the rest of the run, so later domains on
  the same network retry. The JSON data lists them (`network_owner_failed`).
- **A check with an INFO status could show no reason in the console.** When
  the only INFO findings were ones the console hides without `-v` (such as
  `dkim.resolver_disagrees`), the check showed INFO with nothing under it.
  Those findings are now shown when they are the reason for the status.

## 1.0.9 — 2026-11-30

### Fixed
- **Compact denial from signers that answer NOERROR even to plain
  queries.** 1.0.8 relied on nameservers answering NXDOMAIN for missing
  names when DNSSEC is not requested; some don't. When a direct query gets
  NOERROR with no records, the tool now repeats it with DNSSEC requested and
  treats the name as missing if the NSEC record at that name lists NXNAME
  (RFC 9824's marker for a name that does not exist). This applies to
  `_domainkey` and to the random selectors used to detect "every name
  exists" behaviour.

## 1.0.8 — 2026-11-30

Fixes from the 400-domain test run.

### Fixed
- **DNSSEC-signed zones looked as if every DKIM name existed.** Some
  signers answer NOERROR, with a minimal NSEC record, for names that don't
  exist when the resolver requests DNSSEC (compact denial of existence);
  asked without DNSSEC, the same nameservers answer NXDOMAIN. The two random
  selectors used to detect wildcards and "every name exists" behaviour were
  looked up through the resolver, so on such zones the tool reported
  `dkim.noerror_everything` and could not tell whether keys existed, even
  though the nameservers' own answer about `_domainkey` (asked directly
  since 1.0.7) was clear. Whether the random names exist is now asked of the
  same nameserver directly; the resolver's answers are still used to spot
  wildcard records. On such zones a missing `_domainkey` is again reported
  as "no DKIM keys", and keys below an NXDOMAIN `_domainkey` as an RFC 8020
  violation.
- The detail of `dkim.resolver_disagrees` now mentions compact denial as a
  cause, besides the resolver's cache.

## 1.0.7 — 2026-11-30

### Fixed
- **Whether `_domainkey` exists is asked of the domain's own nameservers.**
  The answer came from this host's resolver, which may answer from its
  cache: one that had cached selector records below `_domainkey` answered
  that the name exists, hiding an RFC 8020 violation and changing which
  selectors were tried. When direct queries are possible, one of the
  domain's nameservers that answered properly in the nameserver check is
  now asked; the resolver's answer is used only when that isn't possible
  (`--passive`, `--dns doh`) or no authoritative answer comes back. A
  resolver that disagrees is reported (`dkim.resolver_disagrees`, INFO), and
  the JSON data records where the answer came from
  (`domainkey_node_source`).

## 1.0.6 — 2026-11-30

### Changed
- **Malformed replies from one nameserver are a WARN when the others
  answer properly** (`nameservers.ns_unreachable`, was FAIL). Replies that
  don't match the query, from a server whose siblings answer correctly, often
  come from filtering or rate-limiting of addresses other than public
  resolvers', which ordinary resolvers don't hit, or from an intermittent
  fault. The detail says so. Timeouts, normally formed refusals (lame
  delegation), and malformed replies from every nameserver stay FAIL or
  ERROR as before.

### Fixed
- **A server whose reply doesn't match the query gets one more try after a
  short pause** before it is reported, so a briefly erratic server is not
  reported at all.

## 1.0.5 — 2026-11-30

Fixes from re-testing the 1.0.4 changes.

### Fixed
- **Stale glue could be hidden by the resolver.** Glue was compared with
  the nameserver addresses this host's resolver returned, and some
  resolvers answer from the parent's glue itself, so stale glue matched
  itself. Glue is now compared with the A and AAAA records published by
  the nameserver host's own zone, asked of that zone's nameservers
  directly; the resolver's answer is used only when they can't be asked.
  When the resolver also returns the stale address, the finding's detail
  says so. Those addresses are recorded in the JSON data
  (`ns_authoritative_ips`).
- **Replies that don't match the query are retried, then described.** A
  nameserver reply that doesn't match the question is retried once, and a
  good second reply is used. If it still doesn't match, the error says how
  it differed (no question section, a different query ID or question) and
  gives the reply's response code.
- **Wording when every nameserver gave unusable replies.** The report said
  none of them "answered"; it now says none gave a usable answer, and lists
  each server's error.

## 1.0.4 — 2026-11-30

Fixes from re-testing the 1.0.3 changes.

### Fixed
- **Direct nameserver queries fall back to TCP** after UDP fails (twice
  unanswered, or a malformed UDP reply). This covers networks that drop
  large UDP replies, and servers whose UDP answers are broken.
- **The parent-delegation and glue check gave up silently** when the parent
  zone's servers didn't answer, or answered without a delegation. It now
  tries the next server, and reports `nameservers.parent_unchecked` (INFO)
  when none gives one. The glue the parent returned is recorded in the JSON
  data (`parent_glue`).

## 1.0.3 — 2026-11-30

Fixes from re-testing the 1.0.2 changes on seven domains.

### Added
- **Nameservers that disagree on the NS set** (`nameservers.ns_set_mismatch`,
  WARN). Each authoritative server is asked for the domain's NS records and
  the answers are compared. One domain's servers return different lists, so
  which nameservers a resolver sees depends on which server it asked; a
  private-address nameserver appeared in one run and not the next.
  Nameservers that only some servers list now also get the address checks.

### Fixed
- **Glue findings came and went between runs.** Direct queries were sent
  without EDNS, capping answers at 512 bytes, and the registry dropped
  optional glue records to fit when a domain has many nameservers. Direct
  queries now use EDNS with a 1232-byte buffer.
- **A nameserver that sends a malformed response** is reported as "gave an
  unusable response (…)", not "did not answer".

## 1.0.2 — 2026-11-30

Fixes from the 300-domain validation run (fifteen companies per NAICS
sector).

### Fixed
- **Glue with extra addresses was a FAIL.** When the parent's glue for a
  nameserver includes its real address plus one the zone doesn't publish
  (stray IPv6 glue, for example), it is now a WARN (`nameservers.extra_glue`)
  naming the extra address. Glue with no address in common remains a FAIL.
- **"Outbound DNS may be blocked from this host"** was reported whenever none
  of a domain's nameservers answered direct queries, even when DNS worked for
  every other domain. A root server is now queried first. If it answers, the
  message says the domain's own nameservers didn't answer direct queries.
- **A single lost UDP packet made a nameserver "not answer".** Direct queries
  that time out are retried once.

### Changed
- **DMARC: a missing `;` between tags is named** (`dmarc.missing_separator`),
  e.g. `rua=mailto:… ruf=mailto:…`. The tag after the gap is ignored by
  receivers, and an affected reporting address is invalid. This replaces a
  less specific "not a mailto: URI" warning.

## 1.0.1 — 2026-11-29

Fixes from the second 100-domain validation run (five more companies per
NAICS sector).

### Fixed
- **A DKIM CNAME target containing invalid characters was reported as a
  domain-takeover risk** ("whose domain is not registered"). One domain's
  target had a stray `)`; such a name can't be registered by anyone. It is
  now a WARN naming the invalid characters. When the target with the stray
  characters removed holds the key, the finding names it as the intended
  target. The name is also shown without DNS escaping (`)` rather than `\)`).
- **BIMI `a=self` was a FAIL** ("a= must be an https:// URL"). `self` is an
  early-draft value meaning "no mark certificate"; it is now reported as such
  (INFO).
- **The open zone-transfer test required only an SOA in the answer.** A
  transfer now counts as allowed only when the answer carries zone records
  beyond the SOA, so a server answering with just an SOA is not flagged.

### Changed
- A DKIM key whose base64 has an impossible length is reported as "truncated
  or corrupted" with the length, not just "not valid base64".

## 1.0.0 — 2026-11-29

First stable release. No functional changes from 0.2.21.

1.0.0 was validated on 100 large-organization domains, five from each of
the 20 NAICS sectors. They were run repeatedly through development, and
twice in full on a network where the direct nameserver tests, WHOIS and
complete blocklist coverage could run. Every change in results between
runs was traced to an intended fix or to changes in the domains themselves.

- **Checks:** domain registration (RDAP with WHOIS fallback), nameservers,
  CNAME use, DNSSEC/DANE, MX, SPF (recursive), DKIM (multi-source selector
  discovery), DMARC, MTA-STS, TLS-RPT, BIMI (schema and certificate chain),
  SMTP/STARTTLS with an opt-in open-relay probe, 37 IP and 5 domain
  blocklists plus Sender Score, and cross-check posture.
- **Output:** console, CSV and JSON. Finding identifiers, CSV columns and
  the JSON layout are now stable within 1.x.
- **SMTP and open-relay probes** have been tested against a local server,
  but not yet against live mail servers (outbound port 25 was unavailable
  during validation).

## 0.2.21 — 2026-11-29

### Fixed
- **The check for nameservers that answer "exists" for missing names gave
  different verdicts from run to run** on domains whose nameservers disagree
  with each other. It relied on a single random selector. Two are now
  queried. Nameservers that answer one with NXDOMAIN and the other with
  NOERROR are reported as inconsistent (`dkim.noerror_inconsistent`), and the
  `_domainkey` inference is marked unreliable in both cases.

## 0.2.20 — 2026-11-29

Fixes from a 100-domain run on a network where the direct nameserver tests
and WHOIS could run.

### Fixed
- **Serial mismatches between independent DNS providers were a WARN.** SOA
  serials are now compared within each provider's servers. In a
  multi-provider setup (for example two hosted DNS services), separate serials
  are normal and reported as INFO (`nameservers.serials_per_provider`). A
  mismatch among one provider's servers is still a WARN.
- **WHOIS expiry dates in the .edu registry's format were not read**
  (`Domain expires:`), so .edu domains got no registration data.

### Changed
- **A primary nameserver missing from the parent zone is INFO**, as in DoH
  mode. It fired on 15 of 100 large-company domains, nearly all deliberate
  hidden primaries.
- **The MTA-STS policy host is resolved before the policy is fetched.** One
  that doesn't resolve is reported as such (`mta_sts.policy_host_missing`),
  naming the CNAME target when the host is a dangling alias. Previously
  this was only "unreachable".

## 0.2.19 — 2026-11-29

Found while re-running all NAICS batches on 0.2.18.

### Added
- **Failed DKIM selector lookups are reported** (`dkim.lookups_failed`, INFO,
  with `selector_lookups_failed` in the data). These are lookups that still
  fail after retries. DKIM confidence drops to medium, since a key under one
  of those selectors may have been missed. Previously a failed lookup looked
  the same as a selector that doesn't exist.
- **One more bulk-sending service is recognized** (its DKIM CNAME targets and
  SPF include).

## 0.2.18 — 2026-11-29

Fix found while re-running the earlier NAICS batches on 0.2.17.

### Fixed
- **A transient RDAP failure silently skipped the domain's registration
  checks.** It was reported as "no registration data (registry may not offer
  RDAP)". RDAP lookups that time out, hit a rate limit or get a server error
  are now retried once. If the lookup still fails and WHOIS gives nothing,
  the domain check reports an ERROR (`domain.registration_lookup`) saying
  expiry and holds were not checked. A genuine "no RDAP data" answer (404)
  remains an INFO.

## 0.2.17 — 2026-11-29

Improvement from testing domains in NAICS sector 61 (education).

### Changed
- The posture warning that nothing tells receivers to reject spoofed mail
  (`posture.softfail_no_dmarc`) now also covers SPF ending in `?all` and SPF
  with no `all` mechanism, when DMARC does not enforce. It previously
  covered only `~all`.

## 0.2.16 — 2026-11-29

Improvement from testing domains in NAICS sector 54 (professional services).

### Changed
- **A truncated DKIM key is reported as truncated.** When `p=` decodes to
  fewer bytes than its own encoding declares, the finding says so ("declares
  162 bytes but only 139 are present"); this is usually a long TXT record
  that lost part of its text. It previously said only that `p=` does not
  decode to a public key.

## 0.2.15 — 2026-11-29

Fix from testing domains in NAICS sector 53 (real estate).

### Changed
- **Several TXT records at one DKIM selector are a FAIL only when they
  publish different keys.** Records that carry the same key (differing only
  in spacing, for example) verify reliably; they are now a WARN
  (`dkim.duplicate_records`) recommending clean-up.

## 0.2.14 — 2026-11-29

Improvement from testing domains in NAICS sector 52 (finance and insurance).

### Added
- **Nameservers that don't answer for missing names**
  (`nameservers.nonexistent_unanswered`, WARN). A random name in the zone is
  queried; it must get NXDOMAIN. One domain's nameservers time out instead,
  so every receiver lookup of an optional mail record (MTA-STS, TLS-RPT, DKIM
  selectors) hangs, delaying mail and causing temporary errors. Previously
  only the resulting lookup ERRORs appeared, with no explanation.

## 0.2.13 — 2026-11-29

Fix from testing domains in NAICS sector 51 (information).

### Fixed
- **A wildcard TXT record that is not a DKIM key flooded the report.** One
  domain answers every name under `_domainkey` with its SPF record, and got
  214 "not a DKIM key" WARNs, one per guessed selector. Non-DKIM wildcard
  answers are now treated as the wildcard: reported once, and ignored on
  guessed selectors.
- The obsolete-DomainKeys-policy note now requires an `o=` tag, not just the
  text "o=" anywhere in the record.

## 0.2.12 — 2026-11-29

Changes from testing domains in NAICS sectors 48–49 (transportation).

### Changed
- **One finding per blocklist and kind of address** (MX, SPF, inbound-only
  MX, third-party relay), listing every address. One domain had four
  near-identical FAILs and eight near-identical WARNs for addresses on the
  same two lists. Every listing is still in the data.
- **UCEPROTECT Level 1 listings are WARN, not FAIL.** Given the list's
  aggressive listing policy and little use by large receivers, a FAIL
  overstated the likely impact on mail delivery.

## 0.2.11 — 2026-11-29

Improvement from testing domains in NAICS sectors 44–45 (retail).

### Added
- **Mistyped DKIM CNAME targets are diagnosed.** When a selector's CNAME
  target doesn't exist but its `._domainkey.` / `.domainkey.` variant holds
  the key, the finding names the intended target (`suggested_target` in the
  data). Seen as `s1._domainkey.u…` written for a bulk-sending service's
  `s1.domainkey.u…` hosts, which leaves the domain's mail through that service
  failing DKIM.

## 0.2.10 — 2026-11-29

Fix from testing domains in NAICS sector 42 (wholesale trade).

### Fixed
- **A timed-out HTTPS fetch was a FAIL against the domain.** MTA-STS policy,
  BIMI logo and mark-certificate fetches that time out or lose their
  connection are now retried once, then reported as ERROR ("could not be
  checked from here"). The cause may be on the checking side, or the server
  may be blocking automated clients. HTTP error statuses, refused
  connections and certificate problems remain FAILs.

## 0.2.9 — 2026-11-29

Improvements from testing domains in NAICS sectors 31–33 (manufacturing).

### Added
- **A major cloud office suite's US government cloud is recognized:** its MX
  hosts, SPF include and DKIM delegations, including tenant-name extraction.

### Changed
- Reverse-DNS findings for an implicit-MX domain's fallback address (its
  address record, usually a web server) are INFO. Reverse DNS matters for
  sending addresses, not for that host.

## 0.2.8 — 2026-11-29

Improvements from testing domains in NAICS sector 23 (construction).

### Changed
- An invalid MTA-STS policy-host certificate gives its reason in the
  message, e.g. "(certificate has expired)".
- A DKIM selector whose TXT record holds a host name is reported as what it
  almost always is: a CNAME entered as TXT, leaving the selector with no key.
- A security gateway provider is also recognized from a second MX/SPF domain it uses.

## 0.2.7 — 2026-11-29

Fix from testing domains in NAICS sector 22 (utilities).

### Changed
- **Blocklist listings of inbound-only MX addresses are one level lower**
  (FAIL → WARN, WARN → INFO). These are MX addresses that SPF does not name
  as senders. The finding says the listing matters mainly if the address
  also sends mail, and for a recognized gateway that only the provider can
  delist it. Without an evaluated SPF record, MX addresses are still treated
  as possible senders, as are low Sender Scores. Listings gain
  `inbound_only` in the data.

## 0.2.6 — 2026-11-29

Fixes from testing domains in NAICS sector 21 (mining, oil and gas).

### Fixed
- **A web server reported as the inbound mail service.** For a domain with
  no MX, its web server on a cloud network was reported as "Inbound mail
  handled by" a cloud provider's sending service. Two causes:
  - That service's MX pattern matched any host on the provider's cloud; it
    now matches only the service's inbound mail servers.
  - The fallback that looks up who owns the MX addresses was presented as
    the mail service. It is now reported as the network owner
    (`mx.network_owner`, `network_owners`), feeds only the DKIM selector
    hints (`network_provider_keys`), and is not used for implicit-MX domains.
- **Missing DKIM is INFO** (`dkim.none_no_mail_signs`), not FAIL, for a domain
  with no MX and no SPF senders, since nothing suggests it sends mail.
- **The posture check's non-mail-domain advice** (publish `v=spf1 -all` and
  DMARC `p=reject`) now also covers implicit-MX domains that authorize no
  senders. It previously reported them as "consistent".

## 0.2.5 — 2026-11-29

Fixes from testing domains in NAICS sector 11 (agriculture and forestry).

### Fixed
- **Receive-only domains need no DKIM.** A domain whose SPF authorizes
  nobody (`v=spf1 -all`) but which receives mail no longer gets a DKIM FAIL
  for publishing no keys.
- **False NXDOMAIN at `_domainkey`.** When `_domainkey` answers NXDOMAIN but
  a targeted selector exists anyway, the nameservers have violated RFC 8020,
  so the full selector list is now tried as well (`domainkey_node:
  noncompliant`). Previously the common list was skipped, missing keys.

### Changed
- Private or reserved ranges in an SPF record are reported as one finding
  per record, listing the ranges, rather than one finding per range.

## 0.2.4 — 2026-11-29

DKIM selector discovery improvements, measured on 13 real domains: 88 → 96
keys found, with no false hits.

### Added
- **Account-specific selectors from SPF includes.** An include that embeds
  an account ID yields that account's selectors. One marketing platform first:
  `<id>.spfNN.<platform domain>` gives `hs1-<id>` and `hs2-<id>`. Found
  `spf_account:<service>` in `found_via`.
- **Organization-name selectors:** the domain label and variants (`example`,
  `example1`, `example2`, `exampledkim`, `example<year>`, …). Found
  `org_name`.
- **Service recognition:** a marketing-automation platform (`m1`/`m2`/`m3`)
  and an events platform. Recognized DKIM CNAME targets now cover every host
  of one bulk-mail service (not just its first), plus two more sending services.
- **`likely_service`** for keys without a CNAME, when exactly one detected
  service uses the selector. Shown with `?`.
- **Coverage note** (`dkim.random_selectors`) when a service that signs with
  unguessable random selectors (some cloud and transactional sending services) is detected but none of
  its keys could be found.
- **Detection of nameservers that answer "exists" for missing names**
  (`dkim.noerror_everything`). The `_domainkey` inference is marked
  `unreliable` and the tool never concludes "no DKIM" for such domains.
  Seen on two of the 13 test domains.

### Changed
- The console and CSV DKIM summaries show each key's service (`s1 (rsa
  2048, <service>)`), taken from the CNAME target, so keys are no longer
  credited to whichever service's hint led to the lookup.

## 0.2.3 — 2026-11-29

### Changed
- **Missing reverse DNS on inbound-only MX addresses is INFO.** It used to
  be a WARN. The WARN remains for MX addresses that SPF also names, since
  they send the domain's mail. The reverse-DNS findings are now evaluated
  after SPF, as a separate step (`mx.rdns_findings`). New finding IDs:
  `mx.no_ptr_inbound`, `mx.fcrdns_inbound`.
- **Network-wide blocklists report one finding.** Lists that cover whole
  networks or countries (UCEPROTECT Level 3, Services.net) produce one
  INFO finding with the affected addresses, instead of one per address.
  Every listing is still in the data.
- **A missing DKIM selector target from a hosted mailbox service** (one of the hosted
  service's rotating pair) is described as a rotation risk: mail is
  unaffected until the service rotates onto that selector. Other dangling
  selectors keep the "mail signed with it would fail DKIM" wording.

### Added
- **Internal SOA primary names** are reported (`nameservers.soa_internal_name`):
  a private-use suffix such as `.local`, a name that doesn't exist in public
  DNS, or a name that resolves only to private addresses. It exposes internal
  naming. Such a name is no longer also reported as a possible hidden primary.

## 0.2.2 — 2026-11-29

### Changed
- **Sender Score on inbound-only MX addresses is INFO, not WARN.** A
  sending-reputation score mostly reflects volume on an address that only
  receives mail. Scores under 70 still warn for addresses the domain's mail
  is sent from: its SPF addresses and third-party relays, or an MX address
  that SPF also names. `reputation_scores` entries gain `sends_mail`.
- The SPF macro note names the records that use macros (the domain's own,
  or the included records). It no longer says "Record uses macros" when only
  an include does. New `macro_records` in SPF data.

### Fixed
- **Transient DNS failures produced wrong results in larger runs.** Seen with
  DNS-over-HTTPS and 11 domains in parallel: a lookup timeout was cached for
  the whole run, so one failure gave several domains the same temperror.
  - Failed lookups are now retried twice, spaced out, and never cached.
  - DoH runs at most 24 lookups at once.
  - Results across repeated runs are now identical.
- **A failed lookup reported as a missing record.** A nameserver whose
  address lookup failed was a FAIL ("does not resolve"). A domain with no MX
  whose address lookups failed was reported as unable to receive mail. Both
  are now ERRORs.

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
