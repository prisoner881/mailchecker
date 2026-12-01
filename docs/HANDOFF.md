# mailchecker: project handoff

This document is for whoever takes over mailchecker. It covers the project's state and how the code is organized, the design decisions and the evidence behind them, how the tool was validated, how to release and maintain it, and what is still open.

For how to use the tool, see [README.md](README.md). For what changed in each version, see [CHANGELOG.md](CHANGELOG.md).

---

## 1. Status at a glance

| | |
|---|---|
| **Current version** | 1.1.2 (tagged `v1.1.2`) |
| **Repository** | `prisoner881/mailchecker`, default branch `main` |
| **Language / runtime** | Python 3.12 or later; built for the Python 3 shipped with Ubuntu 26.04 LTS. CI runs 3.12, 3.13 and 3.14. |
| **Size** | About 6,000 lines of code in `src/`, about 2,400 lines of tests. |
| **Tests** | 154 unit tests, all passing, no network needed. |
| **Validation** | Run against 400 real domains (20 per NAICS sector), with every changed finding checked against independent sources. |
| **Production readiness** | DNS, authentication, transport-policy and reputation checks: **ready**. SMTP and open-relay tests: **not yet validated against real mail servers** (see [section 9](#9-open-items-and-recommended-next-steps)). |

---

## 2. Purpose and scope

mailchecker evaluates the email configuration and security of one domain or a list of domains. It replicates the DNS-based tests of popular online email diagnostic sites and improves on several. It reports every misconfiguration with a severity, a stable finding ID and a confidence level.

**In scope:**
- Domain registration (RDAP, port-43 WHOIS fallback).
- Nameservers: authority, delegation and glue, serials, NS-set consistency, AXFR, open recursion, SOA values.
- CNAME misuse.
- DNSSEC and DANE.
- MX, including null MX and implicit MX.
- SPF, fully recursive.
- DKIM, including selector discovery.
- DMARC.
- MTA-STS and TLS-RPT.
- BIMI, with schema and certificate-chain validation.
- SMTP: banner, STARTTLS, certificates.
- An opt-in open-relay probe.
- DNS blocklists and reputation.
- A cross-check of the whole posture.

**Out of scope, by decision:**
- **Message mode:** analyzing a received message's headers, signatures and alignment. It was identified as a gap but deliberately deferred; see [section 9](#9-open-items-and-recommended-next-steps).
- **Monitoring and alerting:** judged not relevant.
- **Networks that block outbound DNS.** The production environment always has direct DNS. `--dns doh` exists as a fallback, but it skips every check that queries nameservers directly. That includes DNSSEC-based selector discovery, which won't be extended to work over DNS-over-HTTPS.

**Project rules set by the owner:**
- All documentation lives in `/docs`. README and CHANGELOG are required, and both are updated with every version.
- Documentation must not name specific companies. Use generic descriptors ("a large mailbox provider", "a cloud DNS service"), except when naming a source the tool itself uses: blocklist operators, `rdap.org`, `crt.sh`, `dns.google` and the BIMI Group.
- A virtual environment is defined (`start-venv.sh`), and pip dependencies are fine within it.
- Output formats: console (default), CSV and JSON.
- The console banner follows the owner's other projects: a framed panel on stderr, or a plain `mailchecker <version>` line when stderr isn't a terminal.
- Changes are pushed to the repository after every version.

---

## 3. Repository layout

```
.env.example              every setting, documented
.github/workflows/tests.yml   CI: pytest on 3.12 / 3.13 / 3.14
LICENSE                   MIT
pyproject.toml            package metadata, dependencies, entry point
start-venv.sh             creates/activates .venv (must be sourced)
docs/
  README.md               user documentation
  CHANGELOG.md            every version since 0.1.0
  HANDOFF.md              this document
  DATA-SOURCES.md         provenance of the bundled data files
src/mailchecker/
  __init__.py             version, name, tagline (the banner text)
  __main__.py             python -m mailchecker
  cli.py                  argument parsing, input reading, output dispatch, exit codes
  config.py               Settings dataclass; env vars MAILCHECKER_*; .env loading
  context.py              RunState (shared per run) and Ctx (per domain)
  models.py               Status, Finding, CheckResult, DomainReport, CHECK_ORDER
  runner.py               check ordering, dependencies, parallelism
  dns.py                  DNS front end + system and DNS-over-HTTPS backends; direct queries
  http.py                 shared HTTPS client, certificate capture, retry helper
  rdap.py                 RDAP via rdap.org (domain registration, IP network owner)
  whois.py                port-43 WHOIS with IANA referral
  domains.py              input normalization, organizational domain (tldextract)
  providers.py            fingerprints of ~33 hosted mail services
  banner.py               the startup banner
  checks/
    domain.py  nameservers.py  cname.py  mx.py  spf.py  dkim.py  dmarc.py
    mta_sts.py (also TLS-RPT)  bimi.py  smtp.py  blocklists.py  posture.py
  output/
    console.py  csvout.py  jsonout.py  summary.py (one-line per-check summaries)
  data/
    dkim_selectors.txt    ~150 common selectors, by prevalence
    svg_tiny_ps.rng       BIMI SVG Tiny PS schema (RELAX NG)
    bimi_roots.pem        Mark Verifying Authority roots
tests/                    154 tests; helpers.py holds the in-memory DNS (FakeBackend)
tools/
  compare_runs.py         diffs two batch runs' CSV output (regression checks)
```

---

## 4. Architecture

### Flow

1. **CLI (`cli.py`).** It reads domains from arguments or files and normalizes them: URLs and email addresses are reduced to a domain, IDNs become punycode, and invalid entries are reported. It builds `Settings` from defaults, then `.env`, then environment variables, then command-line options, and prints the banner.
2. **Runner (`runner.py`).** It builds one `RunState` per run: the DNS front ends, the HTTP client, caches, and per-blocklist state. Domains are evaluated in parallel (`--workers`, default 8). Within a domain, checks run in stages, because later checks read earlier checks' data:
   1. `domain.exists`. A nonexistent domain stops here.
   2. In parallel: registration, `nameservers`, `mx`, `spf` and `dmarc`. After this stage come `sends_mail` (does SPF authorize any sender?) and MX reverse DNS, which needs SPF's view of which addresses send.
   3. In parallel: `dkim`, `mta_sts`, `dnssec`, `bimi` and `cname`. BIMI needs DMARC. DKIM and CNAME use the nameserver probes. Then `tls_rpt`.
   4. In parallel: `smtp` and `blocklists`. Then `posture`, which cross-checks everything.

   Every check runs inside a guard. A crash becomes an `ERROR` finding (`<check>.internal`) and never stops the run.
3. **Output.** Console (`rich`), CSV (one row per domain), or JSON (everything, including each check's full data and the settings used).

### Data model

- A **Finding** has an ID (`check.name`), a status (PASS, INFO, WARN, FAIL, ERROR, SKIP), a message and an optional detail.
- A **CheckResult** has findings, a confidence (high, medium, low) and free-form `data`. Its status is its worst finding.
- A **DomainReport** has the checks, a mail profile (`active`, `null_mx`, `implicit_mx`, `no_mail`, `nonexistent`), `sends_mail`, notes, and an overall status and confidence.

Finding IDs and the CSV columns are a contract: renaming either means a major version.

### DNS layer (`dns.py`)

- **The `DNS` front end.** It caches successful answers only, so one failure never spreads to other checks or domains. A failed lookup is retried twice, 0.5 s and 1.5 s later. Every answer carries its rcode, so the tool can tell NXDOMAIN, NOERROR/NODATA and failure apart. A failed lookup is never reported as a missing record.
- **Backends.** `SystemBackend` uses dnspython's async resolver. `DohBackend` uses a DNS-over-HTTPS JSON endpoint, at most 24 queries at once because those services rate-limit bursts.
- **`query_server()`: direct queries to one server**, used for nameserver probes, glue, AXFR, recursion, and the DKIM node and NSEC checks:
  - EDNS with a 1232-byte buffer, so glue isn't truncated away.
  - Two UDP attempts, then one over TCP.
  - A reply that doesn't match the query is retried at once and again after a 1-second pause. If it still doesn't match, the error says how it differed.
  - An optional `dnssec=True` sets the DO bit.

### Concurrency limits

| Where | Limit |
|---|---|
| Domains | `--workers`, default 8 |
| DNS front end | 64 queries at once (24 over DNS-over-HTTPS) |
| DKIM selector lookups per domain | Capped (`PER_DOMAIN_CONCURRENCY` in `dkim.py`) |
| Each blocklist | 4 queries at once; failed queries retried 1 and 3 seconds later |

---

## 5. Key design decisions and why

Most of these came from evidence in the test batches. They are the parts most likely to look strange to a newcomer, so the reasoning is given.

### Nameservers

- **Ask the authoritative servers, not the resolver, when the question is about the domain's DNS.** A recursive resolver's answer can be wrong in ways that hide problems:
  - Some resolvers serve the parent zone's glue as if it were the real address of a nameserver. Glue is therefore compared with the A/AAAA records the nameserver host's own zone publishes, asked of that zone's servers directly. Before this change, stale glue matched itself.
  - Resolvers cache names below `_domainkey`, and then answer that `_domainkey` exists although the nameservers say NXDOMAIN.
  - Validating resolvers pass on NOERROR answers for missing names from compact-denial signers (next item).
- **Glue severity.**
  - FAIL: glue with no address in common with the host.
  - WARN, `swapped_glue`: glue holding another of the zone's nameservers' addresses. Lookups still work.
  - WARN, `extra_glue`: extra glue addresses the zone doesn't publish.
- **Unreachable nameservers.**
  - If none of a domain's nameservers answers, a root server is queried. That tells a local port-53 block apart from nameservers that ignore direct queries.
  - Malformed replies from one server while the others answer properly are a WARN, not a FAIL. They are often filtering of non-resolver addresses that ordinary resolvers never hit.
  - The delegation check reports `parent_unchecked` instead of skipping silently.
- **Serials are compared per DNS provider** (`dns_provider()`). Independent providers in a multi-provider setup keep separate serials.

### DKIM (`checks/dkim.py`)

The most involved check.

- **Whether `_domainkey` exists (RFC 8020).** An NXDOMAIN at `_domainkey` means no selector can exist, so the large guessing list is skipped. The answer is taken from one of the domain's nameservers, asked directly without DNSSEC.
- **Compact denial of existence.** Some DNSSEC signers answer NOERROR with a minimal NSEC record for names that don't exist, when the query requests DNSSEC. Through a validating resolver, such a zone looks as if every name exists. Two defences:
  - Plain direct queries, which most such signers answer with NXDOMAIN.
  - For signers that answer NOERROR even then, an NXNAME type (RFC 9824) in the NSEC at the name marks it as missing.
- **Wildcard and "every name exists" detection.** Two random selectors are looked up:
  - Their records through the resolver, to spot wildcards.
  - Whether they exist, asked of the nameserver directly.

  When names don't get NXDOMAIN, the tool never concludes "no DKIM".
- **Sources of candidate selectors,** each recorded in `found_via`:
  - selectors the user supplies;
  - names read from the zone's NSEC chain (only for zones signed with plain NSEC);
  - service fingerprints (`providers.py`) from MX hosts, SPF includes, verification TXT records, wildcard CNAME targets and the MX network owner;
  - account-specific selectors derived from SPF includes;
  - organization-name variants;
  - CT logs (opt-in);
  - generated date-style selectors;
  - the common list.
- **A false NXDOMAIN at `_domainkey`.** If a targeted selector exists anyway, that is an RFC 8020 violation (WARN), and the full list is tried after all.
- **A complete NSEC walk** has named every selector under `_domainkey`. The "other selectors may exist" note and the guessing are then skipped.
- **Key analysis** uses real parsing (`cryptography`): exact RSA modulus size, Ed25519, revoked keys, `t=y`, sha1-only, duplicate or conflicting records, truncated keys, CNAMEs entered as TXT, and dangling CNAMEs. A dangling CNAME whose target domain isn't registered is flagged as a takeover risk.

### Blocklists (`checks/blocklists.py`)

- **Health check.** Each list is asked about its test entry and about `127.0.0.1` before first use. Dead, refusing or list-everything zones are set aside and reported.
- **Refusal codes.** Codes such as `127.255.255.25x` and `127.0.0.1` mean "refused", never "listed".
- **Lower severity for some addresses.** A listing is one level lower for MX addresses that SPF doesn't name as senders (inbound-only) and for third-party relays named in SPF. Network-wide lists produce one aggregated INFO.
- **Public resolvers.** Several lists refuse queries from public resolvers. Complete results need `--dnsbl-resolver` pointing at your own recursive resolver, or API keys.

### Other checks

- **SPF.** A recursive evaluator counts the 10-lookup and 2-void limits across the whole include/redirect tree. It detects loops, and include targets without SPF (permerror). Macros are not expanded, and confidence drops to medium. Private ranges are grouped into one finding.
- **MTA-STS** follows RFC 8461:
  - no redirects, `text/plain`, a valid certificate;
  - `mx:` patterns are matched against the real MX hosts;
  - the policy host must resolve;
  - transient fetch failures are `ERROR`, not `FAIL`.
- **BIMI.**
  - The SVG is validated against the SVG Tiny PS RELAX NG schema.
  - The VMC/CMC chain is validated to the bundled roots.
  - The logo embedded in the certificate is compared with the published one.
  - BIMI requires DMARC at enforcement.
- **RDAP.** Failures are retried once, never cached, and reported (`registration_lookup` ERROR, `mx.rdap_unavailable` INFO).
- **SMTP / relay.**
  - A port-25 canary runs once per run, so a local block shows as `ERROR`, not as broken servers.
  - The relay probe uses an outside sender and recipient, plus four classic address tricks. It resets after each attempt and **never sends DATA**.

### Console

Without `-v`, only key INFO findings are shown (`_KEY_INFO` in `output/console.py`). If a check's status is INFO only because of hidden findings, those are shown, so every status has a visible reason.

---

## 6. Validation history

### Unit tests

154 tests and no network:
- **DNS** comes from an in-memory zone (`tests/helpers.py`, `FakeBackend`). A small local DNS server exercises the real resolver backend.
- **SMTP** runs against a local fake server with STARTTLS and a throwaway certificate.
- **WHOIS** runs against a local fake server.
- **BIMI chains** are generated, plus one real published mark certificate validated at a fixed date.
- **HTTPS** is mocked (`respx`).

### Real-domain batches

Domains were picked as well-known organizations, 5 per NAICS sector per batch across all 20 sectors. The owner holds the lists and the batch one-liners; they aren't in the repository because of the no-company-names rule.

| Batch | Domains | Version | Where run |
|---|---|---|---|
| 1 | 100 | 0.2.4 – 0.2.20 | Sector by sector, fixes between sectors, then all re-run; also run on the owner's network. |
| 2 | 200 | 1.0.0 | Owner's network |
| 3 | 300 | 1.0.1 | Owner's network |
| 4 | 400 | 1.0.7 | Owner's network |

Between batches, targeted re-runs of a few domains confirmed each fix (1.0.2 – 1.1.2).

**How results were verified:** every finding that changed between runs was checked against independent sources:
- Two large public DNS-over-HTTPS resolvers, one of them `dns.google` (the tool's default DoH endpoint). Queries included DNSSEC records (`do=1`), and client-subnet variation ruled out location-based answers.
- The registries' RDAP records, including nameserver glue.
- Certificate transparency logs.

`tools/compare_runs.py` produces the per-domain diff between two batches.

**Notable confirmed results from batch 4:**
- Stale glue at several organizations, confirmed against registry records.
- Registry and zone nameserver sets that differ.
- A number of RFC 8020 violations, most at one large cloud DNS service, confirmed by public resolvers.
- One government domain whose DKIM keys are found only through its NSEC chain: three keys, after 220 guesses had found none.

**What was never validated:** SMTP and open-relay tests against real servers. The owner's network (residential ISP) blocks outbound port 25, so every batch ran with `--no-smtp`.

### Behaviour of the owner's network that shaped the code

These are worth knowing when interpreting results from a similar network:
- Outbound port 25 is blocked.
- The resolver path sometimes answers from parent glue, or from its cache of names below `_domainkey`. It also passes on compact-denial NOERROR answers.
- Some nameservers send malformed or erratic UDP replies to non-resolver addresses.

---

## 7. Release process

**Versioning (from 1.0.0):**

| Kind of change | Version bump |
|---|---|
| Bug fixes, and severity or wording corrections | Patch: 1.1.x |
| New checks or features | Minor: 1.x.0 |
| Changes that break the CSV/JSON layout or rename finding IDs | Major: x.0.0 |

**Checklist for each release:**
1. Make the change with tests, and run `pytest`. All tests must pass. CI also runs on push.
2. Bump `__version__` in `src/mailchecker/__init__.py`. Update the version assertions in `tests/test_cli.py` and `tests/test_posture_output.py`.
3. Update `docs/CHANGELOG.md`: a new section at the top, under Added / Changed / Fixed, with the finding IDs involved.
4. Update `docs/README.md` wherever behaviour changed, **including the "Current version" line near the top**. Search for the old version string so none is missed.
5. Check that the docs name no companies (see the rule in [section 2](#2-purpose-and-scope)).
6. Commit as `<version>: <summary>; docs` and push to `main`.
7. Tag and push the tag:
   ```bash
   git tag -a vX.Y.Z -m "mailchecker X.Y.Z" && git push origin vX.Y.Z
   ```
   A maintainer with tag-push rights does this. Automated sessions used during development could push commits but not tags.

**Updating a local install:**
```bash
cd ~/mailchecker && git pull -q && source start-venv.sh
```
Installed in editable mode, so a pull is enough.

---

## 8. Maintenance guide

These items need periodic attention because the outside world changes.

### Blocklists (`checks/blocklists.py`, `ZONES`)

- **Adding a list:** add a `Zone(...)` entry with its key, display name, zone, `kind` (`ip`/`domain`), severity, refusal codes, test entry and flags. First confirm by hand that the zone lists its documented test entry and answers `127.0.0.1` as not listed. Then update the "Lists used" section of the README.
- **Removing a list:** delete it when it shuts down or starts listing everything. The health check sets such a list aside automatically and reports it, which is the signal to remove it.
- **Keyed zones:** `MAILCHECKER_SPAMHAUS_DQS_KEY` and `MAILCHECKER_ABUSIX_KEY` replace or add zones.

### Service fingerprints (`providers.py`, `PROVIDERS`)

- **Fields of each entry:**
  - MX host suffixes (an `re:` prefix makes it a regular expression);
  - SPF include substrings;
  - verification-TXT prefixes;
  - DKIM CNAME target substrings;
  - network-owner substrings;
  - known selectors;
  - roles (mailbox, gateway, sender);
  - SPF account-ID selector patterns;
  - `random_selectors` for services whose selectors can't be guessed.
- **What to watch:**
  - Services change their selector schemes and host names. Look out for `found_via` sources that stop producing results.
  - Network-owner names in RDAP can change; one large cloud provider's showed two different names across runs.
- **Adding a service:** add an entry and a test in `tests/test_dkim.py` or `tests/test_mx.py`.

### Other bundled data

- **Common selectors (`data/dkim_selectors.txt`):** one per line, by prevalence. Service-specific selectors belong in `providers.py`.
- **BIMI roots (`data/bimi_roots.pem`):** taken from the BIMI Group's issuer page. Re-check when the BIMI Group adds or retires a Mark Verifying Authority, and record the source URL and fingerprint in the PEM file and in [DATA-SOURCES.md](DATA-SOURCES.md). Users can add roots with `--bimi-roots`.
- **Public suffix list:** comes with `tldextract`, as a bundled snapshot. Update it by upgrading `tldextract`.
- **SVG Tiny PS schema (`data/svg_tiny_ps.rng`):** update only if the BIMI Group publishes a new version.

### Dependencies

`dnspython`, `httpx`, `cryptography`, `rich`, `tldextract`, `python-dotenv` and `lxml`; development needs `pytest` and `respx`. Minimum versions are in `pyproject.toml`. The direct-query code relies on dnspython's `asyncquery` API, NSEC bitmap `windows`, and `Message.is_response`; re-run the tests after dnspython upgrades.

---

## 9. Open items and recommended next steps

### Before calling it production-complete: validate SMTP and the relay probe

Run one batch with SMTP on, from a network that allows outbound port 25. The production host is ideal. 20 to 30 domains from the existing lists is enough, plus a few with known TLS or relay quirks if available.

```bash
mailchecker -i domains.txt -o smtp-batch.json
mailchecker -i relay-candidates.txt --relay-test -o relay-batch.json   # only for domains you're authorized to probe
```

Check for:
- **The port-25 canary:** it passes, so the SMTP check doesn't report "port 25 probably blocked".
- **Banners and greeting delays:** slow greeters and multi-line banners parse correctly.
- **STARTTLS:** offered, negotiated, and the TLS version recorded.
- **Certificates:** validity, name matching against MX hosts, and expiry handling.
- **Servers that drop or tarpit unknown clients:** they should be `ERROR`/INFO, not FAIL.
- **IPv6** (`--ipv6`), if the production host has it.
- **The relay probe:** only on systems you're authorized to probe. Confirm that no `DATA` is ever sent (the transcripts in the JSON show every command), and that acceptance of the four address tricks is a WARN.

Expect a round or two of fixes, as happened with the DNS checks.

### Smaller items

- **1.1.2 (no guessing after a complete NSEC walk)** hasn't been confirmed on the owner's network yet. Running the government domain from batch 4 should show roughly 20 selectors tried instead of about 220.
- **Message mode** (deferred): accept a pasted message or `.eml` and check its DKIM signatures, SPF/DMARC alignment of the real sender, and received headers. This would be a minor version with new checks.

### Known limitations (also in the README)

- DKIM keys under unpredictable selectors can't be found from DNS, unless the zone uses plain NSEC.
- BIMI certificate revocation (CRL) is not checked.
- The relay probe stops at RCPT TO, so a server that accepts recipients there but refuses at DATA would be reported as a relay.
- Blocklist coverage depends on the resolver used.
- SPF macros aren't expanded, so their lookups aren't counted.

---

## 10. Troubleshooting

| Symptom | Likely cause | What to do |
|---|---|---|
| SMTP is `ERROR` "port 25 probably blocked here" | The network blocks outbound port 25 | Run from a host with port 25 open, or use `--no-smtp`. |
| Many "blocklist(s) could not be used from this resolver" | Lists refuse queries from public or shared resolvers | Use `--dnsbl-resolver` with your own recursive resolver, or set the API keys. |
| Nameservers `ERROR` "none … answered direct queries … (a root server did)" | The domain's nameservers ignore or filter non-resolver queries | Nothing wrong locally. The other checks still run. |
| Nameservers `ERROR` "… neither did a root server" | Outbound DNS to arbitrary servers is blocked | Fix the network, or use `--dns doh`; direct tests are then skipped. |
| `dkim.resolver_disagrees` INFO | The resolver answers from its cache, or passes on compact-denial NOERROR | Expected. The nameservers' answer is used. |
| Glue findings change between runs | Glue is compared with the host zone's own records; a resolver serving glue no longer affects it | Check against the registry's records if in doubt. |
| `mx.rdap_unavailable` / domain `registration_lookup` ERROR | RDAP rate limiting or an outage, common in large batches | Re-run later. Failures aren't cached, so later domains retry. |
| No registration data for some country-code domains | The registry has no RDAP, and port 43 is blocked | Allow outbound port 43, or accept the INFO. |
| A check shows `internal` ERROR | An unexpected exception in that check | Re-run with `--debug` for the traceback, add a test reproducing it, then fix. |

---

## 11. Version history (summary)

| Version | Highlights |
|---|---|
| 0.1.0 | First release: all core checks, console/CSV/JSON, venv, banner. |
| 0.2.0 | Gaps found by comparison with popular diagnostic sites: CNAME check, primary nameserver at the parent, WHOIS fallback, 19 more blocklists, Sender Score, BIMI logo schema and certificate-chain validation. |
| 0.2.1 – 0.2.20 | Fixes from the 100-domain sector-by-sector batch: DKIM discovery improvements, blocklist refusal codes and grouping, DNS failure handling and caching, wildcard detection, inbound-only MX and third-party relay severities. |
| 1.0.0 | Promoted after the 100-domain validation. Versioning policy fixed. |
| 1.0.1 – 1.0.4 | Extra glue as WARN, root-server probe, direct-query retry, EDNS, TCP fallback, NS-set consistency, unchecked delegation reported. |
| 1.0.5 | Glue compared with the nameserver host's own zone. Mismatched replies described. |
| 1.0.6 | Malformed replies from one nameserver are WARN when the others answer. Delayed retry. |
| 1.0.7 | `_domainkey` existence asked of the domain's nameservers. |
| 1.0.8 – 1.0.9 | Compact denial of existence handled (direct random-selector probes; RFC 9824 NXNAME). |
| 1.1.0 | DKIM selectors from NSEC records. Swapped glue as WARN. Failed network-owner lookups reported. INFO reasons always shown in the console. |
| 1.1.1 | A complete NSEC walk drops the "other selectors may exist" note. |
| 1.1.2 | No selector guessing after a complete NSEC walk. |

See [CHANGELOG.md](CHANGELOG.md) for every detail.
