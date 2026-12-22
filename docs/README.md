# mailchecker

Give it a domain, or a list of domains. It evaluates their email configuration and security: DNS and nameservers, MX, SPF, DKIM, DMARC, MTA-STS, TLS-RPT, BIMI, the mail servers themselves (STARTTLS, certificates, open relay), and DNS blocklists. Every misconfiguration and weakness is reported with a severity.

```
mailchecker example.com
```

It covers most of the DNS-based email tests run by popular online email diagnostic sites, and improves on several:

* **DKIM without knowing the selector.** It works out which selectors to try from the services the domain uses, and can conclude with certainty that a domain publishes no DKIM keys at all (see [DKIM selector discovery](#dkim-selector-discovery)).
* **SPF evaluated as receivers evaluate it.** The 10-lookup and 2-void-lookup limits are counted across the whole nested include/redirect tree. Include loops and include targets without an SPF record are detected.
* **Domains that send no mail are still checked.** A domain without MX records can still be used to spoof mail. The tool checks that it publishes `v=spf1 -all` and DMARC `p=reject`.
* **Blocklist results you can trust.** Blocklists that refuse a query answer with special codes. The tool recognizes those codes and does not report them as listings. It also health-checks each list before using it.
* **BIMI checked end to end.** The logo is validated against the official SVG Tiny Portable/Secure schema. The mark certificate's chain is validated against the roots of the certificate authorities the BIMI Group recognizes. The logo embedded in the certificate is compared with the published one.

Current version: **1.2.0** (see [CHANGELOG.md](CHANGELOG.md)). Every run starts with a small framed banner naming the tool and its version. It is printed on stderr, so CSV and JSON output on stdout stays clean. When stderr isn't a terminal (logs, pipes, CI), the banner is the plain line `mailchecker 1.2.0`. `mailchecker --version` prints that line too.

## Install

Python 3.12 or later. It is built for the Python 3 that ships with Ubuntu 26.04 LTS.

The simplest route is `start-venv.sh`. It activates the project's virtual environment (`.venv`). The first time, it creates the environment and installs mailchecker with its test extras. Source the script rather than running it, so the environment stays active in your shell. If you run it as `./start-venv.sh`, it just tells you to source it.

```bash
source start-venv.sh        # from anywhere: source ~/mailchecker/start-venv.sh
deactivate                  # to leave the venv
```

On a fresh Ubuntu install, the venv module may need installing first (`sudo apt install python3-venv`). To install by hand instead:

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e .            # or: pip install -e '.[dev]' for the tests
cp .env.example .env        # optional: keys and settings
```

Dependencies: `dnspython`, `httpx`, `cryptography`, `rich`, `tldextract`, `python-dotenv`, `lxml`.

## Usage

```
mailchecker example.com                        # console report
mailchecker example.com example.org            # several domains, then a summary table
mailchecker -i domains.csv                     # domains from a file (CSV first column, or one per line)
mailchecker -i domains.csv -o results.csv      # CSV, one row per domain
mailchecker -i domains.csv -o results.json     # JSON, everything
mailchecker example.com --format json          # JSON on stdout
mailchecker example.com -v                     # also show passing results and details
mailchecker -i domains.csv -q                  # summary table only
mailchecker example.com -s s2048 -s mail2      # DKIM selectors you know are in use
mailchecker example.com --relay-test           # include the open-relay probe
mailchecker example.com --passive              # don't contact the domain's own servers
mailchecker example.com --dns doh              # for networks that block outbound DNS
mailchecker -i domains.csv --fail-on fail      # exit code 3 if any domain has a FAIL
```

Input files may be CSV (the first column is used, and a `Domain` or `Domain Name` header is skipped) or plain text with one domain per line. `#` starts a comment. Use `-` to read from stdin. URLs and email addresses are reduced to their domain, and internationalized names are converted to ASCII (punycode). Invalid entries are reported and skipped.

`mailchecker --help` lists every option.

## What it checks

| Check | What is tested |
|---|---|
| **Domain** | Exists in DNS. Registration data from RDAP, or from port-43 WHOIS when the registry has no RDAP service: expiry (warns under 30 days), suspension holds (`clientHold`, `serverHold`), redemption/pending delete, transfer lock. |
| **Nameservers** | At least two, all resolving to public addresses, not all in one /24. A name that doesn't exist must get NXDOMAIN: servers that don't answer such queries make receivers' lookups of optional mail records time out. Each is queried directly (with EDNS, so full answers including glue come back): responding, authoritative (no lame delegation), SOA serials in sync, and the same NS set from every server. Nameservers that disagree on the NS set are reported, and names only some of them list still get the address checks. Serials are compared within each DNS provider; independent providers in a multi-provider setup keep separate serials, which is reported as INFO. The parent's delegation is compared with the zone's NS set, and glue records are checked: glue with no address in common with the nameserver is a FAIL, unless the glue holds another of the zone's nameservers' addresses (typically swapped between two hosts), which is a WARN since lookups still reach a server for the zone; glue with extra addresses the zone doesn't publish is a WARN. Glue is compared with the addresses the nameserver host's own zone publishes, asked of that zone's nameservers directly, because some resolvers answer from the very glue being checked; when this host's resolver does that, the finding says so. A direct query that times out is retried once, then tried over TCP, before a nameserver counts as not answering. A reply that doesn't match the query is retried at once and again after a short pause; if it still doesn't match, the report says how it differed (for example, no question section). Malformed replies from one nameserver while the others answer properly are a WARN, since they often come from filtering of non-resolver addresses that ordinary resolvers never see; a server that times out or refuses queries normally is still a FAIL. When the parent zone's servers can't be reached, the report says the delegation and glue were not checked. If none of them answer, a root server is queried to tell a local port-53 block from nameservers that ignore direct queries. Open recursion and open zone transfer (AXFR) are tested. A transfer counts as allowed only when the answer carries zone records beyond the SOA. The primary nameserver named in the SOA should be listed at the parent; if it isn't, that is reported as INFO, since a hidden primary is common and harmless. An SOA that names an internal host (a private-use suffix such as `.local`, a name missing from public DNS, or one resolving only to private addresses) is reported, since it exposes internal naming. SOA refresh/retry/expire/negative-TTL values are checked against common recommendations. |
| **CNAME** | CNAME misuse on the names mail depends on: the domain itself, `_dmarc`, `_mta-sts`, `mta-sts`, `_smtp._tls` and `default._bimi`. Fails a CNAME at a registered domain's apex. Warns when a subdomain is an alias, since it then silently uses the target's MX and SPF. Warns when a nameserver is an alias. When direct queries are possible, the zone's own nameservers are asked whether a name has several CNAMEs, or a CNAME alongside other records (resolvers hide both). Delegations by CNAME, for example DMARC hosted by a provider, are reported as information. |
| **DNSSEC** | DS at the parent and DNSKEY in the zone. Flags a broken chain (DS without DNSKEY) or an unanchored zone (DNSKEY without DS). Reports validation status when the resolver validates. Reports DANE TLSA records for the MX hosts. |
| **MX** | Records well-formed. Null MX (RFC 7505), including null MX wrongly mixed with other records. No MX but an address record (mail falls back to it: "implicit MX"). MX hosts that don't exist, are aliases (CNAME), are IP literals, or resolve to private addresses. Forward-confirmed reverse DNS for every MX address: a WARN for addresses that also send the domain's mail (SPF names them), INFO for inbound-only addresses and for the web host an implicit-MX domain falls back to, since reverse DNS matters mainly for sending. Identifies the inbound mail service from the MX host names. When no host name is recognized, the owner of the MX addresses' network (RDAP) is reported as such; an address on a cloud or hosting network says nothing about which mail service runs there. A network-owner lookup that fails is reported as INFO instead of being left out. |
| **SPF** | Exactly one record, syntax, unknown mechanisms. 10-lookup limit and 2-void-lookup limit across the whole include/redirect tree. Include loops. Include/redirect targets with no or multiple SPF records. Duplicate includes. More than 10 MX names behind an `mx` term. Deprecated `ptr`. Terms after `all` (never evaluated). `redirect` ignored because of `all`. `+all` / `?all` / `~all` / missing `all`. Overly broad IP ranges, private ranges. Obsolete Sender ID records, deprecated SPF RR type. Lists the sending services the includes reveal. |
| **DKIM** | See [DKIM selector discovery](#dkim-selector-discovery). For every key found: exact RSA key size (under 1024 bits fails, under 2048 warns), Ed25519, revoked keys, testing flag (`t=y`), SHA-1-only hashes, service restrictions, duplicate tags, malformed or truncated keys, multiple records per selector (a FAIL when they hold different keys, a WARN for harmless duplicates of the same key), the same key on several selectors, and a selector whose TXT record holds a host name (a CNAME entered as TXT, so there is no key). Dangling selector CNAMEs, flagged as a takeover risk when the target's domain is unregistered. A mistyped target is diagnosed. A target containing characters that are invalid in host names is reported as a typo, not a takeover risk. When a corrected form holds the key (stray characters removed, or the `._domainkey.` / `.domainkey.` variant), the finding names it. For a hosted mailbox service's rotating selector pair, a missing target is reported as a rotation risk: mail is unaffected until the service rotates onto that selector. |
| **DMARC** | Exactly one record, syntax (a missing `;` merges tags, and that is caught), unknown and duplicate tags. Policy (`p=none` warns). Subdomain (`sp`) and non-existent-subdomain (`np`) policies weaker than `p`. `pct` under 100. Testing mode (`t=y`). Alignment modes, `fo`/`rf`/`ri` values. A missing `;` between tags (for example `rua=mailto:… ruf=mailto:…`) is named. Missing `rua`. External report destinations not authorized via `<domain>._report._dmarc.<destination>`. Subdomains inheriting the organizational domain's policy. |
| **MTA-STS** | One valid `_mta-sts` record with an `id`. The policy host must resolve: a dangling CNAME there is named. The policy is fetched over HTTPS and checks fail on: an invalid certificate (the reason, such as expiry, is given), a redirect (forbidden), a status other than 200, or a content type other than `text/plain`. Policy syntax, `mode` (testing/none warn), `max_age` range, every MX host covered by an `mx:` pattern (a failure in enforce mode), policy-host certificate expiry. |
| **TLS-RPT** | One valid `_smtp._tls` record with `mailto:`/`https:` destinations. Warns when MTA-STS is published without it. |
| **BIMI** | One valid `default._bimi` record. DMARC enforcement prerequisite (`quarantine`/`reject`, `pct=100`, `sp` not `none`). The logo is fetched and validated against the official SVG Tiny Portable/Secure RELAX NG schema; failures are explained in plain terms (missing `baseProfile`, no `<title>`, script, external references, root `x`/`y`, animation). `a=self` (an early-draft value) is treated as "no certificate". The mark certificate is fetched and checked for expiry, BIMI key usage and domain coverage. Its chain is validated, signature by signature, to a recognized root (see [BIMI trust](#bimi-trust)). Its type is reported (VMC or CMC, from the mark type). The logo embedded in the certificate is extracted, validated, and compared with the `l=` logo. |
| **SMTP** | Each MX host (up to 5) on port 25: connection, greeting code and delay, greeting name against reverse DNS, EHLO, STARTTLS offered, TLS version, certificate validity/hostname/expiry, plaintext AUTH offered before TLS, VRFY answering (mailbox enumeration). Optional open-relay probe. |
| **Blocklists** | MX addresses and the domain's own SPF addresses on 37 IP blocklists and reputation services. The domain itself on 5 domain blocklists. Each listing names the list and its lookup/delisting page. Sender Score reputation is reported as a score. Under 70 warns for addresses that send the domain's mail; for inbound-only MX addresses it is INFO, because a sending score there mostly reflects low volume. |
| **Posture** | Cross-checks: a non-mail domain (no MX, null MX, or only an implicit MX, and no SPF senders) without `v=spf1 -all` or DMARC `p=reject`; softfail, neutral or `all`-less SPF with a non-enforcing DMARC; DMARC enforcing with no DKIM keys (forwarded mail will fail); a sending domain without DMARC; MTA-STS in enforce mode while an MX host's TLS would fail it. |

### DKIM selector discovery

DNS offers no way to list a domain's DKIM selectors. A key can only be found by asking for the right name (`<selector>._domainkey.<domain>`). mailchecker works out which names to ask for, then asks for all of them. It does not stop at the first hit: most domains sign with several selectors (one per sending service), and a weak key on any of them matters.

1. **Does anything exist under `_domainkey`?** Under RFC 8020, an NXDOMAIN answer for `_domainkey.<domain>` means nothing exists beneath it. The domain publishes no DKIM keys, and the result is reported with high confidence instead of "selector not found". The large guessing list is skipped. A few targeted selectors are still tried, which catches nameservers that wrongly answer NXDOMAIN. If one of them exists, the NXDOMAIN answer was false: it is flagged (an RFC 8020 violation), and the full list is tried after all. When direct queries are possible, this question is put to one of the domain's own nameservers (one that answered properly in the nameserver check), since a resolver may answer from its cache of names below `_domainkey`; if the resolver's answer differs, that is reported as INFO. With `--passive` or `--dns doh`, the resolver's answer is used.
2. **Wildcard detection.** Two random selectors are queried. A wildcard TXT or CNAME, including a wildcard TXT that isn't a DKIM key (such as an SPF record), would make every guess look valid, so matches identical to the wildcard are discounted. A revoked wildcard key (an empty `p=`) is recognized as an explicit "no other selectors are valid" statement. If a random selector "exists" with no records at all, or the two get different answers (nameservers that disagree), the nameservers answer as if every name exists: non-standard behaviour, or a wildcard of another record type. The `_domainkey` inference is then marked unreliable, and the tool never concludes "no DKIM" for that domain. Whether the random names get NXDOMAIN is asked of the domain's nameserver directly when possible, as for `_domainkey` itself: some DNSSEC signers answer NOERROR for missing names to resolvers that request DNSSEC (compact denial of existence), which would otherwise make a signed zone look as if every name exists. Signers that answer NOERROR even to plain queries are recognized by the RFC 9824 marker for a missing name (NXNAME) in their DNSSEC answer.
3. **Candidates, each recorded with where it came from:**
   * selectors you supply (`-s`, or `MAILCHECKER_DKIM_SELECTORS`);
   * selectors used by the services the domain is seen to use. About 30 hosted mailbox, security-gateway and bulk-sending services are recognized. They are identified from MX host names, the network owner of MX addresses (RDAP), every SPF include in the full tree, apex verification TXT records, and the target of a wildcard CNAME;
   * account-specific selectors derived from SPF includes that embed an account ID. For example, a marketing platform's include of the form `12345.spf08.<platform domain>` gives `hs1-12345` and `hs2-12345`;
   * selectors named after the organization: its domain label (`example`), plus variants with digits, the year, or `dkim`/`mail`;
   * selector names read from the zone's DNSSEC records. A zone signed with plain NSEC lists its names in order, so the names under `_domainkey` can be read from that chain (asked of one of the domain's nameservers directly; at most 40 steps). Unsigned zones, NSEC3 and compact denial reveal nothing. When the chain is followed past the last name under `_domainkey`, the list is complete: the report says so, the "other selectors may exist" note is left out, and the generated and common guesses are skipped, since they cannot add anything. `--no-dkim-nsec` turns this off;
   * selector names found in Certificate Transparency logs (optional, `--dkim-ct`; rarely productive, because certificates can't name `_domainkey` hosts);
   * generated date-style selectors (`2026`, `202611`, `s2026`, …);
   * about 150 common selectors (`--no-dkim-guess` turns these off).
4. **Every candidate is looked up**, with CNAMEs followed. Lookups that still fail after retries are listed (`dkim.lookups_failed`), and confidence drops to medium, since keys under those selectors may have been missed. A CNAME to a name that doesn't exist is reported. If the target's domain isn't registered at all, that is flagged as a takeover risk: anyone who registers that domain could sign mail as yours.
5. **Every key is parsed for real** (exact modulus size, not an estimate from the record length).

Each key is attributed to a service. `hosted_by` comes from its CNAME target, which is reliable. When there's no CNAME, `likely_service` is filled in when exactly one detected service uses that selector name; it's shown with a `?` in the console and CSV, for example `m1 (rsa 1024, <service>?)`. `found_via` records only which hint caused the lookup. It is not an attribution: two different services can both use `s1`/`s2`, and the CNAME tells them apart. The result also reports the hosted-mailbox tenant name when a cloud office suite's DKIM delegation reveals it.

Some services sign with random per-domain selectors that no DNS-only method can guess (some cloud and transactional sending services). When one of them is detected but none of its keys is found, the report says so (`dkim.random_selectors`). Pass those selectors with `-s`; the `s=` value in a DKIM-Signature header of a message sent through the service gives them.

Missing DKIM is a `FAIL` only for a domain that sends mail. It is fine when the domain sends nothing: no MX or a null MX, or an SPF record that authorizes nobody (`v=spf1 -all`) on a receive-only domain. It is INFO when the domain has no MX and no SPF senders, so nothing suggests it sends mail.

**Confidence:** *high* when keys are found or `_domainkey` is absent. *Low* when names exist under `_domainkey` but none of the candidates matched, or when the nameservers answer as if every name exists; supply the selectors with `-s` in that case.

## Output

### Statuses

Each check is made of findings, and each finding has a status. A check takes the status of its worst finding, and the domain takes the status of its worst check.

| Status | Meaning |
|---|---|
| `PASS` | Configured well. |
| `INFO` | Worth knowing; not a problem. |
| `WARN` | A weakness or a deviation from best practice. |
| `FAIL` | A misconfiguration or security problem. |
| `ERROR` | The check could not be completed (lookup failure, host unreachable, port blocked). Says nothing about the domain. |
| `SKIP` | Not applicable (for example SMTP for a domain that receives no mail), or switched off. |

Each finding also has a stable identifier (`spf.lookup_limit`, `dkim.weak_key`, …), useful for filtering CSV/JSON output.

### Mail profile

| Profile | Meaning |
|---|---|
| `active` | Has MX records. |
| `null_mx` | Publishes a null MX: declares it accepts no mail. |
| `implicit_mx` | No MX, but an address record, so mail is delivered there. |
| `no_mail` | No MX and no address record. |
| `nonexistent` | NXDOMAIN; nothing else is checked. |

For `null_mx` and `no_mail` domains, transport checks (MTA-STS, TLS-RPT, SMTP) are skipped. What matters for them is spoofing protection, which the Posture check evaluates.

`sends_mail` is true when the domain's SPF authorizes any sender.

### Confidence

Each check has a confidence (`high`, `medium`, `low`) saying how sure the result is. For example, SPF with macros is `medium`, and DKIM with unmatched selectors is `low`. The domain's confidence is the lowest among MX, SPF, DKIM and DMARC.

### Formats

* **Console** (default): one panel per domain. Each check shows its status, a one-line summary of its key data (records, selectors, lookup count, …) and its findings. `-v` adds passing findings and details. With several domains, a summary table follows.
* **CSV**: one row per domain. Columns: identity and counts; `<check>_status` and `<check>_findings` for every check (findings other than PASS, as `[STATUS] message`, separated by ` | `); then the key data (records, MX hosts and IPs, SPF lookups, sending services, DKIM selectors with key type and size, DMARC policies, MTA-STS mode, SMTP summary, blocklist listings, notes).
* **JSON**: everything. Every finding with its identifier and detail, every check's full data (the SPF include tree, every DKIM selector with its record and issues, per-MX SMTP results with transcripts, …), and the settings used.

### Exit codes

`0` when the run completed, `2` for bad input (no valid domains, unreadable file), and `3` when `--fail-on warn|fail` is given and a domain reached that level.

## Network requirements and active tests

| Traffic | Used for | When blocked |
|---|---|---|
| DNS (port 53, UDP/TCP) | Everything. Direct queries to the domain's nameservers for the nameserver tests. | Use `--dns doh`. Lookups then go over HTTPS, and the direct nameserver tests are skipped. |
| HTTPS (443) | MTA-STS policy, BIMI logo and certificate, RDAP, optional Certificate Transparency search, DNS-over-HTTPS. | The affected checks report `ERROR`. A fetch that times out or loses its connection is retried once. If it still fails, it is an `ERROR` ("could not be checked from here"), since the cause may be on the checking side or the server may block automated clients. An HTTP error status, a refused connection or a certificate problem is a `FAIL`. |
| SMTP (port 25, outbound) | SMTP and open-relay tests. | Many networks block outbound port 25. Once per run, the tool also tries port 25 on a test host (a large mailbox provider's MX host, over IPv4; `--smtp-canary` changes it). The MX hosts are always probed. When none of them answers and the test host doesn't either, the SMTP check reports `ERROR` (port 25 is probably blocked here) instead of blaming the domain's servers. Run the tool from a host that can reach port 25 for these tests. |

**What touches the domain's own servers:** direct nameserver queries (including one AXFR attempt and one recursion test per nameserver), SMTP connections to the MX hosts, and HTTPS fetches of the MTA-STS policy and BIMI assets. `--passive` turns all of these off. Lookups through your resolver, RDAP and blocklist queries still happen. `--no-smtp` turns off only the SMTP connections.

**Open-relay probe (`--relay-test`, off by default).** On each MX host, the probe sends `MAIL FROM` with an outside sender (`--relay-from`) and then `RCPT TO` with an outside recipient (`--relay-to`). It also tries four classic address tricks: percent hack, source route, quoted local part and bang path. After each attempt it resets the transaction, and it ends with `QUIT`. **It never sends `DATA`, so no message is ever delivered.** Acceptance of the plain outside recipient is reported as an open relay (`FAIL`). Acceptance of a trick address is a `WARN` to confirm by hand, because some servers accept every recipient at that stage and bounce later. The default probe addresses use reserved example domains. Some servers reject those senders, which makes the test inconclusive (reported as such). For reliable results, use `--relay-from` with an address at a real domain you control. Only probe servers you are authorized to test.

## Blocklists

IP blocklists are queried for the MX addresses and for the addresses the domain's own SPF record names (single addresses and ranges up to /29, plus the hosts its `a`/`mx` terms name inside the domain). Domain blocklists are queried for the domain and, for a subdomain, its organizational domain.

**Third-party relays.** An `a:` or `mx:` term that names a host outside the domain (for example a mail-security provider's outbound relay) authorizes someone else's infrastructure, often shared with that provider's other customers. Up to 8 of those addresses are checked too. A listing is reported as a third-party relay, with the host named. Its severity is one level lower, since it still affects delivery of the domain's mail but only the provider can delist it.

* **Slow lists.** Lookups are limited to 4 at a time per list. A failed lookup is retried twice, 1 and 3 seconds apart. A list whose lookups still fail is reported and dropped for the rest of the run.

* **Health check.** Before its first use in a run, each list is asked about its documented test entry (which it must list) and about `127.0.0.1` (which it must not list, and must answer). Lists that fail are not used, and the report says why. A list fails if it is dead, refusing queries, or answering "listed" for everything. Reputation services (Sender Score) return a score for any address, so for them only a refusal or no answer disqualifies.
* **Refusal codes.** Several lists answer special codes when they refuse a query: for example Spamhaus's `127.255.255.25x`, or `127.0.0.1` from SURBL and URIBL. Those codes are reported as "query refused", never as a listing. A list that starts refusing mid-run is dropped for the rest of the run.
* **Public resolvers.** Several lists refuse queries that arrive through large public resolvers or DNS-over-HTTPS. For complete results, run your own recursive resolver and pass it with `--dnsbl-resolver`, or set an API key:
  * `MAILCHECKER_SPAMHAUS_DQS_KEY` replaces the free Spamhaus zones with the Data Query Service zones.
  * `MAILCHECKER_ABUSIX_KEY` adds Abusix Mail Intelligence.
* **Inbound-only MX addresses.** Blocklists rate sending reputation. A listing of an MX address that SPF does not name as a sender is one severity level lower, and notes that it matters mainly if the address also sends mail (bounces). For a recognized security gateway, it also notes that the provider has to delist it. Without an evaluated SPF record, no address is treated as inbound-only.
* **Network-wide lists.** Lists that cover whole networks or countries (UCEPROTECT Level 3, Services.net) produce one INFO finding naming the affected addresses, not one per address. The data still records every listing.
* **Grouping.** Listings on one list are reported as one finding per kind of address (MX, SPF, inbound-only MX, third-party relay), naming every listed address.
* **Severity.** A listing on a major list is a `FAIL`. UCEPROTECT Level 1 is a `WARN`, given its aggressive listing policy and little use by large receivers. Network-wide lists, policy lists (address ranges not meant to send mail directly) and lower-confidence lists give a `WARN` or `INFO`.

Lists used:

* **IP lists:** Spamhaus ZEN, Barracuda, SpamCop, Mailspike (BL and Z), PSBL, DroneBL, UCEPROTECT (levels 1-3), NiX Spam, GBUdb Truncate, blocklist.de, s5h.net, InterServer, SPFBL, Backscatterer, Hostkarma, 0SPAM (BL and RBL), Spam Eating Monkey (BLACK, BACKSCATTER, IPv6), Suomispam, ZapBL, JIPPG, KEMPTBL, Schulte, NoSolicitado, Fabel Sources, Anonmails, Services.net (a country list, INFO only), the Tor exit-node list (INFO only), and Spamrats (Dyna, NoPtr, Spam).
* **Reputation:** Sender Score.
* **Domain lists:** Spamhaus DBL, SURBL, URIBL, and Spam Eating Monkey (URI and FRESH).
* **With a key:** Abusix (IP and domain lists), and the Spamhaus Data Query Service in place of the free Spamhaus zones.

Every list was confirmed to answer its test entry correctly when it was added. Spamrats and Sender Score refuse queries from public resolvers, so they only work through your own resolver; through a public one, the health check sets them aside.

Some lists that popular diagnostic sites still show are not included. Some no longer answer, or answer nothing for their test entries. Others are commercial lists that need a paid data feed, or only repeat what the address checks already cover (bogon lists).

## BIMI trust

A mark certificate is trusted when its chain validates, signature by signature, to the root certificate of a Mark Verifying Authority, the certificate authorities the BIMI Group recognizes for VMCs and CMCs. The roots are bundled in `src/mailchecker/data/bimi_roots.pem`, taken from the links on the BIMI Group's issuer page (each with its source URL and SHA-256 fingerprint). To trust additional roots, give a PEM file with `--bimi-roots FILE` or `MAILCHECKER_BIMI_ROOTS`.

Each certificate in the chain must be within its validity period, and each issuer must be a CA certificate. A chain that ends elsewhere fails: an unrecognized issuer, a missing intermediate, or a self-signed certificate. Revocation (CRL) is not checked.

Mailbox providers decide independently which authorities they accept, so a valid chain doesn't guarantee that every provider displays the logo.

## Configuration

Settings come from the command line, environment variables, or a `.env` file in the working directory. Command-line options win. Without `-v`, the console shows the key INFO findings only; when a check's status is INFO because of other INFO findings, those are shown too, so every status has a visible reason. See [`.env.example`](../.env.example) for every variable, including resolvers, the DoH endpoint, blocklist keys, extra BIMI roots, the WHOIS switch, the EHLO name, the port-25 test host, the relay-probe addresses, worker count, always-tried DKIM selectors, and switches for Certificate Transparency, DNSSEC selector discovery and RDAP.

## Shared source cache (used by default)

When [sourcecache](https://github.com/prisoner881/sourcecache) is running, mailchecker uses it with no settings: at start-up it asks sourcecache's admin port (`http://127.0.0.1:8099/discover`) for its proxy, web port, DNS listener and CA certificate. RDAP, WHOIS, Certificate Transparency and DNS over HTTPS then go through its proxy, BIMI logos and mark certificates through its web port, and recursive lookups through its DNS listener (unless `--resolver` is given). When it is not running, everything is asked directly. The run's first line says which (`source cache: ...`). `--no-source-cache` or `MAILCHECKER_SOURCE_CACHE=off` turns it off; `MAILCHECKER_SOURCE_CACHE=<url>` names another discovery address; addresses given by hand (below) win.

**`--fresh`** (`MAILCHECKER_FRESH=1`): for a domain that has just changed hands or registrar. sourcecache fetches again every answer this run needs, even unexpired ones, keeps the new ones and serves them (the run's start time goes with every request through it, and with DNS questions to its listener). Repeats later in the run, and other tools, get the new copies.

By hand, for example with sourcecache elsewhere:

```
mailchecker example.com --source-proxy http://127.0.0.1:3128 --source-ca /path/to/sourcecache-ca.pem --resolver 127.0.0.2
```

RDAP, WHOIS, Certificate Transparency and DNS over HTTPS go through its proxy (`MAILCHECKER_SOURCE_PROXY`, `MAILCHECKER_SOURCE_CA`), and `--resolver` points recursive lookups at its DNS listener. Blocklist lookups (`--dnsbl-resolver`) can stay on your own resolver; through the listener they are cached for their records' TTL. With `--web-proxy http://127.0.0.1:3129` (`MAILCHECKER_WEB_PROXY`), BIMI logos and mark certificates are fetched through its web port, which keeps them. The rest of what touches the domain itself never goes through it: the MTA-STS policy (its check reads the policy host's live TLS certificate, which a cached copy cannot show), SMTP and TLS checks of the MX hosts, and the questions put to the domain's own nameservers. Don't use `HTTPS_PROXY` for this: it would apply to those requests too.

## Data sources

* **DNS**: your system resolver, the resolvers you name, or a DNS-over-HTTPS JSON endpoint (default `https://dns.google/resolve` when `--dns doh` is used). A lookup that times out or fails is retried twice (0.5 s and 1.5 s later), and failures are never cached, so one bad moment doesn't spread to other checks or domains. Over DNS-over-HTTPS, at most 24 lookups run at once, since those services rate-limit bursts. A lookup that still fails is reported as `ERROR`, never as a missing record.
* **RDAP** via the `rdap.org` bootstrap service: domain registration data and the network owner of MX addresses. A failed lookup (timeout, rate limit, server error) is retried once. If it still fails, and WHOIS gives nothing, the domain check reports an `ERROR` saying expiry and holds were not checked. A registry with no RDAP data gives an INFO instead.
* **WHOIS** (port 43), when a registry has no RDAP: the registry's server is found through IANA's WHOIS service, and the registrar's server is asked when the registry gives no expiry date. Queries to one server are spaced a second apart. `--no-whois` turns this off. Many networks block port 43; the report then says no registration data could be found.
* **BIMI Group** resources, bundled: the SVG Tiny Portable/Secure schema (converted from its published compact form to `src/mailchecker/data/svg_tiny_ps.rng`) and the Mark Verifying Authority root certificates. Provenance is recorded in [DATA-SOURCES.md](DATA-SOURCES.md).
* **crt.sh**: Certificate Transparency search for DKIM selector names (only with `--dkim-ct`).
* **DNS blocklists**: the lists named above, queried over DNS.
* **The public suffix list** (snapshot bundled with `tldextract`; no download at run time), for organizational domains.

## Limitations

* DKIM keys under selectors that can't be predicted cannot be found from DNS alone. Some services use per-customer random or date-stamped selectors. When names exist under `_domainkey` but none matched, the report says so (low confidence) rather than claiming there is no DKIM.
* Checks that need a received message are out of scope: signature verification, alignment of a real message, and header analysis.
* BIMI mark certificate revocation (CRL) is not checked.
* The open-relay probe stops at `RCPT TO`. A server that accepts recipients there but refuses at `DATA` would be reported as a relay.
* Blocklist coverage depends on the resolver used (see above).

## Development

For maintainers taking over the project, [HANDOFF.md](HANDOFF.md) covers the architecture, design decisions, validation history, release process and maintenance tasks.

```bash
source start-venv.sh
pytest
```

The tests need no network. DNS comes from an in-memory zone, and a small local DNS server exercises the real resolver backend. SMTP is tested against a local fake server that offers STARTTLS with a throwaway certificate, so the relay scenarios run without touching the internet. WHOIS is tested against a local fake server too. BIMI chains are tested with generated certificate chains, plus one real published mark certificate validated at a fixed date. HTTPS fetches are mocked.

`tools/compare_runs.py OLD_DIR NEW_DIR` compares two batch runs' CSV output, domain by domain, for regression checks.

Versioning (from 1.0.0): bug fixes and severity or wording corrections bump the last number (1.0.1, …). New checks and features bump the middle number (1.1.0, …). Changes that break the CSV or JSON layout, or rename finding identifiers, bump the first number (2.0.0).
