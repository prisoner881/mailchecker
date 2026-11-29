"""DNS blocklists: IP lists (DNSBL) for the domain's mail server addresses and
domain lists (RHSBL/URIBL) for the domain itself.

Blocklists answer 127.0.0.x codes, and several answer special codes when
they refuse a query (most often because it came through a large public
resolver, or the query volume was too high). Treating those as listings
produces false alarms, so every zone's refusal codes are known here and
reported as "could not check" instead.

Before the first lookup of a run, each zone is health-checked against its
documented test entry (listed) and 127.0.0.1 (never listed). A zone that
fails the test (dead, refusing, or listing everything) is not used.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field

from ..context import Ctx
from ..dns import DNS, is_public_ip, reverse_ip, uses_public_resolver
from ..domains import org_domain
from ..models import CheckResult


@dataclass(frozen=True)
class Zone:
    key: str
    name: str
    zone: str
    kind: str  # ip | domain
    severity: str = "FAIL"  # status for a listing: FAIL (major list) or WARN/INFO
    refused: tuple[str, ...] = ()  # answers meaning "query refused / not answered"
    ignore: tuple[str, ...] = ()  # answers that are not listings (e.g. allow-list codes)
    listed: tuple[str, ...] = ()  # when set, only these answers are listings
    soft: tuple[str, ...] = ()  # listing codes reported as WARN (policy lists, low-confidence lists)
    test: str = "127.0.0.2"  # an entry the zone always lists ("" = no health test)
    ipv6: bool = False
    ipv4: bool = True
    score: bool = False  # a reputation score (127.0.4.<0-100>), not a listing
    aggregate: bool = False  # lists whole networks/countries: report all hits as one finding
    key_env: str = ""  # needs an API key; zone contains {key}
    homepage: str = ""


SPAMHAUS_REFUSED = ("127.255.255.252", "127.255.255.254", "127.255.255.255")

ZONES: tuple[Zone, ...] = (
    Zone("spamhaus_zen", "Spamhaus ZEN", "zen.spamhaus.org", "ip", refused=SPAMHAUS_REFUSED, ipv6=True,
         soft=("127.0.0.10", "127.0.0.11"), homepage="https://check.spamhaus.org/"),
    Zone("spamhaus_zen_dqs", "Spamhaus ZEN (DQS)", "{key}.zen.dq.spamhaus.net", "ip", refused=SPAMHAUS_REFUSED,
         ipv6=True, key_env="spamhaus_dqs_key", soft=("127.0.0.10", "127.0.0.11"), homepage="https://check.spamhaus.org/"),
    Zone("barracuda", "Barracuda", "b.barracudacentral.org", "ip",
         homepage="https://www.barracudacentral.org/lookups"),
    Zone("spamcop", "SpamCop", "bl.spamcop.net", "ip", homepage="https://www.spamcop.net/bl.shtml"),
    Zone("mailspike", "Mailspike", "bl.mailspike.net", "ip", homepage="https://mailspike.org/"),
    Zone("psbl", "PSBL", "psbl.surriel.com", "ip", homepage="https://psbl.org/"),
    Zone("dronebl", "DroneBL", "dnsbl.dronebl.org", "ip", ipv6=True, homepage="https://dronebl.org/lookup"),
    # WARN, not FAIL: aggressive listing policy and little use by large receivers.
    Zone("uceprotect1", "UCEPROTECT Level 1", "dnsbl-1.uceprotect.net", "ip", severity="WARN",
         homepage="https://www.uceprotect.net/en/rblcheck.php"),
    Zone("uceprotect2", "UCEPROTECT Level 2 (network)", "dnsbl-2.uceprotect.net", "ip", severity="WARN",
         homepage="https://www.uceprotect.net/en/rblcheck.php"),
    Zone("uceprotect3", "UCEPROTECT Level 3 (ASN)", "dnsbl-3.uceprotect.net", "ip", severity="INFO", aggregate=True,
         homepage="https://www.uceprotect.net/en/rblcheck.php"),
    Zone("nixspam", "NiX Spam", "ix.dnsbl.manitu.net", "ip", homepage="https://www.nixspam.net/"),
    Zone("gbudb", "GBUdb Truncate", "truncate.gbudb.net", "ip", homepage="https://www.gbudb.com/"),
    Zone("blocklist_de", "blocklist.de", "bl.blocklist.de", "ip", severity="WARN",
         homepage="https://www.blocklist.de/"),
    Zone("s5h", "s5h.net", "all.s5h.net", "ip", severity="WARN", homepage="https://www.usenix.org.uk/"),
    Zone("interserver", "InterServer", "rbl.interserver.net", "ip", severity="WARN",
         homepage="https://rbl.interserver.net/"),
    Zone("spfbl", "SPFBL", "dnsbl.spfbl.net", "ip", severity="WARN", listed=("127.0.0.2",), homepage="https://spfbl.net/en/dnsbl/"),
    Zone("backscatterer", "Backscatterer", "ips.backscatterer.org", "ip", severity="INFO",
         homepage="https://www.backscatterer.org/"),
    Zone("hostkarma", "Hostkarma (black)", "hostkarma.junkemailfilter.com", "ip", severity="WARN",
         listed=("127.0.0.2", "127.0.0.4"), soft=("127.0.0.4",), homepage="https://wiki.junkemailfilter.com/"),
    # Smaller and specialised lists. Each was confirmed to answer its test
    # entry correctly on 2026-11-28, or (where marked) refuses public
    # resolvers and is only usable through your own resolver.
    Zone("0spam", "0SPAM", "bl.0spam.org", "ip", severity="WARN", homepage="https://0spam.org/"),
    Zone("0spam_rbl", "0SPAM RBL", "rbl.0spam.org", "ip", severity="WARN", homepage="https://0spam.org/"),
    Zone("sem_black", "SEM BLACK", "bl.spameatingmonkey.net", "ip", severity="WARN",
         homepage="https://spameatingmonkey.com/"),
    Zone("sem_backscatter", "SEM BACKSCATTER", "backscatter.spameatingmonkey.net", "ip", severity="INFO",
         homepage="https://spameatingmonkey.com/"),
    Zone("sem_ipv6", "SEM IPv6BL", "bl.ipv6.spameatingmonkey.net", "ip", severity="WARN", ipv6=True, ipv4=False,
         test="", homepage="https://spameatingmonkey.com/"),
    Zone("suomispam", "Suomispam Reputation", "bl.suomispam.net", "ip", severity="WARN",
         homepage="https://suomispam.net/"),
    Zone("zapbl", "ZapBL", "dnsbl.zapbl.net", "ip", severity="WARN", homepage="https://zapbl.net/"),
    Zone("mailspike_z", "Mailspike Z (zero reputation)", "z.mailspike.net", "ip", severity="WARN",
         homepage="https://mailspike.org/"),
    Zone("jippg", "JIPPG", "mail-abuse.blacklist.jippg.org", "ip", severity="WARN",
         homepage="https://www.jippg.org/"),
    Zone("kempt", "KEMPTBL", "dnsbl.kempt.net", "ip", severity="WARN", homepage="https://www.kempt.net/"),
    Zone("schulte", "Schulte", "rbl.schulte.org", "ip", severity="WARN", homepage="https://rbl.schulte.org/"),
    Zone("nosolicitado", "NoSolicitado", "bl.nosolicitado.org", "ip", severity="WARN",
         homepage="https://www.nosolicitado.org/"),
    Zone("fabel", "Fabel Sources", "spamsources.fabel.dk", "ip", severity="WARN",
         homepage="https://www.spamsources.fabel.dk/"),
    Zone("anonmails", "Anonmails DNSBL", "spam.dnsbl.anonmails.de", "ip", severity="WARN",
         homepage="https://anonmails.de/dnsbl.php"),
    Zone("servicesnet", "Services.net (country list)", "korea.services.net", "ip", severity="INFO", aggregate=True,
         homepage="https://korea.services.net/"),
    Zone("torexit", "Tor exit nodes", "torexit.dan.me.uk", "ip", severity="INFO", listed=("127.0.0.100",),
         homepage="https://www.dan.me.uk/dnsbl"),
    # These refuse queries from public resolvers (own resolver needed).
    Zone("spamrats_dyna", "Spamrats Dyna (dynamic address)", "dyna.spamrats.com", "ip", severity="WARN",
         listed=("127.0.0.36",), test="", homepage="https://www.spamrats.com/"),
    Zone("spamrats_noptr", "Spamrats NoPtr (no reverse DNS)", "noptr.spamrats.com", "ip", severity="WARN",
         listed=("127.0.0.37",), test="", homepage="https://www.spamrats.com/"),
    Zone("spamrats_spam", "Spamrats Spam", "spam.spamrats.com", "ip", severity="WARN",
         listed=("127.0.0.38",), test="", homepage="https://www.spamrats.com/"),
    Zone("senderscore", "Sender Score (reputation)", "score.senderscore.com", "ip", score=True,
         refused=("127.255.255.255",), test="", homepage="https://senderscore.org/"),
    Zone("abusix", "Abusix Mail Intelligence", "{key}.combined.mail.abusix.zone", "ip", ipv6=True,
         key_env="abusix_key", homepage="https://lookup.abusix.com/"),
    # Domain lists
    Zone("spamhaus_dbl", "Spamhaus DBL", "dbl.spamhaus.org", "domain",
         refused=SPAMHAUS_REFUSED + ("127.0.1.255",), test="dbltest.com",
         homepage="https://check.spamhaus.org/"),
    Zone("spamhaus_dbl_dqs", "Spamhaus DBL (DQS)", "{key}.dbl.dq.spamhaus.net", "domain",
         refused=SPAMHAUS_REFUSED + ("127.0.1.255",), test="dbltest.com", key_env="spamhaus_dqs_key",
         homepage="https://check.spamhaus.org/"),
    Zone("surbl", "SURBL multi", "multi.surbl.org", "domain", refused=("127.0.0.1",), test="test.surbl.org",
         homepage="https://surbl.org/surbl-analysis"),
    Zone("uribl", "URIBL multi", "multi.uribl.com", "domain", refused=("127.0.0.1",), test="test.uribl.com",
         homepage="https://admin.uribl.com/"),
    Zone("sem_uri", "SEM URI", "uribl.spameatingmonkey.net", "domain", test="",
         homepage="https://spameatingmonkey.com/"),
    Zone("sem_fresh", "SEM FRESH (newly registered)", "fresh.spameatingmonkey.net", "domain", severity="INFO",
         test="", homepage="https://spameatingmonkey.com/"),
    Zone("abusix_dbl", "Abusix domain list", "{key}.dblack.mail.abusix.zone", "domain", key_env="abusix_key",
         test="", homepage="https://lookup.abusix.com/"),
)


RETRY_DELAYS = (1.0, 3.0)  # seconds before each retry of a failed lookup
PER_ZONE_CONCURRENCY = 4


def _zone_sem(ctx: Ctx, z: Zone) -> asyncio.Semaphore:
    """Limits concurrent lookups per list across the whole run."""
    sems = ctx.run.__dict__.setdefault("_dnsbl_sems", {})
    if z.key not in sems:
        sems[z.key] = asyncio.Semaphore(PER_ZONE_CONCURRENCY)
    return sems[z.key]


@dataclass
class Listing:
    zone: str
    name: str
    target: str
    codes: list[str] = field(default_factory=list)
    reason: str = ""


def active_zones(ctx: Ctx) -> list[Zone]:
    s = ctx.settings
    out = []
    keyed = {z.key.replace("_dqs", "") for z in ZONES if z.key_env and getattr(s, z.key_env, "")}
    for z in ZONES:
        if z.key_env:
            if not getattr(s, z.key_env, ""):
                continue
        elif z.key in keyed:  # the free zone is replaced by its keyed equivalent
            continue
        out.append(z)
    return out


def zone_name(ctx: Ctx, z: Zone) -> str:
    return z.zone.format(key=getattr(ctx.settings, z.key_env, "")) if z.key_env else z.zone


def classify(z: Zone, records: list[str]) -> str:
    """listed | refused | clean | score."""
    codes = [r for r in records if r.startswith("127.")]
    if not codes:
        return "clean"
    if any(r in z.refused for r in codes):
        return "refused"
    if z.score:
        return "score" if any(r.startswith("127.0.4.") for r in codes) else "clean"
    if z.listed:
        return "listed" if any(r in z.listed for r in codes) else "clean"
    if all(r in z.ignore for r in codes):
        return "clean"
    return "listed"


def score_value(records: list[str]) -> int | None:
    for r in records:
        if r.startswith("127.0.4."):
            try:
                return max(0, min(100, int(r.rsplit(".", 1)[1])))
            except ValueError:
                return None
    return None


def query_name(ctx: Ctx, z: Zone, target: str) -> str:
    label = reverse_ip(target) if z.kind == "ip" else target
    return f"{label}.{zone_name(ctx, z)}"


async def health(ctx: Ctx, dns_: DNS) -> dict[str, tuple[bool, str]]:
    run = ctx.run
    async with run.dnsbl_health_lock:
        if run.dnsbl_health is not None:
            return run.dnsbl_health
        out: dict[str, tuple[bool, str]] = {}

        async def test(z: Zone):
            if z.kind == "ip" and z.ipv4:
                neg = await dns_.query(query_name(ctx, z, "127.0.0.1"), "A")
                state = classify(z, neg.records)
                if state == "listed" or (state == "score" and not z.score):
                    return z.key, (False, "lists 127.0.0.1 (answers for everything)")
                if state == "refused":
                    return z.key, (False, f"refuses queries from this resolver ({', '.join(neg.records)})")
                if neg.failed:
                    return z.key, (False, f"not answering ({neg.rcode})")
            if not z.test:
                return z.key, (True, "no test entry")
            pos = await dns_.query(query_name(ctx, z, z.test), "A")
            state = classify(z, pos.records)
            if state == "listed":
                return z.key, (True, "ok")
            if state == "refused":
                return z.key, (False, f"refuses queries from this resolver ({', '.join(pos.records)})")
            if pos.failed:
                return z.key, (False, f"not answering ({pos.rcode})")
            return z.key, (False, "test entry not listed (zone dead or blocking this resolver)")

        for key, val in await asyncio.gather(*(test(z) for z in active_zones(ctx))):
            out[key] = val
        run.dnsbl_health = out
        return out


async def run(ctx: Ctx) -> CheckResult:
    c = ctx.check("blocklists")
    if not ctx.settings.blocklists:
        return c.skip("blocklist checks switched off")
    dns_ = ctx.run.dnsbl_dns
    zones = active_zones(ctx)
    hp = await health(ctx, dns_)
    usable = [z for z in zones if hp.get(z.key, (True, ""))[0]]
    unusable = {z.name: hp[z.key][1] for z in zones if not hp.get(z.key, (True, ""))[0]}
    if unusable:
        c.info("zones_unavailable", f"{len(unusable)} blocklist(s) could not be used from this resolver",
               "; ".join(f"{k}: {v}" for k, v in unusable.items()))
    if uses_public_resolver(dns_) and any("refuses" in v for v in unusable.values()):
        c.info("public_resolver", "Blocklist lookups go through a public resolver, which several lists refuse; "
               "use --dnsbl-resolver with your own recursive resolver or set the API keys")

    # What to check.
    mx = ctx.data("mx")
    spf = ctx.data("spf")
    ips: list[tuple[str, str]] = []
    for ip in mx.get("ips") or []:
        if is_public_ip(ip):
            ips.append((ip, "MX"))
    for ip in spf.get("own_ips") or []:
        if is_public_ip(ip) and ip not in [i for i, _ in ips]:
            ips.append((ip, "SPF"))
    ips = ips[:24]
    relays: dict[str, str] = {}  # third-party relay address -> host named in SPF
    for r in spf.get("relay_ips") or []:
        if is_public_ip(r["ip"]) and r["ip"] not in [i for i, _ in ips] and len(relays) < 8:
            relays[r["ip"]] = r["host"]
    ips += [(ip, "relay") for ip in relays]
    # Addresses the domain's mail is sent from (its SPF names them). An MX
    # address counts only if SPF also names it.
    sending = set(spf.get("own_ips") or []) | set(relays)
    # Only an evaluated SPF record shows which addresses send; without one,
    # any address might, so nothing is treated as inbound-only.
    spf_known = "own_ips" in spf
    domains = [ctx.domain]
    if org_domain(ctx.domain) != ctx.domain:
        domains.append(org_domain(ctx.domain))

    lookups = []
    for z in usable:
        if z.kind == "ip":
            for ip, role in ips:
                if (":" in ip and not z.ipv6) or (":" not in ip and not z.ipv4):
                    continue
                lookups.append((z, ip, role))
        else:
            for d in domains:
                lookups.append((z, d, "domain"))

    async def look(z: Zone, target: str, role: str):
        name = query_name(ctx, z, target)
        async with _zone_sem(ctx, z):
            a = await dns_.query(name, "A")
            # Slow or rate-limiting lists: try again, spaced out, bypassing
            # the cached failure.
            for delay in RETRY_DELAYS:
                if not a.failed:
                    break
                await asyncio.sleep(delay)
                a = await dns_.query(name, "A", fresh=True)
        state = "error" if a.failed else classify(z, a.records)
        reason = ""
        if state == "listed":
            t = await dns_.txt(name)
            reason = " ".join(t.records)[:200]
        return z, target, role, state, a.records, reason

    results = await asyncio.gather(*(look(*lk) for lk in lookups))
    listings, refused, errors, scores = [], [], [], []
    aggregated: dict[str, tuple[Zone, list]] = {}
    # One finding per (list, kind of address): (finding id, status, kind, zone) -> (zone, note, [(item, detail)])
    groups: dict[tuple[str, str, str, str], tuple[Zone, str, list]] = {}
    from ..models import Status

    for z, target, role, state, codes, reason in results:
        if state == "listed":
            listing = {"zone": z.name, "zone_key": z.key, "target": target, "role": role,
                       "codes": codes, "reason": reason, "delist": z.homepage}
            sev = z.severity
            if z.soft and all(code in z.soft for code in codes if code.startswith("127.")):
                sev = "WARN" if sev == "FAIL" else sev
            policy = " (policy list: address not meant to send mail directly)" if z.key.startswith("spamhaus_zen") \
                and sev == "WARN" else ""
            detail = (reason + " " if reason else "") + (f"Lookup/delist: {z.homepage}" if z.homepage else "")
            if z.aggregate:
                aggregated.setdefault(z.key, (z, []))[1].append((target, role))
            elif role == "relay":
                host = relays.get(target, "")
                listing["relay_host"] = host
                # Someone else's (often shared) relay: it still affects delivery
                # of this domain's mail, but only its operator can delist it.
                sev = {"FAIL": "WARN", "WARN": "INFO"}.get(sev, sev)
                groups.setdefault((f"relay_listed_{z.key}", sev, "relay", z.key), (z, policy, []))[2].append(
                    (f"{target} ({host})", detail))
            elif role == "MX" and spf_known and target not in sending:
                # Blocklists rate sending; an address that only receives the
                # domain's mail is affected only if it also sends (bounces).
                sev = {"FAIL": "WARN", "WARN": "INFO"}.get(sev, sev)
                listing["inbound_only"] = True
                groups.setdefault((f"listed_{z.key}", sev, "inbound", z.key), (z, policy, []))[2].append(
                    (target, detail))
            else:
                kind = role if z.kind == "ip" else "domain"
                groups.setdefault((f"listed_{z.key}", sev, kind, z.key), (z, policy, []))[2].append((target, detail))
            listings.append(listing)
        elif state == "score":
            val = score_value(codes)
            if val is not None:
                label = z.name.split(" (")[0]
                sends = target in sending or not spf_known
                scores.append({"zone": z.name, "ip": target, "role": role, "score": val, "sends_mail": sends})
                who = f"{role} address {target}" if role != "relay" else f"Third-party relay {target}"
                if val >= 70:
                    c.info(f"score_{z.key}", f"{who}: {label} {val}/100")
                elif sends:
                    c.warn(f"score_{z.key}", f"{who} has a poor {label} of {val}/100",
                           "Scores under 70 are commonly filtered; 80+ is considered good.")
                else:
                    # A sending-reputation score on an inbound-only address
                    # mostly reflects how little mail it sends.
                    c.info(f"score_{z.key}", f"{who}: {label} {val}/100 (inbound-only address)",
                           "This address only receives mail for the domain, so a low sending-reputation "
                           "score mostly reflects low sending volume, not abuse.")
        elif state == "refused":
            refused.append(z.name)
        elif state == "error":
            errors.append(z.name)
    for (fid, sev, kind, _), (z, policy, items) in groups.items():
        names = [i for i, _ in items]
        n = len(names)
        shown = ", ".join(names[:8]) + (f" and {n - 8} more" if n > 8 else "")
        first_detail = items[0][1]
        if kind == "relay":
            msg = (f"Third-party relay {shown}, named in SPF, is listed on {z.name}{policy}" if n == 1 else
                   f"{n} third-party relays named in SPF are listed on {z.name}{policy}: {shown}")
            detail = ("This is the provider's infrastructure, often shared with other customers; only the provider "
                      "can delist it. " + first_detail)
        elif kind == "inbound":
            hosted = mx.get("inbound_providers") or []
            who = (f"This is the {hosted[0]} gateway's infrastructure, often shared with its other customers; only "
                   "the provider can delist it. ") if hosted else ""
            msg = (f"Inbound-only MX address {shown} is listed on {z.name}{policy}" if n == 1 else
                   f"{n} inbound-only MX addresses are listed on {z.name}{policy}: {shown}")
            detail = ("Blocklists rate sending reputation; these addresses only receive the domain's mail (SPF does "
                      f"not name them), so the listing matters mainly if they also send, e.g. bounces. {who}"
                      + first_detail)
        elif kind == "domain":
            msg = f"Domain {shown} is listed on {z.name}{policy}"
            detail = first_detail
        else:
            msg = (f"{kind} address {shown} is listed on {z.name}{policy}" if n == 1 else
                   f"{n} {kind} addresses are listed on {z.name}{policy}: {shown}")
            detail = first_detail
        c.add(fid, Status(sev), msg, detail)
    for key, (z, hits) in aggregated.items():
        scope = "whole networks (ASNs)" if key.startswith("uceprotect") else "a whole country's address space"
        shown = ", ".join(f"{ip} ({'relay' if role == 'relay' else role})" for ip, role in hits[:6])
        more = f" and {len(hits) - 6} more" if len(hits) > 6 else ""
        c.add(f"listed_{key}", Status(z.severity), f"{len(hits)} address(es) are in ranges listed by {z.name}, "
              f"which lists {scope}", f"{shown}{more}. Such listings reflect the network's or country's "
              "reputation, not these addresses'. " + (f"Lookup: {z.homepage}" if z.homepage else ""))
    if refused:
        names = sorted(set(refused))
        c.info("refused", f"Queries refused by: {', '.join(names)} (resolver blocked or over its free limit); "
               "not used for the rest of the run")
        hp_ = ctx.run.dnsbl_health or {}
        for z in usable:
            if z.name in names:
                hp_[z.key] = (False, "refused queries during the run")
    if errors:
        names = sorted(set(errors))
        c.error("lookup_errors", f"Lookups failed for: {', '.join(names)} (after retries); not used for the "
                "rest of the run", "The list is slow, rate-limiting this resolver, or down.")
        hp_ = ctx.run.dnsbl_health or {}
        for z in usable:
            if z.name in names:
                hp_[z.key] = (False, "lookups failed during the run")
    if not listings:
        c.ok("clean", f"Not listed: {len(ips)} address(es) and {len(domains)} domain(s) checked against "
             f"{len(usable)} blocklists")
    c.data.update(
        addresses_checked=[{"ip": i, "role": r, **({"host": relays[i]} if r == "relay" else {})} for i, r in ips],
        domains_checked=domains,
        zones_used=[z.name for z in usable],
        zones_unavailable=unusable,
        listings=listings,
        reputation_scores=scores,
    )
    return c
