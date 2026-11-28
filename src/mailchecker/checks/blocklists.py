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
    Zone("uceprotect1", "UCEPROTECT Level 1", "dnsbl-1.uceprotect.net", "ip",
         homepage="https://www.uceprotect.net/en/rblcheck.php"),
    Zone("uceprotect2", "UCEPROTECT Level 2 (network)", "dnsbl-2.uceprotect.net", "ip", severity="WARN",
         homepage="https://www.uceprotect.net/en/rblcheck.php"),
    Zone("uceprotect3", "UCEPROTECT Level 3 (ASN)", "dnsbl-3.uceprotect.net", "ip", severity="INFO",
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
    """listed | refused | clean."""
    codes = [r for r in records if r.startswith("127.")]
    if not codes:
        return "clean"
    if any(r in z.refused for r in codes):
        return "refused"
    if z.listed:
        return "listed" if any(r in z.listed for r in codes) else "clean"
    if all(r in z.ignore for r in codes):
        return "clean"
    return "listed"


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
            if z.kind == "ip":
                neg = await dns_.query(query_name(ctx, z, "127.0.0.1"), "A")
                if classify(z, neg.records) == "listed":
                    return z.key, (False, "lists 127.0.0.1 (answers for everything)")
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
    domains = [ctx.domain]
    if org_domain(ctx.domain) != ctx.domain:
        domains.append(org_domain(ctx.domain))

    lookups = []
    for z in usable:
        if z.kind == "ip":
            for ip, role in ips:
                if ":" in ip and not z.ipv6:
                    continue
                lookups.append((z, ip, role))
        else:
            for d in domains:
                lookups.append((z, d, "domain"))

    async def look(z: Zone, target: str, role: str):
        name = query_name(ctx, z, target)
        a = await dns_.query(name, "A")
        state = "error" if a.failed else classify(z, a.records)
        reason = ""
        if state == "listed":
            t = await dns_.txt(name)
            reason = " ".join(t.records)[:200]
        return z, target, role, state, a.records, reason

    results = await asyncio.gather(*(look(*lk) for lk in lookups))
    listings, refused, errors = [], [], []
    from ..models import Status

    for z, target, role, state, codes, reason in results:
        if state == "listed":
            listings.append({"zone": z.name, "zone_key": z.key, "target": target, "role": role,
                             "codes": codes, "reason": reason, "delist": z.homepage})
            what = f"{role} address {target}" if z.kind == "ip" else f"domain {target}"
            sev = z.severity
            if z.soft and all(code in z.soft for code in codes if code.startswith("127.")):
                sev = "WARN" if sev == "FAIL" else sev
            policy = " (policy list: address not meant to send mail directly)" if z.key.startswith("spamhaus_zen") \
                and sev == "WARN" else ""
            c.add(f"listed_{z.key}", Status(sev), f"{what} is listed on {z.name}{policy}",
                  (reason + " " if reason else "") + (f"Lookup/delist: {z.homepage}" if z.homepage else ""))
        elif state == "refused":
            refused.append(z.name)
        elif state == "error":
            errors.append(z.name)
    if refused:
        names = sorted(set(refused))
        c.info("refused", f"Queries refused by: {', '.join(names)} (resolver blocked or over its free limit); "
               "not used for the rest of the run")
        hp_ = ctx.run.dnsbl_health or {}
        for z in usable:
            if z.name in names:
                hp_[z.key] = (False, "refused queries during the run")
    if errors:
        c.error("lookup_errors", f"Lookups failed for: {', '.join(sorted(set(errors)))}")
    if not listings:
        c.ok("clean", f"Not listed: {len(ips)} address(es) and {len(domains)} domain(s) checked against "
             f"{len(usable)} blocklists")
    c.data.update(
        addresses_checked=[{"ip": i, "role": r} for i, r in ips],
        domains_checked=domains,
        zones_used=[z.name for z in usable],
        zones_unavailable=unusable,
        listings=listings,
    )
    return c
