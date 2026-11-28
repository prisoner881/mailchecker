"""CNAME misuse on the names that matter for mail.

A CNAME cannot coexist with any other record at the same name (RFC 1034
3.6.2, RFC 2181 10.1), and a name may have only one CNAME. Nameserver and
MX targets must not be aliases (RFC 2181 10.3; the MX case is reported by
the MX check). Resolvers hide most of these mistakes, so when direct
queries are possible the zone's own nameservers are asked as well.
"""

from __future__ import annotations

from ..context import Ctx
from ..dns import norm_name
from ..domains import org_domain
from ..models import CheckResult


def mail_names(domain: str) -> list[tuple[str, str]]:
    return [
        (domain, "domain"),
        (f"_dmarc.{domain}", "DMARC record name"),
        (f"_mta-sts.{domain}", "MTA-STS record name"),
        (f"mta-sts.{domain}", "MTA-STS policy host"),
        (f"_smtp._tls.{domain}", "TLS-RPT record name"),
        (f"default._bimi.{domain}", "BIMI record name"),
    ]


async def _direct(ctx: Ctx, c: CheckResult, ip: str, name: str, label: str) -> None:
    import dns.name
    import dns.rdatatype

    owner = dns.name.from_text(name)
    resp, _ = await ctx.dns.query_server(ip, name, "CNAME")
    if resp is None:
        return
    cnames = [r for r in resp.answer if r.name == owner and r.rdtype == dns.rdatatype.CNAME]
    if not cnames:
        return
    if sum(len(r) for r in cnames) > 1:
        c.fail("multiple_cname", f"{label} {name} has more than one CNAME record",
               "Only one CNAME is allowed per name; resolvers pick one at random or fail.")
    for rdtype in ("TXT", "MX", "A"):
        resp, _ = await ctx.dns.query_server(ip, name, rdtype)
        if resp is None:
            continue
        other = [r for r in resp.answer if r.name == owner
                 and r.rdtype not in (dns.rdatatype.CNAME, dns.rdatatype.RRSIG, dns.rdatatype.NSEC)]
        if other:
            c.fail("cname_coexists", f"{label} {name} has a CNAME and also {dns.rdatatype.to_text(other[0].rdtype)} "
                   "records; a CNAME must be the only record at its name",
                   "Resolvers return either the CNAME or the other records unpredictably.")
            return


async def run(ctx: Ctx) -> CheckResult:
    c = ctx.check("cname")
    domain = ctx.domain
    aliases: dict[str, str] = {}
    for name, label in mail_names(domain):
        a = await ctx.dns.query(name, "TXT")
        if a.cname:
            aliases[name] = a.cname
            if name == domain:
                if org_domain(domain) == domain:
                    c.fail("apex_cname", f"{domain} is a CNAME (to {a.cname}); a registered domain's apex cannot be "
                           "an alias, since its SOA, NS and MX records must live there")
                else:
                    c.warn("domain_alias", f"{domain} is an alias (CNAME to {a.cname}): it cannot have MX, SPF or "
                           "other records of its own, so it silently uses the target's",
                           "DMARC is still looked up at _dmarc of this name, not the target's.")
            elif name.startswith("mta-sts."):
                continue  # aliasing the policy web host is normal
            else:
                c.info("alias", f"{label} {name} is delegated by CNAME to {a.cname}")

    hosts = ctx.data("nameservers").get("hosts") or []
    for h in hosts:
        a = await ctx.dns.query(h, "A")
        if a.cname:
            c.warn("ns_alias", f"Nameserver {h} is an alias (CNAME to {a.cname}); RFC 2181 10.3 forbids NS records "
                   "pointing to aliases")

    probes = [p for p in ctx.data("nameservers").get("probes") or [] if p.get("responding")]
    zone = ctx.data("nameservers").get("zone") or ""
    direct = ctx.dns.supports_direct and not ctx.settings.passive and probes
    if direct:
        ip = probes[0]["ip"]
        for name, label in mail_names(domain):
            if zone and (norm_name(name) == zone or norm_name(name).endswith("." + zone)):
                await _direct(ctx, c, ip, name, label)
    else:
        c.confidence = "medium"
    c.data.update(aliases=aliases, authoritative_checked=bool(direct))
    if not c.problems():
        c.ok("valid", "No CNAME misuse on the domain's mail-related names"
             + ("" if direct else " (resolver view only)"))
    return c
