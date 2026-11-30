"""Nameserver health (delegation, authority, SOA, zone transfer, recursion)
and DNSSEC / DANE."""

from __future__ import annotations

import asyncio
import ipaddress
import re

from ..context import Ctx
from ..dns import is_public_ip, norm_name
from ..models import CheckResult

# A name no authoritative-only server should answer for: if a domain's
# nameserver resolves it, the server is an open recursive resolver.
RECURSION_PROBE = "a.root-servers.net"
ROOT_SERVER = "198.41.0.4"  # a.root-servers.net: a reference for "can this host send DNS queries at all"


def dns_provider(host: str) -> str:
    """A provider key for a nameserver host: the registrable domain's label with
    numbering removed, so ns-1.awsdns-38.org and ns-2.awsdns-14.co.uk match."""
    from ..domains import org_domain

    label = org_domain(host).split(".")[0]
    return re.sub(r"-?\d+$", "", label) or label


async def ns_set_findings(ctx: Ctx, c: CheckResult, probes: list[dict], seen: set[str]) -> None:
    """Every authoritative server should return the same NS set. When they
    differ, which nameservers a resolver uses depends on which server it asked."""
    sets = {p["host"]: tuple(p["ns_set"]) for p in probes if p.get("ns_set")}
    if len(set(sets.values())) <= 1:
        return
    variants: dict[tuple, list[str]] = {}
    for host, s in sets.items():
        variants.setdefault(s, []).append(host)
    desc = "; ".join(f"{', '.join(sorted(hosts))} list {', '.join(s)}" for s, hosts in variants.items())
    c.warn("ns_set_mismatch", "The nameservers disagree on the domain's NS set; which nameservers resolvers "
           "use depends on which server they ask", desc)
    # Nameservers known only to some servers still get the address checks.
    for host in sorted({h for s in sets.values() for h in s} - seen):
        ips, _ = await ctx.dns.addresses(host)
        for ip in ips:
            if not is_public_ip(ip):
                c.fail("ns_private_ip", f"Nameserver {host} (listed by some of the domain's nameservers) has "
                       f"non-public address {ip}")


def serial_findings(c: CheckResult, probes: list[dict]) -> None:
    # Serials only have to agree among one provider's servers: independent
    # providers (multi-provider DNS) keep separate serials for the same zone.
    by_provider: dict[str, set] = {}
    for p in probes:
        if p["serial"] is not None:
            by_provider.setdefault(dns_provider(p["host"]), set()).add(p["serial"])
    out_of_sync = {prov: s for prov, s in by_provider.items() if len(s) > 1}
    for prov, s in out_of_sync.items():
        c.warn("serial_mismatch", f"SOA serials differ between {prov} nameservers "
               f"({', '.join(map(str, sorted(s)))}); zone copies are out of sync")
    if not out_of_sync and len({next(iter(s)) for s in by_provider.values()}) > 1:
        c.info("serials_per_provider", f"{len(by_provider)} DNS providers ({', '.join(sorted(by_provider))}) keep "
               "separate SOA serials, as is normal for multi-provider DNS; each provider's copies agree")


async def find_zone(ctx: Ctx, name: str) -> str:
    """The zone apex that contains ``name`` (the closest name with an SOA)."""
    labels = name.split(".")
    for i in range(len(labels) - 1):
        cand = ".".join(labels[i:])
        soa = await ctx.dns.query(cand, "SOA")
        if soa.ok and not soa.cname:
            return cand
    return name


def _soa_fields(soa: str) -> dict | None:
    parts = soa.split()
    if len(parts) != 7:
        return None
    try:
        return {"mname": parts[0], "rname": parts[1], "serial": int(parts[2]), "refresh": int(parts[3]),
                "retry": int(parts[4]), "expire": int(parts[5]), "minimum": int(parts[6])}
    except ValueError:
        return None


INTERNAL_SUFFIXES = (".local", ".localdomain", ".internal", ".intranet", ".lan", ".corp", ".home", ".private",
                     ".localhost", ".home.arpa")


async def mname_internal(ctx: Ctx, mname: str) -> str:
    """Why the SOA's primary name looks internal/non-public ("" if it doesn't)."""
    if "." not in mname:
        return "is a single-label name"
    if mname.endswith(INTERNAL_SUFFIXES):
        return f"uses the private-use suffix .{mname.rsplit('.', 1)[1]}"
    ips, answers = await ctx.dns.addresses(mname)
    if all(a.nxdomain for a in answers):
        return "does not exist in public DNS"
    if ips and not any(is_public_ip(i) for i in ips):
        return f"resolves only to private addresses ({', '.join(ips[:3])})"
    return ""


def soa_findings(c: CheckResult, soa: dict) -> None:
    if not re.fullmatch(r"(19|20)\d{2}(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])\d{2}", str(soa["serial"])):
        c.info("soa_serial_format", f"SOA serial {soa['serial']} is not in the YYYYMMDDnn format (a convention)")
    if not 1200 <= soa["refresh"] <= 43200:
        c.info("soa_refresh", f"SOA refresh {soa['refresh']}s is outside the usual 1200-43200s")
    if soa["retry"] >= soa["refresh"]:
        c.warn("soa_retry", f"SOA retry {soa['retry']}s is not less than refresh {soa['refresh']}s")
    elif not 120 <= soa["retry"] <= 7200:
        c.info("soa_retry", f"SOA retry {soa['retry']}s is outside the usual 120-7200s")
    if soa["expire"] < 604800:
        c.warn("soa_expire", f"SOA expire {soa['expire']}s is under a week; secondaries drop the zone "
               "quickly if the primary is unreachable")
    elif soa["expire"] > 2419200:
        c.info("soa_expire", f"SOA expire {soa['expire']}s is over the usual maximum of 4 weeks")
    if soa["minimum"] > 86400:
        c.warn("soa_minimum", f"SOA negative-caching TTL {soa['minimum']}s is over a day; new records "
               "stay invisible to resolvers that cached their absence")
    elif soa["minimum"] < 300:
        c.info("soa_minimum", f"SOA negative-caching TTL {soa['minimum']}s is under 5 minutes")


async def run(ctx: Ctx) -> CheckResult:
    import dns.flags
    import dns.rcode
    import dns.rdatatype

    c = ctx.check("nameservers")
    zone = await find_zone(ctx, ctx.domain)
    c.data["zone"] = zone
    if zone != ctx.domain:
        c.info("zone", f"{ctx.domain} is part of the zone {zone}; nameserver checks apply to that zone")
    ns = await ctx.dns.query(zone, "NS")
    if ns.failed:
        c.error("lookup_failed", f"NS lookup for {zone} failed: {ns.describe_failure()}")
        return c
    hosts = sorted(set(ns.records))
    c.data["hosts"] = hosts
    if not hosts:
        c.fail("no_ns", f"No NS records for {zone}")
        return c
    if len(hosts) < 2:
        c.fail("single_ns", f"Only one nameserver ({hosts[0]}); RFC 1034 requires at least two")

    resolved = await asyncio.gather(*(ctx.dns.addresses(h) for h in hosts))
    ns_ips: dict[str, list[str]] = {}
    for h, (ips, answers) in zip(hosts, resolved):
        ns_ips[h] = ips
        if not ips and any(a.failed for a in answers):
            c.error("ns_lookup", f"Could not resolve nameserver {h} (lookup failed)")
        elif not ips:
            c.fail("ns_no_address", f"Nameserver {h} does not resolve to an address")
        for ip in ips:
            if not is_public_ip(ip):
                c.fail("ns_private_ip", f"Nameserver {h} has non-public address {ip}")
    c.data["host_ips"] = ns_ips
    v4 = sorted({ip for ips in ns_ips.values() for ip in ips if ":" not in ip})
    nets = {ipaddress.ip_network(f"{ip}/24", strict=False) for ip in v4}
    if len(v4) > 1 and len(nets) == 1:
        c.warn("same_subnet", f"All nameserver IPv4 addresses are in one /24 ({next(iter(nets))}); "
               "a single network problem takes the domain offline")

    soa_ans = await ctx.dns.query(zone, "SOA")
    soa = _soa_fields(soa_ans.records[0]) if soa_ans.ok else None
    if soa_ans.ok:
        # Names that don't exist must get NXDOMAIN. Some servers (often behind
        # security appliances) never answer instead, so every lookup of an
        # optional mail record (MTA-STS, TLS-RPT, DKIM selectors) times out.
        import secrets

        probe = await ctx.dns.query(f"mc-nx-{secrets.token_hex(5)}.{zone}", "TXT")
        c.data["nonexistent_name_answer"] = probe.rcode
        if probe.failed:
            c.warn("nonexistent_unanswered", f"The nameservers do not answer for names that don't exist in {zone} "
                   f"({probe.rcode} instead of NXDOMAIN)",
                   "Receivers' lookups of optional mail records (MTA-STS, TLS-RPT, DKIM selectors) then time out, "
                   "delaying mail and causing temporary errors; other checks here may show lookup ERRORs for the "
                   "same reason.")
    if soa:
        c.data["soa"] = soa
        soa_findings(c, soa)
        why_internal = await mname_internal(ctx, soa["mname"])
        c.data["soa_mname_internal"] = bool(why_internal)
        if why_internal:
            c.info("soa_internal_name", f"The SOA names an internal primary nameserver, {soa['mname']}, which "
                   f"{why_internal}", "Harmless for resolution (a hidden primary is common), but it exposes "
                   "internal host naming to anyone who looks.")

    if ctx.settings.passive or not ctx.dns.supports_direct:
        why = "--passive" if ctx.settings.passive else "--dns doh"
        if soa and soa["mname"] not in hosts and not c.data.get("soa_mname_internal"):
            c.info("primary_not_in_ns", f"Primary nameserver {soa['mname']} named in the SOA is not among the NS "
                   "records (a hidden primary?); the parent's list could not be checked")
        c.info("direct_skipped", f"Direct nameserver queries skipped ({why}): authority, serials, delegation, "
               "zone transfer and open recursion not tested")
        if not c.problems():
            c.ok("valid", f"{len(hosts)} nameservers resolve")
        return c

    targets = [(h, next((i for i in ns_ips[h] if ":" not in i), ns_ips[h][0] if ns_ips[h] else None))
               for h in hosts]
    targets = [(h, ip) for h, ip in targets if ip]

    async def probe(h: str, ip: str) -> dict:
        resp, err = await ctx.dns.query_server(ip, zone, "SOA")
        out = {"host": h, "ip": ip, "responding": resp is not None, "error": err, "authoritative": False,
               "serial": None, "rcode": None, "ns_set": None}
        if resp is not None:
            out["rcode"] = dns.rcode.to_text(resp.rcode())
            out["authoritative"] = bool(resp.flags & dns.flags.AA)
            for rrset in resp.answer:
                if rrset.rdtype == dns.rdatatype.SOA:
                    out["serial"] = rrset[0].serial
            if out["authoritative"]:
                nresp, _ = await ctx.dns.query_server(ip, zone, "NS")
                if nresp is not None:
                    names = sorted({norm_name(r.target.to_text()) for rrset in nresp.answer
                                    if rrset.rdtype == dns.rdatatype.NS for r in rrset})
                    out["ns_set"] = names or None
        return out

    probes = await asyncio.gather(*(probe(h, ip) for h, ip in targets))
    c.data["probes"] = probes
    if probes and not any(p["responding"] for p in probes):
        root, _ = await ctx.dns.query_server(ROOT_SERVER, ".", "SOA")
        if root is None:
            c.error("unreachable_all", "No nameserver answered direct queries, and neither did a root server: "
                    "outbound DNS (port 53) appears blocked from this host. Authority, delegation, transfer and "
                    "recursion tests skipped")
        elif all(p["error"] == "timeout" for p in probes):
            c.error("unreachable_all", f"None of {zone}'s nameservers answered direct queries from this host (a "
                    "root server did), so authority, delegation, transfer and recursion could not be tested",
                    "They may filter or rate-limit queries from addresses other than resolvers'.")
        else:
            c.error("unreachable_all", f"None of {zone}'s nameservers gave a usable answer to direct queries from "
                    "this host (a root server did), so authority, delegation, transfer and recursion could not be "
                    "tested", "; ".join(f"{p['host']}: {p['error'] or 'no answer'}" for p in probes))
        return c
    sound = [p for p in probes if p["responding"] and p["authoritative"] and p["rcode"] == "NOERROR"]
    for p in probes:
        if not p["responding"]:
            if p["error"].startswith("BadResponse") and any(q["host"] != p["host"] for q in sound):
                # Malformed replies from one server while the others answer
                # properly: often filtering of non-resolver addresses that
                # ordinary resolvers never see, or an intermittent fault.
                c.warn("ns_unreachable", f"Nameserver {p['host']} ({p['ip']}) sent malformed replies to direct "
                       f"queries from this host ({p['error'].removeprefix('BadResponse: ')}), while the other "
                       "nameservers answered properly", "The server may filter or rate-limit queries from "
                       "addresses other than public resolvers', or have an intermittent fault; resolvers that hit "
                       "it retry another nameserver. If it persists from other networks, report it to the DNS "
                       "provider.")
            elif p["error"] == "timeout":
                c.fail("ns_unreachable", f"Nameserver {p['host']} ({p['ip']}) did not answer (timeout, after a retry)")
            else:
                c.fail("ns_unreachable", f"Nameserver {p['host']} ({p['ip']}) gave an unusable response "
                       f"({p['error']})")
        elif p["rcode"] != "NOERROR" or not p["authoritative"]:
            c.fail("lame", f"Nameserver {p['host']} is not authoritative for {zone} "
                   f"(lame delegation; rcode {p['rcode']})")
    serial_findings(c, probes)
    await ns_set_findings(ctx, c, probes, set(hosts))

    await _delegation(ctx, c, zone, hosts, ns_ips)
    live = [p for p in probes if p["responding"]]
    await asyncio.gather(*(_axfr(ctx, c, zone, p["host"], p["ip"]) for p in live),
                         *(_recursion(ctx, c, p["host"], p["ip"]) for p in live))
    if not c.problems():
        c.ok("valid", f"{len(hosts)} nameservers, all responding and authoritative")
    return c


async def _delegation(ctx: Ctx, c: CheckResult, zone: str, hosts: list[str], ns_ips: dict) -> None:
    import dns.rdatatype

    if "." not in zone:
        return
    parent = zone.split(".", 1)[1]
    pns = await ctx.dns.query(parent, "NS")
    if not pns.ok:
        c.info("parent_unchecked", f"Delegation and glue not checked: the {parent} zone's nameservers could not "
               "be looked up")
        return
    asked = 0
    for phost in sorted(pns.records)[:3]:
        ips, _ = await ctx.dns.addresses(phost)
        ip = next((i for i in ips if ":" not in i), None)
        if not ip:
            continue
        asked += 1
        resp, _ = await ctx.dns.query_server(ip, zone, "NS")
        if resp is None:
            continue
        parent_ns, glue = set(), {}
        for rrset in list(resp.authority) + list(resp.answer):
            if rrset.rdtype == dns.rdatatype.NS:
                parent_ns.update(norm_name(r.target.to_text()) for r in rrset)
        for rrset in resp.additional:
            if rrset.rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA):
                glue.setdefault(norm_name(rrset.name.to_text()), set()).update(r.address for r in rrset)
        if not parent_ns:
            continue  # this server gave no delegation; try the next
        c.data["parent_ns"] = sorted(parent_ns)
        c.data["parent_glue"] = {h: sorted(a) for h, a in glue.items()}
        mname = (c.data.get("soa") or {}).get("mname")
        if mname and not c.data.get("soa_mname_internal"):  # an internal primary is already reported
            if mname in parent_ns:
                c.ok("primary_at_parent", f"Primary nameserver {mname} (SOA) is listed at the parent")
            else:
                c.info("primary_not_at_parent", f"Primary nameserver {mname} named in the SOA is not listed at "
                       "the parent zone (a hidden primary)", "Common and harmless when the primary is deliberately "
                       "hidden; otherwise the SOA names the wrong server.")
        child = set(hosts)
        if parent_ns != child:
            only_p, only_c = sorted(parent_ns - child), sorted(child - parent_ns)
            c.warn("delegation_mismatch", "Nameservers at the parent zone and in the zone differ",
                   f"only at parent: {', '.join(only_p) or '-'}; only in zone: {', '.join(only_c) or '-'}")
        # Compare glue with what the nameserver host's own zone publishes.
        # A resolver's answer is no reference: some resolvers answer from the
        # very glue being checked.
        hosts_g = sorted(glue)
        auth = await asyncio.gather(*(_authoritative_addresses(ctx, h) for h in hosts_g))
        c.data["ns_authoritative_ips"] = {h: sorted(a) for h, a in zip(hosts_g, auth) if a is not None}
        for host, published in zip(hosts_g, auth):
            gips = glue[host]
            resolver = set(ns_ips.get(host, []))
            actual = published if published else resolver
            if not actual or gips <= actual:
                continue
            seen = sorted((gips - actual) & resolver) if published else []
            also = (f" This host's resolver also returns {', '.join(seen)} for {host}, so resolvers that answer "
                    "from glue do use it.") if seen else ""
            others = set()
            for h, a in ns_ips.items():
                if h != host:
                    others |= set(a)
            for h, a in zip(hosts_g, auth):
                if h != host and a:
                    others |= a
            if not gips & actual and gips <= others:
                # The glue holds other nameservers' addresses (often swapped
                # between two hosts): queries still reach a server for the zone.
                c.warn("swapped_glue", f"Glue for {host} at the parent ({', '.join(sorted(gips))}) is the address of "
                       f"another of the zone's nameservers, not its own ({', '.join(sorted(actual))})",
                       "Lookups still work, since the address serves the zone, but the server named is never "
                       "queried and losing the other server takes out both entries; correct the glue at the "
                       "registrar." + also)
            elif not gips & actual:
                c.fail("bad_glue", f"Glue for {host} at the parent ({', '.join(sorted(gips))}) does not match "
                       f"its address ({', '.join(sorted(actual))})", also.strip())
            else:
                extra = sorted(gips - actual)
                c.warn("extra_glue", f"Glue for {host} at the parent includes {', '.join(extra)}, which its zone does "
                       f"not publish for it (it publishes {', '.join(sorted(actual))})",
                       "Resolvers using the stale glue address may get slow or failed answers if it no longer "
                       "serves the zone; update the glue at the registrar." + also)
        return
    c.info("parent_unchecked", f"Delegation and glue not checked: none of the {parent} zone's nameservers asked"
           f" ({asked}) answered the delegation query from this host")


async def _authoritative_addresses(ctx: Ctx, host: str) -> set[str] | None:
    """A and AAAA records for a nameserver host, asked of its own zone's
    nameservers directly. None when none of them gives an authoritative answer."""
    import dns.flags
    import dns.rcode
    import dns.rdatatype

    zone = await find_zone(ctx, host)
    ns = await ctx.dns.query(zone, "NS")
    if not ns.ok:
        return None
    for nshost in sorted(ns.records)[:3]:
        ips, _ = await ctx.dns.addresses(nshost)
        ip = next((i for i in ips if ":" not in i), None)
        if not ip:
            continue
        addrs: set[str] = set()
        for rdtype in ("A", "AAAA"):
            resp, _ = await ctx.dns.query_server(ip, host, rdtype)
            if resp is None or not resp.flags & dns.flags.AA or resp.rcode() != dns.rcode.NOERROR:
                break
            addrs.update(r.address for rrset in resp.answer
                         if rrset.rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA) for r in rrset)
        else:
            return addrs
    return None


async def _axfr(ctx: Ctx, c: CheckResult, zone: str, host: str, ip: str) -> None:
    import dns.rcode
    import dns.rdatatype

    resp, _ = await ctx.dns.query_server(ip, zone, "AXFR", tcp=True, timeout=8)
    if resp is None or resp.rcode() != dns.rcode.NOERROR:
        return
    # A transfer starts with the SOA and carries the zone's records; an answer
    # holding only an SOA is not a transfer.
    has_soa = any(r.rdtype == dns.rdatatype.SOA for r in resp.answer)
    others = sum(len(r) for r in resp.answer if r.rdtype != dns.rdatatype.SOA)
    if has_soa and others > 0:
        c.fail("zone_transfer", f"Nameserver {host} allows zone transfer (AXFR) of {zone} to anyone",
               "The whole zone, including internal host names, can be downloaded.")


async def _recursion(ctx: Ctx, c: CheckResult, host: str, ip: str) -> None:
    import dns.flags

    resp, _ = await ctx.dns.query_server(ip, RECURSION_PROBE, "A", recursion=True, timeout=5)
    if resp is None:
        return
    if resp.flags & dns.flags.RA and resp.answer and not resp.flags & dns.flags.AA:
        c.fail("open_recursion", f"Nameserver {host} is an open recursive resolver",
               "Open resolvers are abused for DNS amplification attacks and cache poisoning.")


async def run_dnssec(ctx: Ctx) -> CheckResult:
    c = ctx.check("dnssec")
    zone = ctx.data("nameservers").get("zone") or await find_zone(ctx, ctx.domain)
    ds, key, root = await asyncio.gather(ctx.dns.query(zone, "DS"), ctx.dns.query(zone, "DNSKEY"),
                                         ctx.dns.query(".", "SOA"))
    validating = root.ad
    signed = ds.ok and key.ok
    c.data.update(zone=zone, ds=bool(ds.ok), dnskey=bool(key.ok), resolver_validates=validating)
    if ds.failed or key.failed:
        c.error("lookup_failed", "DS/DNSKEY lookup failed", ds.error or key.error)
    elif ds.ok and not key.ok:
        c.fail("broken", f"DS record at the parent but no DNSKEY in {zone}: validating resolvers cannot "
               "resolve the domain")
    elif key.ok and not ds.ok:
        c.warn("unanchored", f"{zone} is signed (DNSKEY) but has no DS at the parent, so nothing validates it")
    elif signed:
        if validating:
            soa = await ctx.dns.query(zone, "SOA")
            if soa.ad:
                c.ok("signed", f"{zone} is DNSSEC-signed and validates")
            else:
                c.warn("not_validated", f"{zone} is signed but the validating resolver did not authenticate it")
        else:
            c.ok("signed", f"{zone} is DNSSEC-signed (DS and DNSKEY present; resolver does not validate)")
    else:
        c.info("unsigned", f"{zone} is not DNSSEC-signed; DANE cannot be used for its mail servers")

    # DANE for the MX hosts.
    hosts = (ctx.data("mx").get("hosts") or [])[:ctx.settings.max_mx]
    tlsa = await asyncio.gather(*(ctx.dns.query(f"_25._tcp.{h}", "TLSA") for h in hosts))
    with_dane = [h for h, a in zip(hosts, tlsa) if a.ok]
    c.data["dane_mx"] = with_dane
    if with_dane:
        c.info("dane", f"DANE TLSA records published for: {', '.join(with_dane)}")
        if len(with_dane) < len(hosts):
            c.warn("dane_partial", "DANE is published for some MX hosts but not all")
    return c
