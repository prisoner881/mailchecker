"""MX records, MX hosts, reverse DNS, and the inbound mail service."""

from __future__ import annotations

import asyncio
import ipaddress

from .. import providers, rdap
from ..context import Ctx
from ..dns import is_public_ip
from ..models import CheckResult

MAX_IPS_PER_HOST = 4


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


async def _fcrdns(ctx: Ctx, ip: str) -> dict:
    """PTR for ip, and whether a PTR name resolves back to ip (forward-confirmed)."""
    ptr = await ctx.dns.ptr(ip)
    names = ptr.records
    confirmed = False
    for name in names[:3]:
        ips, _ = await ctx.dns.addresses(name)
        if ip in ips:
            confirmed = True
            break
    return {"ip": ip, "ptr": names, "fcrdns": confirmed, "failed": ptr.failed}


async def run(ctx: Ctx) -> CheckResult:
    c = ctx.check("mx")
    report = ctx.report
    ans = await ctx.dns.query(ctx.domain, "MX")
    if ans.failed:
        c.error("lookup_failed", f"MX lookup failed: {ans.describe_failure()}")
        c.confidence = "low"
        return c

    records = []
    malformed = []
    for r in ans.records:
        parts = r.split()
        if len(parts) == 2 and parts[0].isdigit():
            records.append((int(parts[0]), parts[1]))
        else:
            malformed.append(r)
    for m in malformed:
        c.fail("malformed", f"Malformed MX record '{m}'")
    records.sort()
    c.data["records"] = [f"{p} {h}" for p, h in records]

    null = [r for r in records if r[1] == "."]
    if null:
        if len(records) == 1 and records[0][0] == 0:
            report.mail_profile = "null_mx"
            c.ok("null_mx", "Null MX (RFC 7505): the domain declares it accepts no mail")
        else:
            report.mail_profile = "active"
            c.fail("null_mx_mixed", "Null MX ('.') published alongside other MX records; RFC 7505 requires it alone")
        if len(records) == 1:
            c.data.update(hosts=[], ips=[])
            return c

    if not records:
        a_ips, a_answers = await ctx.dns.addresses(ctx.domain)
        if not a_ips and any(a.failed for a in a_answers):
            c.error("lookup_failed", "No MX record, and the address lookup for the domain failed; whether it "
                    "can receive mail is unknown")
            c.confidence = "low"
            c.data.update(hosts=[], ips=[])
            return c
        if a_ips:
            report.mail_profile = "implicit_mx"
            c.warn("implicit_mx", "No MX record, but the domain has an address record: senders will deliver "
                   "mail to it (RFC 5321 implicit MX)",
                   "Publish a null MX ('0 .') if the domain should receive no mail.")
            hosts = [ctx.domain]
        else:
            report.mail_profile = "no_mail"
            c.info("no_mx", "No MX or address records: the domain cannot receive mail",
                   "A null MX ('0 .') states this explicitly.")
            c.data.update(hosts=[], ips=[])
            return c
    else:
        report.mail_profile = "active"
        hosts = [h for _, h in records if h != "."]

    host_ips: dict[str, list[str]] = {}
    all_ips: list[str] = []

    async def examine(host: str):
        if _is_ip_literal(host):
            c.fail("ip_literal", f"MX target '{host}' is an IP address; MX must name a host (RFC 5321)")
            return host, []
        ips, answers = await ctx.dns.addresses(host)
        if any(a.cname for a in answers):
            target = next(a.cname for a in answers if a.cname)
            c.warn("cname", f"MX host {host} is an alias (CNAME to {target}); RFC 2181/5321 forbid this")
        if all(a.nxdomain for a in answers):
            c.fail("host_nxdomain", f"MX host {host} does not exist (NXDOMAIN); mail to it cannot be delivered")
        elif not ips and any(a.failed for a in answers):
            c.error("host_lookup", f"Could not resolve MX host {host}")
        elif not ips:
            c.fail("host_no_address", f"MX host {host} has no A/AAAA record")
        for ip in ips:
            if not is_public_ip(ip):
                c.fail("private_ip", f"MX host {host} resolves to non-public address {ip}")
        return host, ips

    for host, ips in await asyncio.gather(*(examine(h) for h in hosts)):
        host_ips[host] = ips
        for ip in ips:
            if ip not in all_ips:
                all_ips.append(ip)

    if len(hosts) == 1 and report.mail_profile == "active":
        c.info("single_mx", "Only one MX host; no fallback if it is unreachable (fine for anycast/hosted services)")

    # Reverse DNS for public addresses (bounded per host).
    rdns_targets = []
    for host in hosts:
        for ip in [i for i in host_ips.get(host, []) if is_public_ip(i)][:MAX_IPS_PER_HOST]:
            if ip not in rdns_targets:
                rdns_targets.append(ip)
    rdns = await asyncio.gather(*(_fcrdns(ctx, ip) for ip in rdns_targets))
    # Findings come from rdns_findings(), once SPF says which addresses send.

    # Inbound mail service: from MX host names only. The network owner of the
    # MX addresses (RDAP) is shown as such: an address on a cloud or hosting
    # network says nothing about which mail service runs there. It still
    # hints at DKIM selectors to try (network_provider_keys).
    found: dict[str, str] = {}
    if report.mail_profile == "active":
        for host in hosts:
            p = providers.from_mx_host(host)
            if p:
                found[p.key] = p.label
    owners: dict[str, str] = {}
    owner_failed: dict[str, str] = {}
    network_keys: list[str] = []
    if not found and ctx.settings.rdap:
        for host in hosts[:3]:
            v4 = [i for i in host_ips.get(host, []) if ":" not in i and is_public_ip(i)]
            if v4:
                owner, status = await rdap.ip_owner_status(ctx.run, v4[0])
                if status.startswith("error"):
                    owner_failed[v4[0]] = status
                if owner:
                    owners[host] = owner
                    p = providers.from_network_owner(owner)
                    if p and p.key not in network_keys:
                        network_keys.append(p.key)
    if found:
        c.info("provider", f"Inbound mail handled by: {', '.join(found.values())}")
    elif owners:
        what = "The address mail falls back to" if report.mail_profile == "implicit_mx" else "MX addresses"
        c.info("network_owner", f"{what} belong(s) to: " + ", ".join(sorted(set(owners.values()))))
    if owner_failed:
        what = "the address mail falls back to" if report.mail_profile == "implicit_mx" else "MX address(es)"
        c.info("rdap_unavailable", f"The network owner of {what} {', '.join(owner_failed)} could not be looked up "
               f"(RDAP {next(iter(owner_failed.values()))})", "Retry later; the registry's RDAP service may be "
               "rate-limiting. Without it, DKIM selectors hinted by the hosting network are not tried.")

    if not c.problems() and records:
        c.ok("valid", f"{len(hosts)} MX host(s) resolve correctly")

    c.data.update(
        hosts=hosts,
        host_ips=host_ips,
        ips=all_ips,
        reverse_dns=rdns,
        inbound_providers=list(found.values()),
        inbound_provider_keys=list(found),
        network_owners=owners,
        network_owner_failed=owner_failed,
        network_provider_keys=network_keys,
    )
    return c


def rdns_findings(ctx: Ctx) -> None:
    """Reverse-DNS findings for the MX addresses. Run after SPF: reverse DNS
    matters for addresses that *send* mail, so an inbound-only MX address
    without it is INFO, not WARN."""
    c = ctx.check("mx")
    rdns = c.data.get("reverse_dns") or []
    if not rdns:
        return
    spf = ctx.data("spf")
    known = "record" in spf and "own_ips" in spf  # SPF was evaluated
    sending = set(spf.get("own_ips") or []) | {r["ip"] for r in spf.get("relay_ips") or []}

    def split(ips):
        if ctx.report.mail_profile == "implicit_mx":
            return [], ips  # the fallback address is a web host, not a mail sender
        if not known:
            return ips, []  # can't tell: assume they send
        return [i for i in ips if i in sending], [i for i in ips if i not in sending]

    no_ptr = [r["ip"] for r in rdns if not r["ptr"] and not r["failed"]]
    unconfirmed = [r["ip"] for r in rdns if r["ptr"] and not r["fcrdns"]]
    if ctx.report.mail_profile == "implicit_mx":
        inbound_note = ("With no MX record, this is the domain's address record (usually a web server); reverse "
                        "DNS matters mainly for addresses that send mail.")
    else:
        inbound_note = ("These addresses only receive mail for the domain (SPF does not name them), and reverse "
                        "DNS matters mainly for sending addresses.")
    send_np, in_np = split(no_ptr)
    send_un, in_un = split(unconfirmed)
    if send_np:
        c.warn("no_ptr", f"No reverse DNS (PTR) for {', '.join(send_np)}",
               "These addresses also send the domain's mail; many receivers distrust mail from addresses "
               "without reverse DNS." if known else "Many receivers distrust mail from addresses without "
               "reverse DNS.")
    if in_np:
        c.info("no_ptr_inbound", f"No reverse DNS (PTR) for inbound-only MX address(es) {', '.join(in_np)}",
               inbound_note)
    if send_un:
        c.warn("fcrdns", f"Reverse DNS does not resolve back (not forward-confirmed) for {', '.join(send_un)}")
    if in_un:
        c.info("fcrdns_inbound", f"Reverse DNS not forward-confirmed for inbound-only MX address(es) "
               f"{', '.join(in_un)}", inbound_note)
    if not no_ptr and not unconfirmed:
        c.ok("rdns", "All MX addresses have forward-confirmed reverse DNS")
