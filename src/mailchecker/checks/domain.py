"""Domain existence and registration (expiry, holds) via RDAP."""

from __future__ import annotations

import datetime as dt

from .. import rdap
from ..context import Ctx
from ..domains import org_domain
from ..models import CheckResult

BAD_STATUSES = {
    "client hold": "the registrar has suspended the domain (clientHold)",
    "server hold": "the registry has suspended the domain (serverHold)",
    "redemption period": "the domain has expired and is in its redemption period",
    "pending delete": "the domain is pending deletion",
}


async def exists(ctx: Ctx) -> CheckResult:
    """Fills the domain check with existence; returns it. Sets mail_profile
    to 'nonexistent' when the name does not exist."""
    c = ctx.check("domain")
    soa = await ctx.dns.query(ctx.domain, "SOA")
    if soa.nxdomain:
        c.fail("nxdomain", f"{ctx.domain} does not exist in DNS (NXDOMAIN)")
        ctx.report.mail_profile = "nonexistent"
        return c
    if soa.failed:
        ns = await ctx.dns.query(ctx.domain, "NS")
        if ns.failed:
            c.error("lookup_failed", f"DNS lookups for {ctx.domain} fail ({soa.rcode}); the domain may be "
                    "broken or unreachable", soa.error)
            c.confidence = "low"
            return c
    c.ok("exists", f"{ctx.domain} resolves")
    return c


def _parse_date(s: str) -> dt.datetime | None:
    try:
        return dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return None


async def _whois(ctx: Ctx, reg: str) -> dict | None:
    from ..whois import Whois

    if ctx.run.whois is None:
        ctx.run.whois = Whois(port=ctx.settings.whois_port, proxy=ctx.settings.source_proxy)
    return await ctx.run.whois.lookup(reg)


async def registration(ctx: Ctx) -> None:
    c = ctx.check("domain")
    if not ctx.settings.rdap and not ctx.settings.whois:
        return
    reg = org_domain(ctx.domain)
    statuses: list[str] = []
    expires = None
    source = ""
    obj, rdap_status = await rdap.fetch_status(ctx.http, f"domain/{reg}") if ctx.settings.rdap else (None, "off")
    if obj:
        source = "rdap"
        statuses = [s.lower() for s in obj.get("status") or []]
        for ev in obj.get("events") or []:
            if ev.get("eventAction") == "expiration":
                expires = _parse_date(ev.get("eventDate", ""))
    elif ctx.settings.whois:
        info = await _whois(ctx, reg)
        if info and info.get("not_found"):
            c.warn("not_registered", f"WHOIS ({info['server']}) reports {reg} as not registered")
            c.data.update(registered_domain=reg, registration_source="whois")
            return
        if info and (info.get("expires") or info.get("statuses")):
            source = f"whois ({info['server']})"
            statuses = info.get("statuses") or []
            expires = info.get("expires")
    if not source and rdap_status.startswith("error"):
        c.error("registration_lookup", f"Registration data for {reg} could not be retrieved: the RDAP lookup "
                f"failed after a retry ({rdap_status[7:-1]})" + (" and WHOIS gave nothing" if ctx.settings.whois
                                                              else ""), "Expiry and holds were not checked.")
        return
    if not source:
        how = "RDAP or WHOIS" if ctx.settings.whois else "RDAP"
        c.info("rdap_unavailable", f"No registration data for {reg} from {how}",
               "The registry may offer neither, publish no expiry date, or port 43 may be blocked here.")
        return
    c.data.update(registered_domain=reg, registry_status=statuses, registration_source=source,
                  expires=expires.isoformat() if expires else None)
    for key, msg in BAD_STATUSES.items():
        if key in statuses or key.replace(" ", "") in statuses:
            c.fail("status_" + key.replace(" ", "_"), f"{reg}: {msg}; mail to and from it will fail")
    if expires:
        now = dt.datetime.now(dt.timezone.utc)
        days = (expires - now).days
        c.data["days_to_expiry"] = days
        via = "" if source == "rdap" else f" (from {source})"
        if days < 0:
            c.fail("expired", f"Registration of {reg} expired {-days} days ago ({expires.date()}){via}")
        elif days < 30:
            c.warn("expiring", f"Registration of {reg} expires in {days} days ({expires.date()}){via}")
        else:
            c.ok("expiry", f"Registration of {reg} valid until {expires.date()} ({days} days){via}")
    elif source:
        c.info("no_expiry", f"Registration data for {reg} ({source}) has no expiry date")
    if statuses and not any("transfer prohibited" in s or "transferprohibited" in s for s in statuses):
        c.info("no_transfer_lock", f"{reg} has no transfer lock (clientTransferProhibited)")
