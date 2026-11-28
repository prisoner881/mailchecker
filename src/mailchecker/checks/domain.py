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


async def registration(ctx: Ctx) -> None:
    c = ctx.check("domain")
    if not ctx.settings.rdap:
        return
    reg = org_domain(ctx.domain)
    obj = await rdap.fetch(ctx.http, f"domain/{reg}")
    if not obj:
        c.info("rdap_unavailable", f"No RDAP registration data for {reg} (registry may not offer RDAP)")
        return
    statuses = [s.lower() for s in obj.get("status") or []]
    expires = None
    for ev in obj.get("events") or []:
        if ev.get("eventAction") == "expiration":
            expires = _parse_date(ev.get("eventDate", ""))
    c.data.update(registered_domain=reg, registry_status=statuses,
                  expires=expires.isoformat() if expires else None)
    for key, msg in BAD_STATUSES.items():
        if key in statuses:
            c.fail("status_" + key.replace(" ", "_"), f"{reg}: {msg}; mail to and from it will fail")
    if expires:
        now = dt.datetime.now(dt.timezone.utc)
        days = (expires - now).days
        c.data["days_to_expiry"] = days
        if days < 0:
            c.fail("expired", f"Registration of {reg} expired {-days} days ago ({expires.date()})")
        elif days < 30:
            c.warn("expiring", f"Registration of {reg} expires in {days} days ({expires.date()})")
        else:
            c.ok("expiry", f"Registration of {reg} valid until {expires.date()} ({days} days)")
    if not any("transfer prohibited" in s for s in statuses):
        c.info("no_transfer_lock", f"{reg} has no transfer lock (clientTransferProhibited)")
