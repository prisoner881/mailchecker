"""Evaluate domains: check order, dependencies and parallelism."""

from __future__ import annotations

import asyncio
import datetime as dt
import logging
from collections.abc import Callable

from .checks import bimi, blocklists, cname, dkim, dmarc, domain, mta_sts, mx, nameservers, posture, smtp, spf
from .config import Settings
from .context import Ctx, RunState
from .dns import DNS, DohBackend, SystemBackend
from .http import Http
from .models import DomainReport

log = logging.getLogger(__name__)


def build_run(settings: Settings, http: Http) -> RunState:
    def backend(servers: list[str]):
        if settings.dns_mode == "doh":
            return DohBackend(http, settings.doh_url, timeout=settings.dns_timeout + 3)
        return SystemBackend(servers or None, timeout=settings.dns_timeout, fresh_after=settings.fresh_after)

    # DoH services rate-limit bursts; a smaller window avoids timeouts.
    main = DNS(backend(settings.resolvers), concurrency=24 if settings.dns_mode == "doh" else 64,
               timeout=settings.dns_timeout)
    if settings.dnsbl_resolvers:
        bl = DNS(SystemBackend(settings.dnsbl_resolvers, timeout=settings.dns_timeout, fresh_after=settings.fresh_after),
                 timeout=settings.dns_timeout)
    else:
        bl = main
    from .whois import Whois

    return RunState(settings=settings, dns=main, dnsbl_dns=bl, http=http, whois=Whois(port=settings.whois_port, proxy=settings.source_proxy,
                                                                                      fresh_after=settings.fresh_after))


async def _guard(ctx: Ctx, name: str, coro) -> None:
    """Run one check; an unexpected exception becomes an ERROR finding, never a crash."""
    try:
        await coro
    except Exception as e:  # noqa: BLE001
        log.debug("check %s failed for %s", name, ctx.domain, exc_info=True)
        ctx.check(name).error("internal", f"Check failed unexpectedly: {type(e).__name__}: {e}"[:300])


async def evaluate(run: RunState, domain_name: str, index: int = 0,
                   progress: Callable[[str, str], None] | None = None) -> DomainReport:
    report = DomainReport(domain=domain_name, input_index=index,
                          evaluated_utc=dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat())
    ctx = Ctx(run, domain_name, report)

    def step(label: str) -> None:
        if progress:
            progress(domain_name, label)

    step("domain")
    await _guard(ctx, "domain", domain.exists(ctx))
    if report.mail_profile == "nonexistent":
        return report

    step("DNS records")
    await asyncio.gather(
        _guard(ctx, "domain", domain.registration(ctx)),
        _guard(ctx, "nameservers", nameservers.run(ctx)),
        _guard(ctx, "mx", mx.run(ctx)),
        _guard(ctx, "spf", spf.run(ctx)),
        _guard(ctx, "dmarc", dmarc.run(ctx)),
    )
    report.sends_mail = bool(ctx.data("spf").get("authorizes_senders"))
    try:
        mx.rdns_findings(ctx)  # needs SPF's view of which addresses send
    except Exception as e:  # noqa: BLE001
        ctx.check("mx").error("internal", f"Reverse DNS evaluation failed: {e}")

    step("DKIM / MTA-STS")
    await asyncio.gather(
        _guard(ctx, "dkim", dkim.run(ctx)),
        _guard(ctx, "mta_sts", mta_sts.run(ctx)),
        _guard(ctx, "dnssec", nameservers.run_dnssec(ctx)),
        _guard(ctx, "bimi", bimi.run(ctx)),  # after DMARC: it checks DMARC enforcement
        _guard(ctx, "cname", cname.run(ctx)),  # after nameservers: uses their probes
    )
    await _guard(ctx, "tls_rpt", mta_sts.run_tls_rpt(ctx))

    step("SMTP / blocklists")
    await asyncio.gather(
        _guard(ctx, "smtp", smtp.run(ctx)),
        _guard(ctx, "blocklists", blocklists.run(ctx)),
    )
    try:
        posture.run(ctx)
    except Exception as e:  # noqa: BLE001
        ctx.check("posture").error("internal", f"Check failed unexpectedly: {e}")
    if report.mail_profile == "null_mx":
        report.notes.append("Null MX: the domain declares it neither sends nor receives mail; "
                            "spoofing protection (SPF -all, DMARC reject) is what matters.")
    elif report.mail_profile == "no_mail":
        report.notes.append("No MX and no address record: the domain cannot receive mail.")
    return report


async def evaluate_all(settings: Settings, domains: list[str],
                       on_start: Callable[[str], None] | None = None,
                       on_step: Callable[[str, str], None] | None = None,
                       on_done: Callable[[DomainReport], None] | None = None) -> list[DomainReport]:
    http = Http(source_proxy=settings.source_proxy, source_ca=settings.source_ca, web_proxy=settings.web_proxy,
                fresh_after=settings.fresh_after)
    run = build_run(settings, http)
    sem = asyncio.Semaphore(max(1, settings.workers))
    results: list[DomainReport | None] = [None] * len(domains)

    async def worker(i: int, d: str):
        async with sem:
            if on_start:
                on_start(d)
            rep = await evaluate(run, d, i + 1, on_step)
            results[i] = rep
            if on_done:
                on_done(rep)

    try:
        await asyncio.gather(*(worker(i, d) for i, d in enumerate(domains)))
    finally:
        await http.close()
    return [r for r in results if r is not None]
