"""Command-line interface."""

from __future__ import annotations

import argparse
import asyncio
import logging
import sys
from pathlib import Path

from . import BANNER, TAGLINE
from .config import Settings
from .domains import load_file, prepare
from .models import Status


def _csv_list(values: list[str]) -> list[str]:
    out = []
    for v in values:
        out += [x.strip() for x in v.split(",") if x.strip()]
    return out


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="mailchecker",
        description=f"{BANNER}: {TAGLINE}",
        epilog="Exit codes: 0 done, 2 bad input, 3 --fail-on threshold reached.",
    )
    p.add_argument("domains", nargs="*", help="domains to check (comma-separated lists allowed)")
    p.add_argument("-i", "--input", action="append", default=[], metavar="FILE",
                   help="file of domains: CSV (first column, optional 'Domain' header) or one per line; "
                        "'-' for stdin (repeatable)")

    out = p.add_argument_group("output")
    out.add_argument("--format", choices=["console", "csv", "json"],
                     help="output format (default: console, or taken from the -o file extension)")
    out.add_argument("-o", "--output", type=Path, metavar="FILE", help="write the output to FILE instead of stdout")
    out.add_argument("-v", "--verbose", action="store_true", help="console: show passing results and details")
    out.add_argument("-q", "--quiet", action="store_true", help="console: summary table only")
    out.add_argument("--fail-on", choices=["never", "warn", "fail"], default="never",
                     help="exit with code 3 if any domain's overall status reaches this level (default never)")

    dns = p.add_argument_group("DNS")
    dns.add_argument("--dns", choices=["system", "doh"], help="lookups via the system resolver (default) or "
                     "DNS-over-HTTPS (for networks that block port 53; no direct nameserver tests)")
    dns.add_argument("--resolver", action="append", default=[], metavar="IP",
                     help="recursive resolver to use instead of the system's (repeatable)")
    dns.add_argument("--source-proxy", metavar="URL",
                     help="send lookups at public sources (RDAP, WHOIS, Certificate Transparency, DNS over HTTPS) "
                          "through this shared cache (sourcecache), e.g. http://127.0.0.1:3128; the domain's own "
                          "servers are never contacted through it (env: MAILCHECKER_SOURCE_PROXY)")
    dns.add_argument("--source-ca", metavar="FILE", help="the source cache's CA certificate (env: MAILCHECKER_SOURCE_CA)")
    dns.add_argument("--web-proxy", metavar="URL",
                     help="fetch BIMI logos and mark certificates through the source cache's web port, which keeps "
                          "them, e.g. http://127.0.0.1:3129; the MTA-STS policy is always fetched directly, as its "
                          "check reads the host's live certificate (env: MAILCHECKER_WEB_PROXY)")
    dns.add_argument("--no-source-cache", action="store_true",
                     help="ask public sources directly; by default the shared source cache (sourcecache) is used "
                          "when it is running (env: MAILCHECKER_SOURCE_CACHE=off)")
    dns.add_argument("--fresh", action="store_true",
                     help="the source cache fetches again every answer this run needs, even unexpired ones, keeps "
                          "the new ones and serves them: for a domain that has just changed hands or registrar "
                          "(env: MAILCHECKER_FRESH=1)")
    dns.add_argument("--dnsbl-resolver", action="append", default=[], metavar="IP",
                     help="resolver for blocklist lookups only (repeatable); use your own, as several "
                          "blocklists refuse queries from public resolvers")
    dns.add_argument("--doh-url", help="DNS-over-HTTPS JSON endpoint")

    chk = p.add_argument_group("checks")
    chk.add_argument("--passive", action="store_true",
                     help="never contact the domain's own servers: no direct nameserver queries, SMTP, or "
                          "policy/logo fetches")
    chk.add_argument("--no-smtp", action="store_true", help="skip SMTP connections to the MX hosts")
    chk.add_argument("--relay-test", action="store_true",
                     help="probe MX hosts for open relaying (stops at RCPT TO; never sends a message)")
    chk.add_argument("--relay-from", metavar="ADDR", help="sender address for the relay probe")
    chk.add_argument("--relay-to", metavar="ADDR", help="outside recipient address for the relay probe")
    chk.add_argument("--helo", metavar="NAME", help="name to announce in EHLO (default: this host's FQDN)")
    chk.add_argument("--smtp-canary", metavar="HOST",
                     help="host used once per run to test outbound port 25 ('' to skip the test)")
    chk.add_argument("--max-mx", type=int, metavar="N", help="MX hosts probed per domain (default 5)")
    chk.add_argument("--ipv6", action="store_true", help="also probe MX hosts over IPv6")
    chk.add_argument("--no-blocklists", action="store_true", help="skip blocklist lookups")
    chk.add_argument("--no-rdap", action="store_true", help="skip RDAP (domain expiry, MX network owner)")
    chk.add_argument("--no-whois", action="store_true",
                     help="skip the port-43 WHOIS fallback used when a registry has no RDAP")
    chk.add_argument("--bimi-roots", metavar="FILE",
                     help="extra PEM file of trusted BIMI mark certificate roots")

    dk = p.add_argument_group("DKIM")
    dk.add_argument("-s", "--selector", action="append", default=[], metavar="SEL",
                    help="DKIM selector known to be in use (repeatable, comma-separated allowed)")
    dk.add_argument("--dkim-ct", action="store_true",
                    help="also search Certificate Transparency logs for DKIM selector names")
    dk.add_argument("--no-dkim-nsec", action="store_true",
                    help="don't read selector names from the zone's DNSSEC (NSEC) records")
    dk.add_argument("--no-dkim-guess", action="store_true",
                    help="only try supplied and service-derived selectors, not the common list")

    p.add_argument("-w", "--workers", type=int, metavar="N", help="domains checked in parallel (default 8)")
    p.add_argument("--debug", action="store_true", help="debug logging to stderr")
    p.add_argument("--version", action="version", version=BANNER)
    return p


def apply_args(settings: Settings, args: argparse.Namespace) -> Settings:
    s = settings
    if args.dns:
        s.dns_mode = args.dns
    if args.resolver:
        s.resolvers = _csv_list(args.resolver)
    if args.dnsbl_resolver:
        s.dnsbl_resolvers = _csv_list(args.dnsbl_resolver)
    if args.doh_url:
        s.doh_url = args.doh_url
    s.passive = args.passive
    if args.no_smtp:
        s.smtp = False
    s.relay_test = args.relay_test
    if args.relay_from:
        s.relay_from = args.relay_from
    if args.relay_to:
        s.relay_to = args.relay_to
    if args.helo:
        s.helo_name = args.helo
    if args.smtp_canary is not None:
        s.smtp_canary = args.smtp_canary
    if args.max_mx:
        s.max_mx = args.max_mx
    s.ipv6 = args.ipv6
    if args.no_blocklists:
        s.blocklists = False
    if args.no_rdap:
        s.rdap = False
    if args.source_proxy:
        s.source_proxy = args.source_proxy
    if args.source_ca:
        s.source_ca = args.source_ca
    if args.web_proxy:
        s.web_proxy = args.web_proxy
    if args.no_whois:
        s.whois = False
    if args.bimi_roots:
        s.bimi_roots = args.bimi_roots
    if args.selector:
        s.dkim_selectors = s.dkim_selectors + _csv_list(args.selector)
    if args.dkim_ct:
        s.dkim_ct = True
    if args.no_dkim_nsec:
        s.dkim_nsec = False
    if args.no_dkim_guess:
        s.dkim_brute = False
    if args.workers:
        s.workers = args.workers
    return s


def output_format(args: argparse.Namespace) -> str:
    if args.format:
        return args.format
    if args.output:
        ext = args.output.suffix.lower()
        if ext in (".csv", ".json"):
            return ext[1:]
    return "console"


def _threshold_hit(reports, level: str) -> bool:
    if level == "never":
        return False
    limit = Status.WARN.rank if level == "warn" else Status.FAIL.rank
    return any(r.overall_status.rank >= limit and r.overall_status != Status.ERROR for r in reports)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    from rich.console import Console

    from .banner import show as show_banner

    show_banner()  # stderr, so CSV/JSON on stdout stay clean
    err = Console(stderr=True)
    logging.basicConfig(level=logging.DEBUG if args.debug else logging.WARNING,
                        format="%(levelname)s %(name)s: %(message)s", stream=sys.stderr)
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)

    raw = list(args.domains)
    try:
        for f in args.input:
            raw += load_file(f)
    except OSError as e:
        err.print(f"[red]Cannot read input:[/red] {e}")
        return 2
    domains, rejected = prepare(raw)
    for r in rejected:
        err.print(f"[yellow]Skipping invalid domain:[/yellow] {r}")
    if not domains:
        err.print("[red]No domains to check.[/red] Give domains as arguments or with -i FILE.")
        return 2

    settings = apply_args(Settings.from_env(), args)
    if settings.relay_test and not settings.passive:
        err.print("[dim]Open-relay probe enabled: MX hosts will be asked to accept outside recipients "
                  "(RCPT TO only; no message is sent).[/dim]")
    fmt = output_format(args)

    from . import sharedcache

    note = sharedcache.apply_defaults(settings, "mailchecker", "MAILCHECKER", off=args.no_source_cache)
    if args.fresh or sharedcache.env_fresh("MAILCHECKER"):
        if not settings.source_proxy:
            print("mailchecker: --fresh needs the source cache (sourcecache); none is in use", file=sys.stderr)
            return 2
        import time

        settings.fresh_after = time.time()
        note += "; fresh data asked for"
    if note and not args.quiet:
        err.print(f"[dim]{note}[/dim]")

    for proxy in (settings.source_proxy, settings.web_proxy):
        if not proxy:
            continue
        from .http import source_cache_problem

        why = source_cache_problem(proxy, settings.source_ca)
        if why:
            print(f"mailchecker: {why}", file=sys.stderr)
            return 2
    reports = asyncio.run(_run_with_progress(settings, domains, err))

    if args.output:
        fh = open(args.output, "w", encoding="utf-8", newline="" if fmt == "csv" else None)
    else:
        fh = sys.stdout
    try:
        if fmt == "csv":
            from .output import csvout

            csvout.write(fh, reports)
        elif fmt == "json":
            from .output import jsonout

            jsonout.write(fh, reports, settings)
        else:
            from .output import console as con

            out = Console(file=fh, width=None if fh is sys.stdout else 140,
                          force_terminal=None if fh is sys.stdout else False)
            con.render(out, reports, verbose=args.verbose, quiet=args.quiet)
    finally:
        if fh is not sys.stdout:
            fh.close()
            err.print(f"Wrote {len(reports)} result(s) to {args.output}")
    return 3 if _threshold_hit(reports, args.fail_on) else 0


async def _run_with_progress(settings: Settings, domains: list[str], err) -> list:
    from .runner import evaluate_all

    if not err.is_terminal:
        return await evaluate_all(settings, domains)
    from rich.progress import BarColumn, MofNCompleteColumn, Progress, SpinnerColumn, TextColumn, TimeElapsedColumn

    with Progress(SpinnerColumn(), TextColumn("{task.description}"), BarColumn(), MofNCompleteColumn(),
                  TimeElapsedColumn(), console=err, transient=True) as prog:
        task = prog.add_task("Checking", total=len(domains))
        active: dict[str, str] = {}

        def describe():
            names = ", ".join(f"{d} ({s})" for d, s in list(active.items())[:3])
            more = f" +{len(active) - 3}" if len(active) > 3 else ""
            prog.update(task, description=f"Checking {names}{more}" if names else "Checking")

        def on_start(d):
            active[d] = "starting"
            describe()

        def on_step(d, label):
            active[d] = label
            describe()

        def on_done(rep):
            active.pop(rep.domain, None)
            prog.advance(task)
            describe()

        return await evaluate_all(settings, domains, on_start=on_start, on_step=on_step, on_done=on_done)
