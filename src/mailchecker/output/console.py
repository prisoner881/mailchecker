"""Console report (rich)."""

from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from ..models import CHECK_ORDER, DomainReport, Status
from . import summary

STYLE = {
    Status.PASS: "green",
    Status.INFO: "cyan",
    Status.WARN: "yellow",
    Status.FAIL: "bold red",
    Status.ERROR: "magenta",
    Status.SKIP: "dim",
}


def badge(s: Status) -> Text:
    return Text(s.value, style=STYLE[s])


def domain_panel(rep: DomainReport, verbose: bool = False) -> Panel:
    t = Table(show_header=True, header_style="bold", expand=True, box=None, padding=(0, 1))
    t.add_column("Check", no_wrap=True, width=12)
    t.add_column("Status", no_wrap=True, width=6)
    t.add_column("Details", ratio=1)
    for c in rep.ordered_checks():
        body = Text()
        key = summary.line(rep, c.name)
        if key:
            body.append(key, style="dim")
        shown = [f for f in c.findings if verbose or f.status not in (Status.PASS,)]
        if not verbose:
            key_shown = [f for f in shown if f.status != Status.INFO or f.id.split(".", 1)[1] in _KEY_INFO]
            # A check whose status is INFO must show at least one INFO finding,
            # or the status has no visible reason.
            if c.status == Status.INFO and not any(f.status == Status.INFO for f in key_shown):
                key_shown = shown
            shown = key_shown
        for f in shown:
            if body:
                body.append("\n")
            body.append(f"{f.status.value:<5} ", style=STYLE[f.status])
            body.append(f.message)
            if verbose and f.detail:
                body.append(f"\n      {f.detail}", style="dim")
        if c.confidence != "high" and c.status not in (Status.SKIP,):
            body.append(f"\n      confidence: {c.confidence}", style="dim")
        t.add_row(c.title, badge(c.status), body)
    counts = rep.counts()
    title = Text()
    title.append(rep.domain, style="bold")
    title.append("  ")
    title.append(rep.overall_status.value, style=STYLE[rep.overall_status])
    sub = (f"profile: {rep.mail_profile} · FAIL {counts['FAIL']} · WARN {counts['WARN']} · "
           f"ERROR {counts['ERROR']} · confidence: {rep.confidence}")
    content = t
    if rep.notes:
        from rich.console import Group

        content = Group(t, Text("\n".join(rep.notes), style="dim italic"))
    return Panel(content, title=title, subtitle=sub, title_align="left", subtitle_align="left",
                 border_style=STYLE[rep.overall_status].replace("bold ", ""))


# INFO findings worth showing without -v.
_KEY_INFO = {
    "provider", "network_owner", "inherited", "subdomain_policy", "softfail_all", "cloud_tenant", "wildcard",
    "partial", "zone", "unsigned", "dane", "implicit_mx", "no_mx", "ruf", "zones_unavailable", "public_resolver",
    "relay_inconclusive", "direct_skipped", "missing", "sender_id", "macros", "rdap_unavailable",
    "lookup_count", "void_count", "banner_ptr", "uceprotect3", "legacy_policy", "no_vmc", "alias",
    "primary_not_in_ns", "mark_type", "no_expiry", "score_senderscore", "soa_internal_name",
    "nsec_selectors",
}


def summary_table(reports: list[DomainReport]) -> Table:
    cols = ["mx", "spf", "dkim", "dmarc", "mta_sts", "smtp", "blocklists"]
    from rich import box

    t = Table(title="Summary", header_style="bold", box=box.SIMPLE_HEAD, pad_edge=False, padding=(0, 1),
              collapse_padding=True)
    t.add_column("Domain", overflow="fold", min_width=16)
    t.add_column("Overall", no_wrap=True, min_width=7, max_width=7)
    t.add_column("F/W", justify="right", no_wrap=True)
    short = {"mta_sts": "STS", "blocklists": "BL"}
    titles = dict(CHECK_ORDER)
    for c in cols:
        t.add_column(short.get(c, titles[c]), no_wrap=True, min_width=5, max_width=5)
    for rep in reports:
        counts = rep.counts()
        row = [rep.domain, badge(rep.overall_status), f"{counts['FAIL']}/{counts['WARN']}"]
        for c in cols:
            row.append(badge(rep.checks[c].status) if c in rep.checks else Text("-", style="dim"))
        t.add_row(*row)
    return t


def render(console: Console, reports: list[DomainReport], verbose: bool = False, quiet: bool = False) -> None:
    if not quiet:
        for rep in reports:
            console.print(domain_panel(rep, verbose))
    if len(reports) > 1 or quiet:
        console.print(summary_table(reports))
