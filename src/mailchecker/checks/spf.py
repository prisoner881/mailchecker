"""SPF (RFC 7208), evaluated recursively.

The whole include/redirect tree is fetched and analysed, so the limits a
receiver enforces are measured the way a receiver meets them:

* at most 10 DNS-querying terms (include, a, mx, ptr, exists, redirect)
  across the entire tree;
* at most 2 "void" lookups (NXDOMAIN or empty answer);
* at most 10 MX names per ``mx`` term;
* no include/redirect loops; every include/redirect target must publish
  exactly one SPF record.

The count is the worst case: every term evaluated (a message matching no
mechanism). That is the case that breaks first.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

from .. import providers
from ..context import Ctx
from ..domains import org_domain
from ..models import CheckResult, Status

SPF_RE = re.compile(r"^v=spf1(\s|$)", re.IGNORECASE)
MECHANISMS = {"all", "include", "a", "mx", "ptr", "ip4", "ip6", "exists"}
LOOKUP_TERMS = {"include", "a", "mx", "ptr", "exists", "redirect"}
MAX_LOOKUPS = 10
MAX_VOID = 2
MAX_DEPTH = 15
_MOD_RE = re.compile(r"^([a-z][a-z0-9_.-]*)=(.*)$", re.IGNORECASE)
_DUAL_CIDR = re.compile(r"^(?P<dom>[^/]*)(?:/(?P<c4>\d{1,2}))?(?://(?P<c6>\d{1,3}))?$")


@dataclass
class Term:
    raw: str
    qualifier: str  # + - ~ ?
    name: str  # mechanism or modifier name, lower case
    value: str
    modifier: bool


@dataclass
class Node:
    domain: str
    via: str  # root | include | redirect
    record: str = ""
    error: str = ""
    lookups: int = 0  # lookups caused by this record's own terms
    children: list["Node"] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = {"domain": self.domain, "via": self.via, "record": self.record, "lookups": self.lookups}
        if self.error:
            d["error"] = self.error
        if self.children:
            d["children"] = [c.to_dict() for c in self.children]
        return d


def parse_terms(record: str) -> tuple[list[Term], list[str]]:
    """Split an SPF record into terms. Returns (terms, syntax errors)."""
    terms, errors = [], []
    for tok in record.split()[1:]:
        m = _MOD_RE.match(tok)
        if m and m.group(1).lower() not in MECHANISMS:
            terms.append(Term(tok, "", m.group(1).lower(), m.group(2), True))
            continue
        q = "+"
        body = tok
        if body[:1] in "+-~?":
            q, body = body[0], body[1:]
        name = re.split(r"[:/]", body, maxsplit=1)[0].lower()
        value = body[len(name):]
        if value.startswith(":"):
            value = value[1:]
        if name not in MECHANISMS:
            errors.append(tok)
        terms.append(Term(tok, q, name, value, False))
    return terms, errors


def find_spf(records: list[str]) -> list[str]:
    return [r for r in records if SPF_RE.match(r.strip())]


class SpfEvaluator:
    def __init__(self, ctx: Ctx, root: str):
        self.ctx = ctx
        self.dns = ctx.dns
        self.root = root
        self.root_org = org_domain(root)
        self.lookups = 0
        self.void = 0
        self.findings: list[tuple[Status, str, str, str]] = []
        self.include_targets: list[str] = []
        self.services: dict[str, str] = {}
        self.own_ips: set[str] = set()
        # Addresses of hosts outside the domain named by a:/mx: terms in the
        # domain's own record: third-party (often shared) relays.
        self.relay_ips: dict[str, str] = {}
        self.ipv4_addresses = 0
        self.macro_records: list[str] = []
        self.private: dict[str, list[str]] = {}  # where -> private/reserved ranges named there  # domains whose SPF record uses macros
        self._seen_findings: set[tuple[str, str]] = set()

    def note(self, status: Status, id: str, message: str, detail: str = "") -> None:
        key = (id, message)
        if key in self._seen_findings:
            return
        self._seen_findings.add(key)
        self.findings.append((status, id, message, detail))

    def _own(self, domain: str) -> bool:
        return org_domain(domain) == self.root_org

    async def evaluate(self, domain: str, via: str = "root", path: tuple[str, ...] = ()) -> Node:
        node = Node(domain, via)
        if len(path) > MAX_DEPTH:
            node.error = "maximum include depth exceeded"
            self.note(Status.FAIL, "depth", f"SPF include chain deeper than {MAX_DEPTH} levels",
                      " -> ".join(path + (domain,)))
            return node
        ans = await self.dns.txt(domain)
        if ans.failed:
            node.error = f"lookup failed ({ans.describe_failure()})"
            self.note(Status.ERROR, "temperror",
                      f"SPF lookup for {domain} failed ({ans.rcode}); receivers return temperror", "")
            return node
        recs = find_spf(ans.records)
        if via != "root":
            if ans.void:
                self.void += 1
            if not recs:
                node.error = "no SPF record"
                self.note(Status.FAIL, f"{via}_no_record",
                          f"{via} target {domain} has no SPF record (permerror)",
                          " -> ".join(path + (domain,)))
                return node
            if len(recs) > 1:
                node.error = "multiple SPF records"
                self.note(Status.FAIL, f"{via}_multiple",
                          f"{via} target {domain} publishes {len(recs)} SPF records (permerror)")
                return node
        node.record = recs[0].strip()
        await self._walk(node, path + (domain,))
        return node

    async def _walk(self, node: Node, path: tuple[str, ...]) -> None:
        terms, bad = parse_terms(node.record)
        own = self._own(node.domain)
        where = "" if node.via == "root" else f" (in {node.domain})"
        for tok in bad:
            self.note(Status.FAIL, "syntax", f"Unknown SPF mechanism '{tok}'{where} (permerror)")
        if any(ord(c) > 127 for c in node.record):
            self.note(Status.WARN, "non_ascii", f"SPF record{where} contains non-ASCII characters")

        all_seen = False
        redirects = [t for t in terms if t.modifier and t.name == "redirect"]
        exps = [t for t in terms if t.modifier and t.name == "exp"]
        if len(redirects) > 1:
            self.note(Status.FAIL, "multiple_redirect", f"SPF record{where} has more than one redirect= (permerror)")
        if len(exps) > 1:
            self.note(Status.FAIL, "multiple_exp", f"SPF record{where} has more than one exp= (permerror)")
        seen_includes: set[str] = set()

        for t in terms:
            if all_seen and not (t.modifier and t.name == "exp"):
                if node.via != "include":
                    self.note(Status.WARN, "after_all",
                              f"'{t.raw}' follows 'all'{where} and is never evaluated")
            if t.modifier:
                if t.name in ("redirect", "exp"):
                    if not t.value:
                        self.note(Status.FAIL, "syntax", f"Empty {t.name}= modifier{where} (permerror)")
                elif node.via == "root":
                    self.note(Status.INFO, "unknown_modifier", f"Unknown modifier '{t.raw}' is ignored by receivers")
                continue

            if t.name in LOOKUP_TERMS:
                self.lookups += 1
                node.lookups += 1

            if t.name == "all":
                all_seen = True
                if t.value:
                    self.note(Status.FAIL, "syntax", f"'all' takes no argument: '{t.raw}'{where} (permerror)")
            elif t.name in ("ip4", "ip6"):
                self._check_ip(t, own, where)
            elif t.name == "include":
                if not t.value:
                    self.note(Status.FAIL, "syntax", f"include without a domain{where} (permerror)")
                    continue
                target = t.value.lower().rstrip(".")
                if "%" in target:
                    self._macro(node.domain)
                    self.note(Status.INFO, "macro", f"include:{target} uses macros; not expanded", "")
                    continue
                if target in seen_includes:
                    self.note(Status.WARN, "duplicate_include",
                              f"include:{target} appears more than once{where}; each costs a lookup")
                seen_includes.add(target)
                self.include_targets.append(target)
                self._service(target)
                if target in path:
                    self.note(Status.FAIL, "loop", f"SPF include loop: {' -> '.join(path + (target,))} (permerror)")
                    node.children.append(Node(target, "include", error="loop"))
                    continue
                node.children.append(await self.evaluate(target, "include", path))
            elif t.name in ("a", "mx"):
                await self._check_a_mx(t, node, own, where)
            elif t.name == "ptr":
                status = Status.WARN if own else Status.INFO
                self.note(status, "ptr", f"Deprecated 'ptr' mechanism{where}: slow, unreliable and "
                          "ignored by some receivers (RFC 7208 5.5)")
            elif t.name == "exists":
                if "%" in t.value:
                    self._macro(node.domain)
                else:
                    ans = await self.dns.query(t.value, "A")
                    if ans.void:
                        self.void += 1

        for r in redirects[:1]:
            target = r.value.lower().rstrip(".")
            if all_seen:
                self.note(Status.WARN, "redirect_ignored",
                          f"redirect={target}{where} is ignored because the record has an 'all' mechanism")
                continue
            if not target or "%" in target:
                continue
            self.include_targets.append(target)
            self._service(target)
            if target in path:
                self.note(Status.FAIL, "loop", f"SPF redirect loop: {' -> '.join(path + (target,))} (permerror)")
                continue
            node.children.append(await self.evaluate(target, "redirect", path))

    @property
    def macros(self) -> bool:
        return bool(self.macro_records)

    def _macro(self, domain: str) -> None:
        if domain not in self.macro_records:
            self.macro_records.append(domain)

    def _service(self, target: str) -> None:
        p = providers.from_spf_target(target)
        if p and p.key not in self.services:
            self.services[p.key] = p.label

    def _check_ip(self, t: Term, own: bool, where: str) -> None:
        try:
            net = ipaddress.ip_network(t.value, strict=False)
        except ValueError:
            self.note(Status.FAIL, "syntax", f"Invalid address in '{t.raw}'{where} (permerror)")
            return
        if (t.name == "ip4") != (net.version == 4):
            self.note(Status.FAIL, "syntax", f"Wrong address family in '{t.raw}'{where} (permerror)")
            return
        if net.version == 4:
            self.ipv4_addresses += net.num_addresses
        if t.qualifier in ("-", "?"):
            return
        too_wide = 8 if net.version == 4 else 16
        wide = 16 if net.version == 4 else 32
        if net.prefixlen < too_wide:
            self.note(Status.FAIL, "broad_range",
                      f"'{t.raw}'{where} authorizes {net.num_addresses:,} addresses; almost anyone can send as the domain")
        elif own and net.prefixlen < wide:
            self.note(Status.WARN, "broad_range",
                      f"'{t.raw}'{where} authorizes a very large range ({net.num_addresses:,} addresses)")
        if not net.is_global and not net.is_unspecified:
            self.private.setdefault(where, []).append(t.value)
        if own and net.version == 4 and net.prefixlen >= 29 and net.is_global:
            self.own_ips.update(str(ip) for ip in (net.hosts() if net.prefixlen < 31 else net))
        if own and net.version == 6 and net.prefixlen == 128 and net.is_global:
            self.own_ips.add(str(net.network_address))

    async def _check_a_mx(self, t: Term, node: Node, own: bool, where: str) -> None:
        m = _DUAL_CIDR.match(t.value)
        if not m:
            self.note(Status.FAIL, "syntax", f"Malformed '{t.raw}'{where} (permerror)")
            return
        dom = (m.group("dom") or node.domain).lower().rstrip(".")
        c4, c6 = m.group("c4"), m.group("c6")
        if (c4 and int(c4) > 32) or (c6 and int(c6) > 128):
            self.note(Status.FAIL, "syntax", f"Invalid prefix length in '{t.raw}'{where} (permerror)")
            return
        if "%" in dom:
            self._macro(node.domain)
            return
        if t.name == "a":
            ips, answers = await self.dns.addresses(dom)
            if all(a.void for a in answers):
                self.void += 1
                self.note(Status.WARN, "void_term", f"'{t.raw}'{where}: {dom} has no A/AAAA records (void lookup)")
            if own and t.qualifier == "+" and (not c4 or c4 == "32"):
                self._collect(ips, dom)
            return
        ans = await self.dns.query(dom, "MX")
        if ans.void:
            self.void += 1
            self.note(Status.WARN, "void_term", f"'{t.raw}'{where}: {dom} has no MX records (void lookup)")
            return
        hosts = [r.split()[1] for r in ans.records if len(r.split()) == 2 and r.split()[1] != "."]
        if len(hosts) > 10:
            self.note(Status.FAIL, "mx_limit",
                      f"'{t.raw}'{where}: {dom} has {len(hosts)} MX hosts; more than 10 is a permerror")
        if own and t.qualifier == "+" and (not c4 or c4 == "32"):
            for h in hosts[:10]:
                ips, _ = await self.dns.addresses(h)
                self._collect(ips, h)

    def _collect(self, ips: list[str], host: str) -> None:
        """File a host's addresses as the domain's own, or as a third party's."""
        if self._own(host):
            self.own_ips.update(ips)
        else:
            for ip in ips:
                self.relay_ips.setdefault(ip, host)


def effective_all(node: Node) -> str:
    """Qualifier of the 'all' that decides the result ("" when none)."""
    terms, _ = parse_terms(node.record) if node.record else ([], [])
    for t in terms:
        if not t.modifier and t.name == "all":
            return t.qualifier
    for c in node.children:
        if c.via == "redirect":
            return effective_all(c)
    return ""


def authorizes_senders(node: Node) -> bool:
    terms, _ = parse_terms(node.record) if node.record else ([], [])
    for t in terms:
        if t.modifier:
            if t.name == "redirect":
                return True
            continue
        if t.qualifier == "+":  # any pass mechanism, including +all
            return True
    return False


async def run(ctx: Ctx) -> CheckResult:
    c = ctx.check("spf")
    ans = await ctx.dns.txt(ctx.domain)
    if ans.failed:
        c.error("lookup_failed", f"TXT lookup failed: {ans.describe_failure()}")
        c.confidence = "low"
        return c
    recs = find_spf(ans.records)
    for r in ans.records:
        low = r.strip().lower()
        if low.startswith("spf2.0/"):
            c.info("sender_id", "Obsolete Sender ID (spf2.0) record published; receivers ignore it", r)
        elif "v=spf1" in low and not SPF_RE.match(r.strip()):
            c.warn("malformed", "TXT record resembles SPF but does not start with 'v=spf1'; receivers ignore it", r)
    if not recs:
        c.data.update(record="", authorizes_senders=False)
        c.fail("missing", "No SPF record published",
               "Without SPF anyone can send as this domain. Publish 'v=spf1 -all' if it sends no mail.")
        return c
    if len(recs) > 1:
        c.data.update(record=" || ".join(recs), authorizes_senders=True)
        c.fail("multiple", f"{len(recs)} SPF records published; receivers treat this as permerror (RFC 7208 4.5)",
               " || ".join(recs))
        return c

    ev = SpfEvaluator(ctx, ctx.domain)
    tree = await ev.evaluate(ctx.domain)
    record = tree.record
    eall = effective_all(tree)

    rr99 = await ctx.dns.query(ctx.domain, "SPF")
    if rr99.ok:
        c.info("spf_rrtype", "Deprecated SPF resource record type (99) is published; only TXT is used")

    for status, id, msg, detail in ev.findings:
        c.add(id, status, msg, detail)
    for where, ranges in ev.private.items():
        c.info("private_range", f"{len(ranges)} private/reserved address range(s){where or ' in the record'} have "
               "no effect on the public internet: " + ", ".join(ranges[:6]) + (" …" if len(ranges) > 6 else ""))

    if ev.lookups > MAX_LOOKUPS:
        c.fail("lookup_limit", f"{ev.lookups} DNS lookups across the SPF tree; the limit is {MAX_LOOKUPS} "
               "(receivers return permerror and SPF fails)")
    elif ev.lookups >= 8:
        c.info("lookup_count", f"{ev.lookups} of {MAX_LOOKUPS} DNS lookups used; little headroom for changes")
    else:
        c.ok("lookup_count", f"{ev.lookups} of {MAX_LOOKUPS} DNS lookups used")
    if ev.void > MAX_VOID:
        c.fail("void_limit", f"{ev.void} void lookups; more than {MAX_VOID} is a permerror (RFC 7208 4.6.4)")
    elif ev.void:
        c.info("void_count", f"{ev.void} void lookup(s) (limit {MAX_VOID})")

    if eall == "+":
        c.fail("pass_all", "SPF ends in '+all': every server on the internet is authorized")
    elif eall == "?":
        c.warn("neutral_all", "SPF ends in '?all' (neutral): unauthorized senders are not rejected")
    elif eall == "~":
        c.info("softfail_all", "SPF ends in '~all' (softfail): relies on DMARC to reject unauthorized senders")
    elif eall == "-":
        c.ok("fail_all", "SPF ends in '-all' (hard fail)")
    else:
        c.warn("no_all", "SPF has no 'all' mechanism or redirect; unmatched senders get 'neutral'")

    if not any(f.status in (Status.FAIL, Status.ERROR) for f in c.findings):
        c.ok("valid", "SPF record is valid")
    if ev.macros:
        others = [d for d in ev.macro_records if d != ctx.domain]
        where = []
        if ctx.domain in ev.macro_records:
            where.append("the domain's own record")
        if others:
            where.append("included record" + ("s " if len(others) > 1 else " ") + ", ".join(others))
        c.info("macros", f"Macros in {' and '.join(where)}; those parts can only be evaluated against a real "
               "message, so the lookup count may be higher than shown")
        c.confidence = "medium"

    c.data.update(
        record=record,
        lookups=ev.lookups,
        void_lookups=ev.void,
        effective_all=eall or None,
        includes=ev.include_targets,
        sending_services=sorted(ev.services.values()),
        sending_service_keys=sorted(ev.services),
        authorizes_senders=authorizes_senders(tree),
        ipv4_addresses_authorized=ev.ipv4_addresses,
        macro_records=ev.macro_records,
        own_ips=sorted(ev.own_ips),
        relay_ips=[{"ip": ip, "host": h} for ip, h in sorted(ev.relay_ips.items()) if ip not in ev.own_ips],
        tree=tree.to_dict(),
    )
    return c
