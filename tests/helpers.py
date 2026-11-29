"""Test helpers: an in-memory DNS backend and context builders."""

from __future__ import annotations

import asyncio
import datetime as dt

from mailchecker.config import Settings
from mailchecker.context import Ctx, RunState
from mailchecker.dns import DNS, NOERROR, NXDOMAIN, SERVFAIL, Answer, DnsBackend, norm_name
from mailchecker.http import Http
from mailchecker.models import DomainReport


class FakeBackend(DnsBackend):
    """zone: {name: {rdtype: [records]}}; cnames: {alias: target}; fail: names that SERVFAIL.

    Names with children but no records answer NOERROR/NODATA (empty
    non-terminals); other missing names answer NXDOMAIN. Keys starting with
    '*.' are wildcards."""

    name = "fake"
    supports_direct = False

    def __init__(self, zone=None, cnames=None, fail=()):
        self.zone = {norm_name(k): v for k, v in (zone or {}).items()}
        self.cnames = {norm_name(k): norm_name(v) for k, v in (cnames or {}).items()}
        self.fail = {norm_name(f) for f in fail}
        self.asked: list[tuple[str, str]] = []
        self.nameservers = ["fake"]

    def _lookup(self, n: str):
        if n in self.zone:
            return self.zone[n]
        parent = n.split(".", 1)[1] if "." in n else ""
        wc = f"*.{parent}"
        if parent and wc in self.zone and not any(k.endswith("." + n) for k in self.zone):
            return self.zone[wc]
        return None

    async def resolve(self, name: str, rdtype: str) -> Answer:
        n = norm_name(name)
        self.asked.append((n, rdtype))
        if n in self.fail:
            return Answer(name, rdtype, SERVFAIL, error="test failure")
        cname, target, hops = "", n, 0
        while target in self.cnames and hops < 8:
            target, cname, hops = self.cnames[target], self.cnames[target], hops + 1
        recs = self._lookup(target)
        if recs is None:
            if any(k.endswith("." + target) for k in list(self.zone) + list(self.cnames)):
                return Answer(name, rdtype, NOERROR, [], cname=cname)
            return Answer(name, rdtype, NXDOMAIN, cname=cname)
        return Answer(name, rdtype, NOERROR, list(recs.get(rdtype, [])), cname=cname)


def settings(**kw) -> Settings:
    s = Settings()
    s.rdap = False
    s.smtp = False
    s.blocklists = False
    s.dkim_brute = True
    for k, v in kw.items():
        setattr(s, k, v)
    return s


def make_ctx(zone=None, domain="example.com", cnames=None, fail=(), **kw) -> Ctx:
    s = settings(**kw)
    backend = FakeBackend(zone, cnames, fail)
    dns_ = DNS(backend)
    dns_.retry_delays = (0, 0)
    run = RunState(settings=s, dns=dns_, dnsbl_dns=dns_, http=Http())
    rep = DomainReport(domain=domain, evaluated_utc=dt.datetime.now(dt.timezone.utc).isoformat())
    return Ctx(run, domain, rep)


def run(coro):
    return asyncio.run(coro)


def ids(check) -> set[str]:
    return {f.id.split(".", 1)[1] for f in check.findings}


def status_of(check, id_: str):
    for f in check.findings:
        if f.id.split(".", 1)[1] == id_:
            return f.status.value
    return None
