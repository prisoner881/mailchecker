"""DNS lookups.

Two interchangeable backends:

* ``system``: dnspython against the system resolver, or the resolvers given
  with ``--resolver``. Required for direct queries to a domain's own
  nameservers (delegation, SOA, zone-transfer and open-recursion checks).
* ``doh``: DNS-over-HTTPS (JSON API). For networks where outbound port 53 is
  blocked. Direct nameserver queries are not possible over DoH.

Every lookup returns an :class:`Answer` carrying the response code, so callers
can tell "no such name" (NXDOMAIN) from "name exists, no records of that type"
(NOERROR/NODATA) from a failure. Several checks depend on that distinction.
Identical in-flight and completed lookups are shared through a per-run cache.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
from dataclasses import dataclass, field

log = logging.getLogger(__name__)

NOERROR = "NOERROR"
NXDOMAIN = "NXDOMAIN"
SERVFAIL = "SERVFAIL"
REFUSED = "REFUSED"
TIMEOUT = "TIMEOUT"
ERROR = "ERROR"

_DOH_RCODES = {0: NOERROR, 1: "FORMERR", 2: SERVFAIL, 3: NXDOMAIN, 4: "NOTIMP", 5: REFUSED}
_RDTYPE_NUM = {
    "A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28,
    "SRV": 33, "DS": 43, "RRSIG": 46, "DNSKEY": 48, "TLSA": 52, "SPF": 99, "CAA": 257,
}


@dataclass
class Answer:
    name: str
    rdtype: str
    rcode: str = NOERROR
    records: list[str] = field(default_factory=list)
    cname: str = ""  # final target when the name is (a chain of) CNAME(s)
    ad: bool = False  # resolver says the answer is DNSSEC-validated
    error: str = ""

    @property
    def ok(self) -> bool:
        return self.rcode == NOERROR and bool(self.records)

    @property
    def nodata(self) -> bool:
        return self.rcode == NOERROR and not self.records

    @property
    def nxdomain(self) -> bool:
        return self.rcode == NXDOMAIN

    @property
    def failed(self) -> bool:
        """The lookup itself failed: the answer says nothing about the name."""
        return self.rcode not in (NOERROR, NXDOMAIN)

    @property
    def void(self) -> bool:
        """RFC 7208 "void lookup": NXDOMAIN or an empty answer."""
        return self.nxdomain or self.nodata

    def describe_failure(self) -> str:
        return f"{self.rcode}{': ' + self.error if self.error else ''}"


def norm_name(name: str) -> str:
    return name.strip().rstrip(".").lower()


def _decode_txt_quoted(data: str) -> str:
    """Join a presentation-format TXT value ("a" "b") into one string."""
    data = data.strip()
    if not data.startswith('"'):
        return data
    out, cur, in_q, i = [], [], False, 0
    while i < len(data):
        ch = data[i]
        if ch == "\\" and i + 1 < len(data):
            nxt = data[i + 1]
            if nxt.isdigit() and i + 3 < len(data) and data[i + 1:i + 4].isdigit():
                cur.append(chr(int(data[i + 1:i + 4])))
                i += 4
                continue
            cur.append(nxt)
            i += 2
            continue
        if ch == '"':
            if in_q:
                out.append("".join(cur))
                cur = []
            in_q = not in_q
        elif in_q:
            cur.append(ch)
        i += 1
    if cur:
        out.append("".join(cur))
    return "".join(out)


def normalize_record(rdtype: str, text: str) -> str:
    if rdtype in ("TXT", "SPF"):
        return _decode_txt_quoted(text)
    if rdtype in ("NS", "CNAME", "PTR"):
        return norm_name(text)
    if rdtype == "MX":
        parts = text.split()
        if len(parts) == 2:
            host = parts[1].strip()
            host = "." if host == "." else norm_name(host)
            return f"{parts[0]} {host}"
        return text.strip()
    if rdtype == "SOA":
        parts = text.split()
        if len(parts) == 7:
            return " ".join([norm_name(parts[0]), norm_name(parts[1])] + parts[2:])
    return text.strip()


class DnsBackend:
    name = "base"
    supports_direct = False

    async def resolve(self, name: str, rdtype: str) -> Answer:  # pragma: no cover - interface
        raise NotImplementedError


class SystemBackend(DnsBackend):
    name = "system"
    supports_direct = True

    def __init__(self, nameservers: list[str] | None = None, timeout: float = 5.0, fresh_after: float | None = None):
        import dns.asyncresolver
        import dns.flags

        if nameservers:
            self.resolver = dns.asyncresolver.Resolver(configure=False)
            self.resolver.nameservers = list(nameservers)
        else:
            self.resolver = dns.asyncresolver.Resolver()
        self.resolver.lifetime = timeout
        self.resolver.timeout = min(timeout, 3.0)
        # Ask for the AD bit (RFC 6840 5.7) so a validating resolver tells us
        # whether an answer is DNSSEC-authenticated, without needing DO.
        self.resolver.flags = dns.flags.RD | dns.flags.AD
        if fresh_after:  # --fresh: the source cache's DNS listener asks again what it kept before then
            from .sharedcache import fresh_dns_option

            self.resolver.use_edns(0, 0, 1232, options=[fresh_dns_option(fresh_after)])
        self.nameservers = [str(n) for n in self.resolver.nameservers]

    async def resolve(self, name: str, rdtype: str) -> Answer:
        import dns.exception
        import dns.flags
        import dns.resolver

        try:
            ans = await self.resolver.resolve(name, rdtype, raise_on_no_answer=False, search=False)
        except dns.resolver.NXDOMAIN as e:
            cname = ""
            try:
                cn = norm_name(str(e.canonical_name))
                if cn != norm_name(name):
                    cname = cn
            except Exception:  # noqa: BLE001 - canonical_name raises when absent
                pass
            return Answer(name, rdtype, NXDOMAIN, cname=cname)
        except dns.resolver.NoNameservers as e:
            msg = str(e)
            rcode = REFUSED if "REFUSED" in msg else SERVFAIL
            return Answer(name, rdtype, rcode, error=msg[:200])
        except dns.exception.Timeout as e:
            return Answer(name, rdtype, TIMEOUT, error=str(e)[:200])
        except (dns.exception.DNSException, OSError, ValueError) as e:
            return Answer(name, rdtype, ERROR, error=f"{type(e).__name__}: {e}"[:200])
        cname = norm_name(str(ans.canonical_name))
        cname = cname if cname != norm_name(name) else ""
        records = []
        if ans.rrset is not None:
            for rr in ans.rrset:
                if rdtype in ("TXT", "SPF"):
                    records.append(b"".join(rr.strings).decode("utf-8", "replace"))
                else:
                    records.append(normalize_record(rdtype, rr.to_text()))
        ad = bool(ans.response.flags & dns.flags.AD)
        return Answer(name, rdtype, NOERROR, records, cname=cname, ad=ad)


class DohBackend(DnsBackend):
    """DNS-over-HTTPS, JSON API (supported by the large public DoH services)."""

    name = "doh"
    supports_direct = False

    def __init__(self, http, url: str = "https://dns.google/resolve", timeout: float = 8.0):
        self.http = http
        self.url = url
        self.timeout = timeout
        self.nameservers = [url]

    async def resolve(self, name: str, rdtype: str) -> Answer:
        try:
            r = await self.http.source_get(
                self.url,
                params={"name": name, "type": rdtype},
                headers={"accept": "application/dns-json"},
                timeout=self.timeout,
            )
            if r.status_code != 200:
                return Answer(name, rdtype, ERROR, error=f"DoH HTTP {r.status_code}")
            j = r.json()
        except Exception as e:  # noqa: BLE001 - any transport problem is a failed lookup
            return Answer(name, rdtype, TIMEOUT if "imeout" in type(e).__name__ else ERROR,
                          error=f"{type(e).__name__}: {e}"[:200])
        rcode = _DOH_RCODES.get(j.get("Status", 2), SERVFAIL)
        want = _RDTYPE_NUM.get(rdtype)
        records, cname = [], ""
        for rr in j.get("Answer") or []:
            if rr.get("type") == 5:
                cname = norm_name(rr.get("data", ""))
            elif rr.get("type") == want:
                data = rr.get("data", "")
                if rdtype in ("TXT", "SPF"):
                    data = _decode_txt_quoted(data) if data.startswith('"') else data
                    records.append(data)
                else:
                    records.append(normalize_record(rdtype, data))
        if cname == norm_name(name):
            cname = ""
        return Answer(name, rdtype, rcode, records, cname=cname, ad=bool(j.get("AD")))


class DNS:
    """Caching, concurrency-limited front end over one backend."""

    # Waits before retrying a lookup that timed out or failed (SERVFAIL, transport
    # error). REFUSED and other definite answers are not retried.
    retry_delays: tuple[float, ...] = (0.5, 1.5)

    def __init__(self, backend: DnsBackend, concurrency: int = 64, timeout: float = 5.0):
        self.backend = backend
        self.timeout = timeout
        self._sem = asyncio.Semaphore(concurrency)
        self._cache: dict[tuple[str, str], asyncio.Future] = {}
        self.queries = 0

    @property
    def supports_direct(self) -> bool:
        return self.backend.supports_direct

    @property
    def mode(self) -> str:
        return self.backend.name

    @property
    def nameservers(self) -> list[str]:
        return list(getattr(self.backend, "nameservers", []))

    async def query(self, name: str, rdtype: str, fresh: bool = False) -> Answer:
        """Cached lookup; ``fresh`` asks again and replaces the cached answer."""
        key = (norm_name(name), rdtype.upper())
        fut = None if fresh else self._cache.get(key)
        if fut is None:
            fut = asyncio.ensure_future(self._do(key[0], key[1]))
            self._cache[key] = fut
        ans = await asyncio.shield(fut)
        if ans.failed and self._cache.get(key) is fut:
            del self._cache[key]  # never keep a failure: the next asker tries again
        return ans

    async def _once(self, name: str, rdtype: str) -> Answer:
        async with self._sem:
            self.queries += 1
            return await self.backend.resolve(name, rdtype)

    async def _do(self, name: str, rdtype: str) -> Answer:
        ans = await self._once(name, rdtype)
        for delay in self.retry_delays:
            if ans.rcode not in (TIMEOUT, SERVFAIL, ERROR):
                break
            await asyncio.sleep(delay)
            ans = await self._once(name, rdtype)
        return ans

    # Convenience wrappers -------------------------------------------------

    async def txt(self, name: str) -> Answer:
        return await self.query(name, "TXT")

    async def addresses(self, host: str) -> tuple[list[str], list[Answer]]:
        a, aaaa = await asyncio.gather(self.query(host, "A"), self.query(host, "AAAA"))
        ips = [r for r in a.records if _is_ip(r)] + [r for r in aaaa.records if _is_ip(r)]
        return ips, [a, aaaa]

    async def ptr(self, ip: str) -> Answer:
        import dns.reversename

        return await self.query(dns.reversename.from_address(ip).to_text(), "PTR")

    # Direct (non-recursive) queries to a specific server -------------------

    async def query_server(self, server_ip: str, name: str, rdtype: str, *, recursion: bool = False,
                           tcp: bool = False, timeout: float | None = None, dnssec: bool = False):
        """Send one query straight to ``server_ip``. Returns (dns.message.Message | None, error str)."""
        if not self.supports_direct:
            return None, "direct queries need --dns system"
        import dns.asyncquery
        import dns.flags
        import dns.message
        import dns.query

        # EDNS with a 1232-byte buffer: without it, answers are capped at 512
        # bytes and servers drop optional sections (such as glue) to fit.
        q = dns.message.make_query(name, rdtype, use_edns=0, payload=1232, want_dnssec=dnssec)
        if not recursion:
            q.flags &= ~dns.flags.RD
        t = timeout or self.timeout
        err = ""
        for attempt in range(2):  # one retry: a single lost UDP packet is not an unresponsive server
            try:
                async with self._sem:
                    self.queries += 1
                    if tcp:
                        resp = await dns.asyncquery.tcp(q, server_ip, timeout=t)
                    else:
                        resp = await dns.asyncquery.udp(q, server_ip, timeout=t, ignore_unexpected=True)
                        if resp.flags & dns.flags.TC:
                            resp = await dns.asyncquery.tcp(q, server_ip, timeout=t)
                return resp, ""
            except dns.query.BadResponse:
                # A reply that doesn't match the query. Ask again without
                # matching, at once and after a short pause, to keep a good
                # reply from an erratic server or record what the bad one
                # looked like.
                raw = None
                for pause in (0.0, BAD_REPLY_PAUSE):
                    if pause:
                        await asyncio.sleep(pause)
                    try:
                        async with self._sem:
                            self.queries += 1
                            raw = await _raw_udp(q, server_ip, t)
                    except Exception:  # noqa: BLE001
                        raw = None
                    if raw is not None and q.is_response(raw) and not raw.flags & dns.flags.TC:
                        return raw, ""
                err = ("BadResponse: reply did not match the query"
                       + (f": {reply_mismatch(q, raw)}" if raw is not None and not q.is_response(raw) else ""))
                break
            except Exception as e:  # noqa: BLE001
                name_ = type(e).__name__
                err = "timeout" if "Timeout" in name_ else f"{name_}: {e}"[:160]
                if err != "timeout":
                    break
        if not tcp:
            # UDP failed (lost or dropped large replies, or a malformed UDP
            # answer): one try over TCP before calling the server unresponsive.
            try:
                async with self._sem:
                    self.queries += 1
                    return await dns.asyncquery.tcp(q, server_ip, timeout=t), ""
            except Exception:  # noqa: BLE001 - keep the UDP error, it is the more telling one
                pass
        return None, err


BAD_REPLY_PAUSE = 1.0  # seconds before the last retry of a server whose reply didn't match


async def _raw_udp(q, server_ip: str, timeout: float):
    """Send ``q`` over UDP and return the first reply from ``server_ip``
    without checking that it answers the query."""
    import socket
    import time

    import dns.asyncbackend
    import dns.asyncquery
    import dns.inet

    backend = dns.asyncbackend.get_default_backend()
    af = dns.inet.af_for_address(server_ip)
    dest = dns.inet.low_level_address_tuple((server_ip, 53), af)
    connect = (server_ip, 53) if backend.datagram_connection_required() else None
    expiration = time.time() + timeout
    async with await backend.make_socket(af, socket.SOCK_DGRAM, 0, None, connect) as s:
        await dns.asyncquery.send_udp(s, q.to_wire(), dest, expiration)
        r, _, _ = await dns.asyncquery.receive_udp(s, dest, expiration, True)
    return r


def reply_mismatch(q, r) -> str:
    """Why reply ``r`` does not answer query ``q``, in words."""
    import dns.flags
    import dns.opcode
    import dns.rcode
    import dns.rdatatype

    why = []
    if not r.flags & dns.flags.QR:
        why.append("not marked as a response")
    if r.id != q.id:
        why.append(f"query id {r.id} instead of {q.id}")
    if dns.opcode.from_flags(r.flags) != dns.opcode.from_flags(q.flags):
        why.append("different opcode")
    if not r.question:
        why.append("no question section")
    elif not why:
        why.append("question was " + ", ".join(f"{rr.name.to_text().rstrip('.') or '.'} "
                                              f"{dns.rdatatype.to_text(rr.rdtype)}" for rr in r.question))
    return "; ".join(why) + f"; rcode {dns.rcode.to_text(r.rcode())}"


def _is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def is_public_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return addr.is_global


def reverse_ip(ip: str) -> str:
    """Label form used by DNSBLs: 1.2.3.4 -> 4.3.2.1; IPv6 -> nibbles."""
    addr = ipaddress.ip_address(ip)
    if addr.version == 4:
        return ".".join(reversed(str(addr).split(".")))
    return ".".join(reversed(addr.packed.hex()))  # nibbles; safe for IPv4-mapped forms


# Well-known public recursive resolvers. Several blocklists refuse queries
# that arrive through them, so their use is flagged.
PUBLIC_RESOLVERS = {
    "8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844",
    "1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001",
    "9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9",
    "208.67.222.222", "208.67.220.220", "64.6.64.6", "64.6.65.6",
    "94.140.14.14", "94.140.15.15", "76.76.2.0", "76.76.10.0",
    "185.228.168.9", "185.228.169.9", "8.26.56.26", "8.20.247.20",
}


def uses_public_resolver(dns_: DNS) -> bool:
    if dns_.mode == "doh":
        return True
    return any(ns in PUBLIC_RESOLVERS for ns in dns_.nameservers)
