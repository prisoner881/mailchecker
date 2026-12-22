"""Port-43 WHOIS: the fallback for registration data when a registry offers
no RDAP service (common among country-code TLDs).

The registry's WHOIS server is found through IANA's WHOIS (cached per run).
When the registry's answer has no expiry date but names a registrar WHOIS
server, that server is asked too. Queries to one server are serialized and
spaced, since WHOIS servers rate-limit aggressively.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import re

IANA_WHOIS = "whois.iana.org"
SPACING = 1.0  # seconds between queries to one server
MAX_BYTES = 200_000

_EXPIRY = re.compile(
    r"^\s*(?:Registry Expiry Date|Registrar Registration Expiration Date|Expiration Date|Expiry Date|"
    r"Expiry date|Expires On|Expires on|Expires|expires|Expiration Time|paid-till|Valid Until|"
    r"validity|Renewal Date|renewal date|Record expires on|Domain Expiration Date|Domain expires)\s*\.*:\s*(.+?)\s*$",
    re.IGNORECASE | re.MULTILINE)
_STATUS = re.compile(r"^\s*(?:Domain Status|Status|state)\s*:\s*(.+?)\s*$", re.IGNORECASE | re.MULTILINE)
_REFER = re.compile(r"^\s*(?:refer|whois)\s*:\s*(\S+)", re.IGNORECASE | re.MULTILINE)
_REGISTRAR = re.compile(r"^\s*Registrar WHOIS Server\s*:\s*(\S+)", re.IGNORECASE | re.MULTILINE)
_NOT_FOUND = re.compile(r"no match|not found|no data found|no entries found|status:\s*(free|available)|"
                        r"domain not registered|is available for", re.IGNORECASE)

_DATE_FORMATS = (
    "%Y-%m-%d", "%Y.%m.%d", "%Y/%m/%d", "%d-%b-%Y", "%d.%m.%Y", "%d/%m/%Y", "%Y%m%d", "%d %b %Y",
    "%b %d %Y", "%d-%B-%Y", "%Y-%m-%d %H:%M:%S", "%Y.%m.%d %H:%M:%S", "%d.%m.%Y %H:%M:%S",
    "%a %b %d %H:%M:%S %Y",
)
_STATUS_MAP = {
    "clienthold": "client hold",
    "serverhold": "server hold",
    "redemptionperiod": "redemption period",
    "pendingdelete": "pending delete",
    "clienttransferprohibited": "client transfer prohibited",
    "servertransferprohibited": "server transfer prohibited",
}


def parse_date(text: str) -> dt.datetime | None:
    t = text.strip()
    t = re.sub(r"\s*\(.*\)$", "", t)  # trailing "(YYYY-MM-DD)" notes
    t = re.sub(r"\s+(UTC|GMT|Z)$", "", t, flags=re.IGNORECASE)
    try:
        d = dt.datetime.fromisoformat(t.replace("Z", "+00:00"))
        return d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)
    except ValueError:
        pass
    if re.search(r"\d:\d\d", t):  # only a time can carry fractions or a UTC offset
        t = re.sub(r"(\.\d+)?([+-]\d{2}:?\d{2})?$", "", t).strip()
        t = t.replace("T", " ")
    for fmt in _DATE_FORMATS:
        try:
            return dt.datetime.strptime(t, fmt).replace(tzinfo=dt.timezone.utc)
        except ValueError:
            continue
    return None


def parse(text: str) -> dict:
    """Expiry, statuses and 'not found' from a WHOIS answer."""
    out: dict = {"expires": None, "statuses": [], "not_found": False}
    for m in _EXPIRY.finditer(text):
        d = parse_date(m.group(1))
        if d:
            out["expires"] = d
            break
    for m in _STATUS.finditer(text):
        token = m.group(1).split()[0].lower().rstrip(",") if m.group(1).split() else ""
        status = _STATUS_MAP.get(token.replace(" ", ""), token)
        if status and status not in out["statuses"]:
            out["statuses"].append(status)
    if out["expires"] is None and _NOT_FOUND.search(text[:2000]):
        out["not_found"] = True
    return out


class Whois:
    """Per-run WHOIS client with server discovery and per-server pacing."""

    def __init__(self, port: int = 43, timeout: float = 10.0, proxy: str = "", fresh_after: float | None = None):
        self.port = port
        self.proxy = proxy  # the source cache: CONNECT <server>:43 through it
        self.fresh_after = fresh_after  # --fresh: the source cache asks again what it stored before this
        self.timeout = timeout
        self._servers: dict[str, str | None] = {}
        self._locks: dict[str, asyncio.Lock] = {}

    async def query(self, server: str, q: str) -> str | None:
        lock = self._locks.setdefault(server, asyncio.Lock())
        async with lock:
            writer = None
            try:
                reader, writer = await asyncio.wait_for(self._open(server), self.timeout)
                writer.write(f"{q}\r\n".encode())
                await writer.drain()
                chunks, size = [], 0
                while size < MAX_BYTES:
                    chunk = await asyncio.wait_for(reader.read(65536), self.timeout)
                    if not chunk:
                        break
                    chunks.append(chunk)
                    size += len(chunk)
                return b"".join(chunks).decode("utf-8", "replace") or None
            except Exception:  # noqa: BLE001 - blocked port, refused, timeout
                return None
            finally:
                if writer is not None:
                    writer.close()
                await asyncio.sleep(SPACING)

    async def _open(self, server: str):
        if not self.proxy or self.port != 43:
            return await asyncio.open_connection(server, self.port)
        from urllib.parse import urlsplit

        p = urlsplit(self.proxy)
        reader, writer = await asyncio.open_connection(p.hostname, p.port)
        try:
            from .sharedcache import fresh_headers

            extra = "".join(f"{k}: {v}\r\n" for k, v in fresh_headers(self.fresh_after).items())
            writer.write(f"CONNECT {server}:43 HTTP/1.1\r\nHost: {server}:43\r\n{extra}\r\n".encode())
            await writer.drain()
            head = await reader.readuntil(b"\r\n\r\n")
            if head.split(None, 2)[1:2] != [b"200"]:
                raise ConnectionError(f"the source cache refused {server}:43")
        except BaseException:
            writer.close()
            raise
        return reader, writer

    async def registry_server(self, tld: str) -> str | None:
        if tld not in self._servers:
            text = await self.query(IANA_WHOIS, tld)
            m = _REFER.search(text or "")
            self._servers[tld] = m.group(1).lower().rstrip(".") if m else None
        return self._servers[tld]

    async def lookup(self, domain: str) -> dict | None:
        """Parsed registration data, or None when WHOIS could not be reached."""
        server = await self.registry_server(domain.rsplit(".", 1)[-1].lower())
        if not server:
            return None
        text = await self.query(server, domain)
        if not text:
            return None
        info = parse(text)
        info["server"] = server
        if info["expires"] is None and not info["not_found"]:
            m = _REGISTRAR.search(text)
            reg = m.group(1).lower().rstrip(".").split("://", 1)[-1].split("/", 1)[0] if m else ""
            if reg and reg != server:
                more = await self.query(reg, domain)
                if more:
                    extra = parse(more)
                    info["expires"] = extra["expires"]
                    info["statuses"] += [s for s in extra["statuses"] if s not in info["statuses"]]
                    info["server"] = reg
        return info
