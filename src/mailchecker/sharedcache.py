"""The shared source cache (sourcecache), used by default.

At start-up the tool asks sourcecache's admin port where its ports are (``/discover``, no token needed).
When it answers, lookups at public sources go through its proxy port and published files through its
web port, trusting its CA certificate; when it does not, everything is asked directly, as before.
Explicit addresses (--source-proxy, --web-proxy, --source-ca or their environment variables) win;
``--no-source-cache`` or ``<TOOL>_SOURCE_CACHE=off`` turns it off; ``<TOOL>_SOURCE_CACHE=<url>``
names another discovery address.

``--fresh``: the run's start time goes with every request through the cache
(``X-Source-Cache-Fresh-After``, also on WHOIS's CONNECT). sourcecache then fetches again any answer it
stored before then, keeps the new one and serves it; repeats later in the run get that copy. For a
target that has just changed (bought or sold, a new registrar), when cached answers may be out of date.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import urllib.request
from pathlib import Path

DEFAULT_DISCOVER = "http://127.0.0.1:8099/discover"
FRESH_HEADER = "X-Source-Cache-Fresh-After"
OFF = ("0", "off", "no", "none", "false")


def discover(url: str = DEFAULT_DISCOVER, timeout: float = 2.0) -> dict | None:
    """sourcecache's ports and CA certificate, or None when it does not answer."""
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:  # noqa: S310 - a local admin address
            data = json.loads(r.read(1_000_000))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or not str(data.get("proxy") or "").startswith("http://"):
        return None
    if "BEGIN CERTIFICATE" not in str(data.get("ca_pem") or ""):
        return None
    return data


def ca_file(pem: str, tool: str) -> str:
    """The CA certificate in a file (requests and httpx want a path), written once per certificate."""
    digest = hashlib.sha256(pem.encode()).hexdigest()[:16]
    path = Path(tempfile.gettempdir()) / f"{tool}-sourcecache-ca-{digest}.pem"
    if not path.is_file():
        tmp = path.with_suffix(f".{os.getpid()}.tmp")
        tmp.write_text(pem, encoding="ascii")
        tmp.replace(path)
    return str(path)


def apply_defaults(settings, tool: str, env_prefix: str, off: bool = False) -> str:
    """Fill the source and web proxy and the CA from sourcecache when none was given. Returns a note
    for the run (where the cache is, or why it is not used), or "" when addresses were given."""
    if settings.source_proxy or settings.web_proxy:
        return ""
    setting = os.environ.get(f"{env_prefix}_SOURCE_CACHE", "").strip()
    if off or setting.lower() in OFF:
        return "source cache: off"
    found = discover(setting or DEFAULT_DISCOVER)
    if found is None:
        return "source cache: none found; asking sources directly"
    settings.source_proxy = found["proxy"]
    settings.web_proxy = found.get("web") or ""
    if not settings.source_ca:
        settings.source_ca = ca_file(found["ca_pem"], tool)
    listener = listener_ip(found.get("dns") or [])
    if listener and hasattr(settings, "resolvers") and not settings.resolvers:
        settings.resolvers = [listener]  # recursive lookups through its DNS listener, which keeps them
    return f"source cache: {found['proxy']} (sourcecache {found.get('version', '?')})"


def listener_ip(listeners: list[str]) -> str:
    """The first DNS listener on port 53 (resolvers take addresses, not ports), or ""."""
    for li in listeners:
        host, _, port = str(li).rpartition(":")
        if port == "53" and host.count(".") == 3:
            return host
    return ""


def fresh_dns_option(after: float):
    """EDNS option 65432: the refresh time in Unix milliseconds, for questions to sourcecache's listener."""
    import struct

    import dns.edns

    return dns.edns.GenericOption(65432, struct.pack("!Q", int(after * 1000)))


def fresh_headers(after: float | None) -> dict[str, str]:
    return {FRESH_HEADER: f"{after:.3f}"} if after else {}


def env_fresh(env_prefix: str) -> bool:
    return os.environ.get(f"{env_prefix}_FRESH", "").strip().lower() in ("1", "yes", "true", "on")
