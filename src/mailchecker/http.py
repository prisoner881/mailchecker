"""Shared HTTPS client."""

from __future__ import annotations

import ssl

import httpx

from . import USER_AGENT


def system_ssl_context() -> ssl.SSLContext:
    """The operating system's trust store (honours SSL_CERT_FILE / SSL_CERT_DIR)."""
    return ssl.create_default_context()


def _not_a_source(url: str, exc: Exception) -> bool:
    """The source cache refused the host: a 403 to the CONNECT (https), a closed connection (http).
    A cache that is down raises ConnectError instead, and that stays a failure."""
    if isinstance(exc, httpx.ProxyError):
        return str(exc).startswith("403")
    return isinstance(exc, httpx.RemoteProtocolError) and url.lower().startswith("http://")


class Http:
    """``client`` talks to the domain's own servers, always directly. ``source_get``/``source_post`` are
    for public sources (RDAP, Certificate Transparency, DNS over HTTPS): through the shared source
    cache (sourcecache) when one is set, else the same direct client."""

    def __init__(self, timeout: float = 10.0, source_proxy: str = "", source_ca: str = "", web_proxy: str = "",
                 fresh_after: float | None = None):
        from .sharedcache import fresh_headers

        cache_headers = {"User-Agent": USER_AGENT, **fresh_headers(fresh_after)}  # --fresh: refetch, once
        self.client = httpx.AsyncClient(
            headers={"User-Agent": USER_AGENT},
            timeout=timeout,
            follow_redirects=False,
            verify=system_ssl_context(),
        )
        self.source: httpx.AsyncClient | None = None
        if source_proxy:
            ctx = system_ssl_context()
            if source_ca:
                ctx.load_verify_locations(cafile=source_ca)
            self.source = httpx.AsyncClient(headers=cache_headers, timeout=timeout,
                                            follow_redirects=False, verify=ctx, proxy=source_proxy,
                                            trust_env=False)
        # Optional: files the domain publishes whose content is all that is checked (BIMI logos and mark
        # certificates) through the shared cache's web port, which keeps them. The MTA-STS policy stays
        # direct: its check reads the host's live TLS certificate.
        self.web: httpx.AsyncClient | None = None
        if web_proxy:
            ctx = system_ssl_context()
            if source_ca:
                ctx.load_verify_locations(cafile=source_ca)
            self.web = httpx.AsyncClient(headers=cache_headers, timeout=max(timeout, 45.0),
                                         follow_redirects=False, verify=ctx, proxy=web_proxy, trust_env=False)
        self.direct_hosts: set[str] = set()  # hosts the source cache does not serve

    async def source_request(self, method: str, url: str, **kw) -> httpx.Response:
        host = httpx.URL(url).host
        if self.source is not None and host not in self.direct_hosts:
            try:
                return await self.source.request(method, url, **kw)
            except (httpx.ProxyError, httpx.RemoteProtocolError) as exc:
                if not _not_a_source(url, exc):
                    raise
                self.direct_hosts.add(host)
        return await self.client.request(method, url, **kw)

    async def source_get(self, url: str, **kw) -> httpx.Response:
        return await self.source_request("GET", url, **kw)

    async def source_post(self, url: str, **kw) -> httpx.Response:
        return await self.source_request("POST", url, **kw)

    async def web_get(self, url: str, **kw) -> httpx.Response:
        """GET a file the domain publishes: through the web port when set, else directly. The cache's
        error for a site it could not reach is raised as a connection error, not taken for the site's."""
        if self.web is None:
            return await self.client.get(url, **kw)
        if kw.get("follow_redirects"):  # each hop through the web port, as the cache keeps them
            kw.pop("follow_redirects")
            for _ in range(10):
                r = await self._web_once(url, **kw)
                if r.status_code not in (301, 302, 303, 307, 308) or "location" not in r.headers:
                    return r
                url = str(r.url.join(r.headers["location"]))
            return r
        return await self._web_once(url, **kw)

    async def _web_once(self, url: str, **kw) -> httpx.Response:
        r = await self.web.get(url, **kw)
        if r.headers.get("x-source-cache", "").startswith("ERROR"):
            raise httpx.ConnectError(f"via the source cache: {r.text.strip()[:200]}")
        return r

    async def close(self) -> None:
        await self.client.aclose()
        if self.source is not None:
            await self.source.aclose()
        if self.web is not None:
            await self.web.aclose()


def source_cache_problem(proxy: str, ca: str = "") -> str:
    """Why the source cache cannot be used, or "". Checked before a run: otherwise every source lookup
    of the run would fail and the findings would rest on missing data."""
    import os
    import socket
    from urllib.parse import urlsplit

    parts = urlsplit(proxy)
    if parts.scheme != "http" or not parts.hostname or not parts.port:
        return f"--source-proxy: not an address like http://127.0.0.1:3128: {proxy}"
    if ca and not os.path.isfile(ca):
        return f"--source-ca: no such file: {ca}"
    try:
        socket.create_connection((parts.hostname, parts.port), 5).close()
    except OSError as exc:
        return f"the source cache at {proxy} does not answer ({type(exc).__name__})"
    return ""


def peer_certificate(response: httpx.Response) -> dict | None:
    """The validated server certificate of a response, as ssl.getpeercert() returns it."""
    try:
        stream = response.extensions.get("network_stream")
        sslobj = stream.get_extra_info("ssl_object") if stream is not None else None
        return sslobj.getpeercert() if sslobj is not None else None
    except Exception:  # noqa: BLE001
        return None


TRANSIENT = (httpx.TimeoutException, httpx.ProxyError, httpx.RemoteProtocolError, httpx.ReadError)


async def get_with_retry(http: "Http", url: str, web: bool = False, **kw) -> httpx.Response:
    """GET, retried once after a timeout or a dropped connection. Raises the
    last error; callers treat TRANSIENT errors as "could not check", not as
    a fault of the remote site. ``web``: through the shared cache's web port when one is set."""
    import asyncio

    get = http.web_get if web else http.client.get
    try:
        return await get(url, **kw)
    except TRANSIENT:
        await asyncio.sleep(1.0)
        return await get(url, **kw)
