"""Shared HTTPS client."""

from __future__ import annotations

import ssl

import httpx

from . import USER_AGENT


def system_ssl_context() -> ssl.SSLContext:
    """The operating system's trust store (honours SSL_CERT_FILE / SSL_CERT_DIR)."""
    return ssl.create_default_context()


class Http:
    def __init__(self, timeout: float = 10.0):
        self.client = httpx.AsyncClient(
            headers={"User-Agent": USER_AGENT},
            timeout=timeout,
            follow_redirects=False,
            verify=system_ssl_context(),
        )

    async def close(self) -> None:
        await self.client.aclose()


def peer_certificate(response: httpx.Response) -> dict | None:
    """The validated server certificate of a response, as ssl.getpeercert() returns it."""
    try:
        stream = response.extensions.get("network_stream")
        sslobj = stream.get_extra_info("ssl_object") if stream is not None else None
        return sslobj.getpeercert() if sslobj is not None else None
    except Exception:  # noqa: BLE001
        return None


TRANSIENT = (httpx.TimeoutException, httpx.ProxyError, httpx.RemoteProtocolError, httpx.ReadError)


async def get_with_retry(http: "Http", url: str, **kw) -> httpx.Response:
    """GET, retried once after a timeout or a dropped connection. Raises the
    last error; callers treat TRANSIENT errors as "could not check", not as
    a fault of the remote site."""
    import asyncio

    try:
        return await http.client.get(url, **kw)
    except TRANSIENT:
        await asyncio.sleep(1.0)
        return await http.client.get(url, **kw)
