"""The optional source cache: public sources go through it, the domain's own servers never do."""
import asyncio

import httpx
import pytest

from mailchecker.config import Settings
from mailchecker.http import Http, source_cache_problem
from mailchecker.whois import Whois


def wired(through_cache):
    http = Http(source_proxy="http://127.0.0.1:3128")
    seen = []

    def client(name, answer):
        def handle(request):
            seen.append((name, request.url.host))
            return answer(request)
        return httpx.AsyncClient(transport=httpx.MockTransport(handle))

    http.source, http.client = client("cache", through_cache), client("direct", lambda r: httpx.Response(200, text="d"))
    return http, seen


def test_sources_go_through_the_cache_and_the_domains_servers_never():
    async def t():
        http, seen = wired(lambda r: httpx.Response(200, text="c"))
        assert (await http.source_get("https://rdap.org/domain/example.com")).text == "c"
        assert (await http.client.get("https://mta-sts.example.com/.well-known/mta-sts.txt")).text == "d"
        assert seen == [("cache", "rdap.org"), ("direct", "mta-sts.example.com")]
    asyncio.run(t())


def test_a_host_the_cache_refuses_is_asked_directly_from_then_on():
    def refuse(r):
        raise httpx.ProxyError("403 Forbidden")

    async def t():
        http, seen = wired(refuse)
        for _ in range(2):
            assert (await http.source_get("https://rdap.keyed.example/x")).text == "d"
        assert seen == [("cache", "rdap.keyed.example"), ("direct", "rdap.keyed.example"), ("direct", "rdap.keyed.example")]
    asyncio.run(t())


def test_a_cache_that_is_down_is_a_failure_not_a_way_around_it():
    def down(r):
        raise httpx.ConnectError("refused")

    async def t():
        http, seen = wired(down)
        with pytest.raises(httpx.ConnectError):
            await http.source_get("https://rdap.org/domain/example.com")
        assert seen == [("cache", "rdap.org")]
    asyncio.run(t())


def test_without_the_setting_nothing_changes():
    assert Http().source is None
    assert (Settings().source_proxy, Settings().source_ca) == ("", "")


class Writer:
    def __init__(self):
        self.sent, self.closed = b"", False

    def write(self, data):
        self.sent += data

    async def drain(self):
        pass

    def close(self):
        self.closed = True


@pytest.mark.parametrize("status, works", [(b"200 Connection Established", True), (b"403 Forbidden", False)])
def test_whois_goes_through_the_cache(monkeypatch, status, works):
    asked, writer = [], Writer()

    async def connect(host, port):
        asked.append((host, port))
        reader = asyncio.StreamReader()
        reader.feed_data(b"HTTP/1.1 " + status + b"\r\n\r\nDomain Name: EXAMPLE.COM\r\n")
        reader.feed_eof()
        return reader, writer

    monkeypatch.setattr(asyncio, "open_connection", connect)
    monkeypatch.setattr("mailchecker.whois.SPACING", 0)
    text = asyncio.run(Whois(proxy="http://127.0.0.1:3128").query("whois.registry.example", "example.com"))
    assert asked == [("127.0.0.1", 3128)] and writer.sent.startswith(b"CONNECT whois.registry.example:43 ")
    assert text == ("Domain Name: EXAMPLE.COM\r\n" if works else None)


def test_problems_are_found_before_a_run(tmp_path, monkeypatch):
    import socket

    def refused(*a, **k):
        raise ConnectionRefusedError

    monkeypatch.setattr(socket, "create_connection", refused)
    assert "not an address" in source_cache_problem("127.0.0.1:3128")
    assert "no such file" in source_cache_problem("http://127.0.0.1:3128", str(tmp_path / "none.pem"))
    assert "does not answer" in source_cache_problem("http://127.0.0.1:3128")


def test_bimi_files_go_through_the_web_port_and_mta_sts_never():
    async def t():
        http = Http(source_proxy="http://127.0.0.1:3128", web_proxy="http://127.0.0.1:3129")
        seen = []

        def web(request):
            seen.append(("web", request.url.host, request.url.path))
            if request.url.host == "dead.example":
                return httpx.Response(502, text="no connection", headers={"X-Source-Cache": "ERROR"})
            if request.url.path == "/old.svg":
                return httpx.Response(301, headers={"Location": "https://cdn.example/logo.svg"})
            return httpx.Response(200, text="<svg/>")

        def direct(request):
            seen.append(("direct", request.url.host, request.url.path))
            return httpx.Response(200, text="version: STSv1")

        http.web = httpx.AsyncClient(transport=httpx.MockTransport(web))
        http.client = httpx.AsyncClient(transport=httpx.MockTransport(direct))
        from mailchecker.http import get_with_retry

        r = await get_with_retry(http, "https://brand.example/old.svg", web=True, follow_redirects=True)
        assert r.text == "<svg/>"  # each hop through the web port
        with pytest.raises(httpx.ConnectError):  # the cache's error: no answer, not the site's 502
            await http.web_get("https://dead.example/logo.svg")
        await get_with_retry(http, "https://mta-sts.example.com/.well-known/mta-sts.txt")
        assert seen == [("web", "brand.example", "/old.svg"), ("web", "cdn.example", "/logo.svg"),
                        ("web", "dead.example", "/logo.svg"),
                        ("direct", "mta-sts.example.com", "/.well-known/mta-sts.txt")]
    asyncio.run(t())
