"""The shared source cache by default (found through sourcecache's /discover), and --fresh."""
import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from mailchecker import sharedcache
from mailchecker.config import Settings
from mailchecker.http import Http
from mailchecker.whois import Whois

PEM = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"


@pytest.fixture
def admin():
    """A stand-in for sourcecache's admin port."""
    answer = {"version": "0.17.0", "proxy": "http://127.0.0.1:3128", "web": "http://127.0.0.1:3129",
              "dns": ["127.0.0.2:53"], "ca_pem": PEM}

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            body = json.dumps(answer).encode() if self.path == "/discover" else b"no"
            self.send_response(200 if self.path == "/discover" else 404)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}/discover"
    srv.shutdown()


def test_the_source_cache_is_used_by_default_when_it_runs(admin, monkeypatch):
    monkeypatch.setenv("MAILCHECKER_SOURCE_CACHE", admin)
    s = Settings()
    note = sharedcache.apply_defaults(s, "mailchecker", "MAILCHECKER")
    assert (s.source_proxy, s.web_proxy) == ("http://127.0.0.1:3128", "http://127.0.0.1:3129")
    assert open(s.source_ca).read() == PEM and "sourcecache 0.17.0" in note


def test_without_a_running_source_cache_sources_are_asked_directly(monkeypatch):
    monkeypatch.setenv("MAILCHECKER_SOURCE_CACHE", "http://127.0.0.1:9/discover")
    s = Settings()
    assert "none found" in sharedcache.apply_defaults(s, "mailchecker", "MAILCHECKER")
    assert (s.source_proxy, s.web_proxy, s.source_ca) == ("", "", "")


def test_the_source_cache_can_be_turned_off_and_given_addresses_win(admin, monkeypatch):
    monkeypatch.setenv("MAILCHECKER_SOURCE_CACHE", admin)
    s = Settings()
    assert sharedcache.apply_defaults(s, "mailchecker", "MAILCHECKER", off=True) == "source cache: off" and not s.source_proxy
    monkeypatch.setenv("MAILCHECKER_SOURCE_CACHE", "off")
    assert sharedcache.apply_defaults(s, "mailchecker", "MAILCHECKER") == "source cache: off" and not s.source_proxy
    s.source_proxy = "http://127.0.0.1:4000"
    monkeypatch.setenv("MAILCHECKER_SOURCE_CACHE", admin)
    assert sharedcache.apply_defaults(s, "mailchecker", "MAILCHECKER") == "" and s.source_proxy == "http://127.0.0.1:4000"


def test_fresh_goes_with_every_request_through_the_cache_and_never_to_the_domains_servers():
    http = Http(source_proxy="http://127.0.0.1:3128", web_proxy="http://127.0.0.1:3129", fresh_after=1766422800.5)
    assert http.source.headers[sharedcache.FRESH_HEADER] == "1766422800.500"
    assert http.web.headers[sharedcache.FRESH_HEADER] == "1766422800.500"
    assert sharedcache.FRESH_HEADER not in http.client.headers
    assert sharedcache.FRESH_HEADER not in Http(source_proxy="http://127.0.0.1:3128").source.headers


def test_fresh_goes_on_whois_through_the_cache(monkeypatch):
    sent = []

    class W:
        def write(self, d):
            sent.append(d)

        async def drain(self):
            pass

        def close(self):
            pass

    async def connect(host, port):
        r = asyncio.StreamReader()
        r.feed_data(b"HTTP/1.1 200 Connection Established\r\n\r\nDomain Name: X\r\n")
        r.feed_eof()
        return r, W()

    monkeypatch.setattr(asyncio, "open_connection", connect)
    monkeypatch.setattr("mailchecker.whois.SPACING", 0)
    asyncio.run(Whois(proxy="http://127.0.0.1:3128", fresh_after=1766422800.0).query("whois.x.example", "x.example"))
    assert sent[0].startswith(b"CONNECT whois.x.example:43 HTTP/1.1\r\n")
    assert b"\r\nX-Source-Cache-Fresh-After: 1766422800.000\r\n\r\n" in sent[0]


def test_fresh_without_a_source_cache_is_refused_before_the_run(capsys):
    from mailchecker.cli import main
    assert main(["--fresh", "example.com"]) == 2
    assert "--fresh needs the source cache" in capsys.readouterr().err


def test_recursive_lookups_go_to_the_caches_dns_listener_unless_resolvers_are_given(admin, monkeypatch):
    monkeypatch.setenv("MAILCHECKER_SOURCE_CACHE", admin)
    s = Settings()
    sharedcache.apply_defaults(s, "mailchecker", "MAILCHECKER")
    assert s.resolvers == ["127.0.0.2"]
    s = Settings()
    s.resolvers = ["192.0.2.53"]
    sharedcache.apply_defaults(s, "mailchecker", "MAILCHECKER")
    assert s.resolvers == ["192.0.2.53"]
    assert sharedcache.listener_ip(["127.0.0.1:5353"]) == ""


def test_fresh_goes_on_dns_questions():
    from mailchecker.dns import SystemBackend
    r = SystemBackend(["127.0.0.2"], fresh_after=1766422800.25).resolver
    opt = [o for o in r.ednsoptions if o.otype == 65432]
    assert opt and opt[0].data == (1766422800250).to_bytes(8, "big")
    assert not [o for o in SystemBackend(["127.0.0.2"]).resolver.ednsoptions or [] if o.otype == 65432]
