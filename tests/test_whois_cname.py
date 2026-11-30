import asyncio
import datetime as dt

from helpers import make_ctx, run, status_of

from mailchecker import whois
from mailchecker.checks import cname, domain, nameservers
from mailchecker.whois import Whois, parse, parse_date


def test_parse_common_formats():
    assert parse_date("2027-01-31T04:00:00Z").date() == dt.date(2027, 1, 31)
    assert parse_date("31-Jan-2027").date() == dt.date(2027, 1, 31)
    assert parse_date("2027.03.01").date() == dt.date(2027, 3, 1)
    assert parse_date("31.1.2027").date() == dt.date(2027, 1, 31)
    assert parse_date("2027-03-01 00:00:00 (UTC)") is not None
    info = parse("Domain Name: EXAMPLE.TEST\nRegistry Expiry Date: 2027-05-01T00:00:00Z\n"
                 "Domain Status: clientHold https://icann.org/epp#clientHold\n")
    assert info["expires"].year == 2027 and "client hold" in info["statuses"]
    assert parse("No match for domain \"NOPE.TEST\".")["not_found"] is True
    assert parse("paid-till:     2027-02-02T21:00:00Z\nstate: REGISTERED, DELEGATED")["expires"].month == 2


def test_lookup_follows_iana_referral(monkeypatch):
    monkeypatch.setattr(whois, "IANA_WHOIS", "127.0.0.1")
    monkeypatch.setattr(whois, "SPACING", 0)

    async def handle(reader, writer):
        q = (await reader.readline()).decode().strip()
        if q == "test":
            writer.write(b"refer:        127.0.0.1\n")
        else:
            writer.write(b"Domain: example.test\nExpiry date:  01-Jan-2020\nStatus: ok\n")
        await writer.drain()
        writer.close()

    async def go():
        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        async with server:
            ctx = make_ctx({}, domain="example.test", rdap=False, whois=True, whois_port=port)
            await domain.registration(ctx)
            return ctx.check("domain")

    c = asyncio.run(go())
    assert status_of(c, "expired") == "FAIL"
    assert c.data["registration_source"].startswith("whois")


def test_whois_unreachable_is_info():
    async def go():
        ctx = make_ctx({}, domain="example.test", rdap=False, whois=True, whois_port=1)
        ctx.run.whois = Whois(port=1, timeout=1)
        whois.SPACING, old = 0, whois.SPACING
        try:
            await domain.registration(ctx)
        finally:
            whois.SPACING = old
        return ctx.check("domain")

    assert status_of(asyncio.run(go()), "rdap_unavailable") == "INFO"


def test_cname_apex_alias_and_delegations():
    ctx = make_ctx({"target.test": {"TXT": ["x"]}, "ns1.real.test": {"A": ["8.8.8.8"]}},
                   cnames={"example.com": "target.test", "_dmarc.example.com": "dmarc.provider.test",
                           "ns1.example.com": "ns1.real.test"})
    ctx.check("nameservers").data["hosts"] = ["ns1.example.com"]
    c = run(cname.run(ctx))
    assert status_of(c, "apex_cname") == "FAIL"
    assert status_of(c, "alias") == "INFO"
    assert status_of(c, "ns_alias") == "WARN"
    assert c.confidence == "medium"  # no authoritative view in tests


def test_subdomain_alias_warns():
    ctx = make_ctx({"target.test": {"TXT": ["x"]}}, domain="mail.example.com",
                   cnames={"mail.example.com": "target.test"})
    assert status_of(run(cname.run(ctx)), "domain_alias") == "WARN"


def test_hidden_primary_noted_without_direct_queries():
    zone = {"example.com": {"SOA": ["hidden.example.net hostmaster.example.com 2026010101 7200 900 1209600 3600"],
                            "NS": ["ns1.example.com", "ns2.example.com"]},
            "ns1.example.com": {"A": ["8.8.8.8"]}, "ns2.example.com": {"A": ["9.9.9.9"]},
            "hidden.example.net": {"A": ["1.1.1.1"]}}
    c = run(nameservers.run(make_ctx(zone)))
    assert status_of(c, "primary_not_in_ns") == "INFO"
    assert status_of(c, "soa_internal_name") is None


def test_internal_soa_primary_name():
    base = {"NS": ["ns1.example.com"]}
    for mname, why in (("dc01.corp.local", ".local"), ("gone.example.net", "does not exist"),
                       ("priv.example.net", "private addresses")):
        zone = {"example.com": dict(base, SOA=[f"{mname} h.example.com 2026010101 7200 900 1209600 3600"]),
                "ns1.example.com": {"A": ["8.8.8.8"]}, "priv.example.net": {"A": ["10.1.2.3"]}}
        c = run(nameservers.run(make_ctx(zone)))
        f = next(x for x in c.findings if x.id == "nameservers.soa_internal_name")
        assert f.status.value == "INFO" and why in f.message and mname in f.message
        assert status_of(c, "primary_not_in_ns") is None  # not double-reported


def test_nameservers_that_drop_queries_for_missing_names():
    class Dropper(type(make_ctx({}).dns.backend)):
        async def resolve(self, name, rdtype):
            from mailchecker.dns import TIMEOUT, Answer

            ans = await super().resolve(name, rdtype)
            return Answer(name, rdtype, TIMEOUT) if ans.nxdomain else ans

    zone = {"example.com": {"SOA": ["ns1.example.com h.example.com 2026010101 7200 900 1209600 3600"],
                            "NS": ["ns1.example.com"]}, "ns1.example.com": {"A": ["8.8.8.8"]}}
    ctx = make_ctx(zone)
    ctx.dns.backend = Dropper(zone)
    c = run(nameservers.run(ctx))
    assert status_of(c, "nonexistent_unanswered") == "WARN"
    c = run(nameservers.run(make_ctx(zone)))
    assert status_of(c, "nonexistent_unanswered") is None


def test_rdap_is_retried_and_a_failure_is_an_error(monkeypatch):
    import httpx
    import respx

    import mailchecker.rdap as rdap_mod

    async def no_sleep(*a, **k):
        return None

    monkeypatch.setattr("asyncio.sleep", no_sleep)
    with respx.mock:
        route = respx.get("https://rdap.org/domain/example.com").mock(
            side_effect=[httpx.ReadTimeout("slow"), httpx.Response(200, json={"events": [
                {"eventAction": "expiration", "eventDate": "2030-01-01T00:00:00Z"}], "status": []})])
        ctx = make_ctx({}, rdap=True, whois=False)
        asyncio.run(domain.registration(ctx))
        assert route.call_count == 2 and status_of(ctx.check("domain"), "expiry") == "PASS"
    with respx.mock:
        respx.get("https://rdap.org/domain/example.com").mock(side_effect=httpx.ReadTimeout("slow"))
        ctx = make_ctx({}, rdap=True, whois=False)
        asyncio.run(domain.registration(ctx))
        assert status_of(ctx.check("domain"), "registration_lookup") == "ERROR"
    with respx.mock:
        respx.get("https://rdap.org/domain/example.com").mock(return_value=httpx.Response(404))
        ctx = make_ctx({}, rdap=True, whois=False)
        asyncio.run(domain.registration(ctx))
        assert status_of(ctx.check("domain"), "rdap_unavailable") == "INFO"
    assert rdap_mod.RDAP_BASE


def test_educause_expiry_format():
    text = ("Domain Name: EXAMPLE.EDU\n\nRegistrant:\n\tExample University\n\n"
            "Domain record activated:    01-Jan-1990\nDomain record last updated: 15-Jul-2026\n"
            "Domain expires:             31-Jul-2027\n")
    assert parse(text)["expires"].date() == dt.date(2027, 7, 31)


def test_dns_provider_grouping():
    from mailchecker.checks.nameservers import dns_provider

    assert dns_provider("ns-1328.awsdns-38.org") == dns_provider("ns-1652.awsdns-14.co.uk") == "awsdns"
    assert dns_provider("dns1.p06.nsone.net") == "nsone"
    assert dns_provider("a1-190.akam.net") == "akam"
    assert dns_provider("pdns77.ultradns.biz") == dns_provider("pdns77.ultradns.com") == "ultradns"


def test_serials_compared_within_each_provider_only():
    from mailchecker.checks.nameservers import serial_findings
    from mailchecker.models import new_check

    multi = [{"host": "dns1.p06.nsone.net", "serial": 1652977987}, {"host": "dns2.p06.nsone.net", "serial": 1652977987},
             {"host": "ns-244.awsdns-30.com", "serial": 1}, {"host": "ns-1652.awsdns-14.co.uk", "serial": 1}]
    c = new_check("nameservers")
    serial_findings(c, multi)
    assert status_of(c, "serials_per_provider") == "INFO" and status_of(c, "serial_mismatch") is None
    single = [{"host": "ns0.dnsmadeeasy.com", "serial": 2009083491}, {"host": "ns1.dnsmadeeasy.com", "serial": 2009083492}]
    c = new_check("nameservers")
    serial_findings(c, single)
    assert status_of(c, "serial_mismatch") == "WARN" and "dnsmadeeasy" in c.findings[0].message


def test_zone_transfer_needs_more_than_a_lone_soa():
    import dns.message
    import dns.rrset

    from mailchecker.checks.nameservers import _axfr
    from mailchecker.models import new_check

    def response(with_records):
        q = dns.message.make_query("example.com", "AXFR")
        r = dns.message.make_response(q)
        r.answer.append(dns.rrset.from_text("example.com.", 300, "IN", "SOA",
                                            "ns1.example.com. h.example.com. 1 7200 900 1209600 3600"))
        if with_records:
            r.answer.append(dns.rrset.from_text("www.example.com.", 300, "IN", "A", "192.0.2.1"))
        return r

    for with_records, expected in ((False, None), (True, "FAIL")):
        ctx = make_ctx({})

        async def fake(ip, name, rdtype, **kw):
            return response(with_records), ""

        ctx.dns.query_server = fake
        c = new_check("nameservers")
        asyncio.run(_axfr(ctx, c, "example.com", "ns1.example.com", "192.0.2.53"))
        assert status_of(c, "zone_transfer") == expected


def _parent_response(glue):
    import dns.message
    import dns.rrset

    q = dns.message.make_query("example.com", "NS")
    r = dns.message.make_response(q)
    r.authority.append(dns.rrset.from_text("example.com.", 300, "IN", "NS", "ns1.example.com."))
    for addr in glue:
        r.additional.append(dns.rrset.from_text("ns1.example.com.", 300, "IN", "AAAA" if ":" in addr else "A", addr))
    return r


def test_glue_extra_address_is_warn_and_no_overlap_is_fail():
    from mailchecker.checks.nameservers import _delegation
    from mailchecker.models import new_check

    zone = {"com": {"NS": ["a.gtld.test"]}, "a.gtld.test": {"A": ["192.0.2.1"]}}
    for glue, fid, status in ((["192.0.2.10", "2001:db8::1"], "extra_glue", "WARN"),
                              (["192.0.2.99"], "bad_glue", "FAIL")):
        ctx = make_ctx(zone)

        async def fake(ip, name, rdtype, **kw):
            return _parent_response(glue), ""

        ctx.dns.query_server = fake
        c = new_check("nameservers")
        asyncio.run(_delegation(ctx, c, "example.com", ["ns1.example.com"], {"ns1.example.com": ["192.0.2.10"]}))
        assert status_of(c, fid) == status, (glue, [f.id for f in c.findings])


def test_unreachable_nameservers_message_depends_on_root_probe():
    import dns.message

    from mailchecker.checks import nameservers as ns_mod

    zone = {"example.com": {"SOA": ["ns1.example.com h.example.com 2026010101 7200 900 1209600 3600"],
                            "NS": ["ns1.example.com"]}, "ns1.example.com": {"A": ["192.0.2.53"]}}
    for root_answers, expect in ((True, "None of example.com's nameservers"), (False, "appears blocked")):
        ctx = make_ctx(zone)
        ctx.dns.backend.supports_direct = True

        async def fake(ip, name, rdtype, **kw):
            if ip == ns_mod.ROOT_SERVER and root_answers:
                return dns.message.make_response(dns.message.make_query(".", "SOA")), ""
            return None, "timeout"

        ctx.dns.query_server = fake
        c = run(ns_mod.run(ctx))
        f = next(x for x in c.findings if x.id == "nameservers.unreachable_all")
        assert f.status.value == "ERROR" and expect in f.message


def test_nameservers_disagreeing_on_the_ns_set():
    from mailchecker.checks.nameservers import ns_set_findings
    from mailchecker.models import new_check

    ctx = make_ctx({"ns3.example.com": {"A": ["10.11.6.70"]}})
    probes = [{"host": "ns1.example.com", "ns_set": ["ns1.example.com", "ns2.example.com", "ns3.example.com"]},
              {"host": "ns2.example.com", "ns_set": ["ns1.example.com", "ns2.example.com"]}]
    c = new_check("nameservers")
    run(ns_set_findings(ctx, c, probes, {"ns1.example.com", "ns2.example.com"}))
    assert status_of(c, "ns_set_mismatch") == "WARN"
    assert status_of(c, "ns_private_ip") == "FAIL" and "ns3.example.com" in c.findings[-1].message
    c = new_check("nameservers")
    run(ns_set_findings(ctx, c, probes[:1] * 2, {"ns1.example.com"}))
    assert not c.findings  # agreement: nothing to report


def test_direct_queries_use_edns(monkeypatch):
    import dns.asyncquery

    seen = {}

    async def fake_udp(q, where, **kw):
        seen["edns"], seen["payload"] = q.edns, q.payload
        raise dns.exception.Timeout

    import dns.exception
    monkeypatch.setattr(dns.asyncquery, "udp", fake_udp)
    ctx = make_ctx({})
    ctx.dns.backend.supports_direct = True
    resp, err = run(ctx.dns.query_server("192.0.2.53", "example.com", "SOA", timeout=0.1))
    assert resp is None and err == "timeout"
    assert seen == {"edns": 0, "payload": 1232}


def test_unusable_response_is_not_called_a_timeout():
    import dns.message
    import dns.rrset

    from mailchecker.checks import nameservers as ns_mod

    zone = {"example.com": {"SOA": ["ns1.example.com h.example.com 2026010101 7200 900 1209600 3600"],
                            "NS": ["ns1.example.com", "ns2.example.com"]},
            "ns1.example.com": {"A": ["192.0.2.1"]}, "ns2.example.com": {"A": ["192.0.2.2"]}}
    ctx = make_ctx(zone)
    ctx.dns.backend.supports_direct = True

    async def fake(ip, name, rdtype, **kw):
        if ip == "192.0.2.2":
            return None, "BadResponse: A DNS query response does not respond to the question asked."
        r = dns.message.make_response(dns.message.make_query(name, rdtype))
        r.flags |= dns.flags.AA
        if rdtype == "SOA":
            r.answer.append(dns.rrset.from_text("example.com.", 300, "IN", "SOA",
                                                "ns1.example.com. h.example.com. 1 7200 900 1209600 3600"))
        return r, ""

    import dns.flags
    ctx.dns.query_server = fake
    c = run(ns_mod.run(ctx))
    f = next(x for x in c.findings if x.id == "nameservers.ns_unreachable")
    assert f.status.value == "WARN" and "sent malformed replies" in f.message and "while the other" in f.message

    # Other unusable responses, or no sound sibling, stay FAIL.
    async def fake2(ip, name, rdtype, **kw):
        if ip == "192.0.2.2":
            return None, "ConnectionResetError: reset"
        return await fake(ip, name, rdtype)

    ctx = make_ctx(zone)
    ctx.dns.backend.supports_direct = True
    ctx.dns.query_server = fake2
    c = run(ns_mod.run(ctx))
    f = next(x for x in c.findings if x.id == "nameservers.ns_unreachable")
    assert f.status.value == "FAIL" and "gave an unusable response (ConnectionResetError" in f.message


def test_unanswered_parent_is_reported_not_silent():
    from mailchecker.checks.nameservers import _delegation
    from mailchecker.models import new_check

    ctx = make_ctx({"com": {"NS": ["a.gtld.test"]}, "a.gtld.test": {"A": ["192.0.2.1"]}})

    async def fake(ip, name, rdtype, **kw):
        return None, "timeout"

    ctx.dns.query_server = fake
    c = new_check("nameservers")
    asyncio.run(_delegation(ctx, c, "example.com", ["ns1.example.com"], {"ns1.example.com": ["192.0.2.10"]}))
    assert status_of(c, "parent_unchecked") == "INFO"


def test_direct_query_falls_back_to_tcp(monkeypatch):
    import dns.asyncquery
    import dns.exception
    import dns.message

    calls = []

    async def fake_udp(q, where, **kw):
        calls.append("udp")
        raise dns.exception.Timeout

    async def fake_tcp(q, where, **kw):
        calls.append("tcp")
        return dns.message.make_response(q)

    monkeypatch.setattr(dns.asyncquery, "udp", fake_udp)
    monkeypatch.setattr(dns.asyncquery, "tcp", fake_tcp)
    ctx = make_ctx({})
    ctx.dns.backend.supports_direct = True
    resp, err = run(ctx.dns.query_server("192.0.2.53", "example.com", "NS", timeout=0.1))
    assert resp is not None and err == "" and calls == ["udp", "udp", "tcp"]


def test_glue_is_compared_with_the_hosts_own_zone_not_the_resolver():
    # The resolver answers from the stale glue (it returns the extra IPv6
    # address too); the host's own zone publishes only the IPv4 address.
    import dns.flags
    import dns.message
    import dns.rrset

    from mailchecker.checks.nameservers import _delegation
    from mailchecker.models import new_check

    zone = {"com": {"NS": ["a.gtld.test"]}, "a.gtld.test": {"A": ["192.0.2.1"]},
            "example.com": {"SOA": ["ns1.example.com h.example.com 1 7200 900 1209600 3600"],
                            "NS": ["ns1.example.com"]},
            "ns1.example.com": {"A": ["192.0.2.10"], "AAAA": ["2001:db8::1"]}}
    ctx = make_ctx(zone)

    async def fake(ip, name, rdtype, **kw):
        if ip == "192.0.2.1":
            return _parent_response(["192.0.2.10", "2001:db8::1"]), ""
        r = dns.message.make_response(dns.message.make_query(name, rdtype))
        r.flags |= dns.flags.AA
        if rdtype == "A":
            r.answer.append(dns.rrset.from_text(name, 300, "IN", "A", "192.0.2.10"))
        return r, ""

    ctx.dns.query_server = fake
    c = new_check("nameservers")
    asyncio.run(_delegation(ctx, c, "example.com", ["ns1.example.com"],
                            {"ns1.example.com": ["192.0.2.10", "2001:db8::1"]}))
    f = next(x for x in c.findings if x.id == "nameservers.extra_glue")
    assert f.status.value == "WARN" and "2001:db8::1" in f.message
    assert "resolver also returns 2001:db8::1" in f.detail
    assert c.data["ns_authoritative_ips"] == {"ns1.example.com": ["192.0.2.10"]}


def test_mismatched_reply_is_retried_and_described(monkeypatch):
    import dns.asyncquery
    import dns.message
    import dns.query

    from mailchecker import dns as mdns

    async def bad_udp(q, where, **kw):
        raise dns.query.BadResponse

    async def no_tcp(q, where, **kw):
        raise ConnectionRefusedError

    monkeypatch.setattr(dns.asyncquery, "udp", bad_udp)
    monkeypatch.setattr(dns.asyncquery, "tcp", no_tcp)
    monkeypatch.setattr(mdns, "BAD_REPLY_PAUSE", 0.01)
    ctx = make_ctx({})
    ctx.dns.backend.supports_direct = True

    # A good reply on the second try is used.
    async def good_raw(q, ip, t):
        return dns.message.make_response(q)

    monkeypatch.setattr(mdns, "_raw_udp", good_raw)
    resp, err = run(ctx.dns.query_server("192.0.2.53", "example.com", "SOA", timeout=0.1))
    assert resp is not None and err == ""

    # A bad one is described.
    async def bad_raw(q, ip, t):
        r = dns.message.make_response(q)
        r.question = []
        return r

    monkeypatch.setattr(mdns, "_raw_udp", bad_raw)
    resp, err = run(ctx.dns.query_server("192.0.2.53", "example.com", "SOA", timeout=0.1))
    assert resp is None and "no question section" in err and "rcode NOERROR" in err


def test_mismatched_reply_gets_a_delayed_retry(monkeypatch):
    import dns.asyncquery
    import dns.message
    import dns.query

    from mailchecker import dns as mdns

    async def bad_udp(q, where, **kw):
        raise dns.query.BadResponse

    calls = []

    async def raw(q, ip, t):  # bad at once, good after the pause
        calls.append(1)
        r = dns.message.make_response(q)
        if len(calls) == 1:
            r.question = []
        return r

    monkeypatch.setattr(dns.asyncquery, "udp", bad_udp)
    monkeypatch.setattr(mdns, "_raw_udp", raw)
    monkeypatch.setattr(mdns, "BAD_REPLY_PAUSE", 0.01)
    ctx = make_ctx({})
    ctx.dns.backend.supports_direct = True
    resp, err = run(ctx.dns.query_server("192.0.2.53", "example.com", "SOA", timeout=0.1))
    assert resp is not None and err == "" and len(calls) == 2


def test_swapped_glue_is_warn():
    import dns.message
    import dns.rrset

    from mailchecker.checks.nameservers import _delegation
    from mailchecker.models import new_check

    ctx = make_ctx({"com": {"NS": ["a.gtld.test"]}, "a.gtld.test": {"A": ["192.0.2.1"]}})

    async def fake(ip, name, rdtype, **kw):
        r = dns.message.make_response(dns.message.make_query("example.com", "NS"))
        for h in ("ns1", "ns2"):
            r.authority.append(dns.rrset.from_text("example.com.", 300, "IN", "NS", f"{h}.example.com."))
        r.additional.append(dns.rrset.from_text("ns1.example.com.", 300, "IN", "A", "192.0.2.20"))
        r.additional.append(dns.rrset.from_text("ns2.example.com.", 300, "IN", "A", "192.0.2.10"))
        return r, ""

    ctx.dns.query_server = fake
    c = new_check("nameservers")
    asyncio.run(_delegation(ctx, c, "example.com", ["ns1.example.com", "ns2.example.com"],
                            {"ns1.example.com": ["192.0.2.10"], "ns2.example.com": ["192.0.2.20"]}))
    assert status_of(c, "swapped_glue") == "WARN" and status_of(c, "bad_glue") is None
