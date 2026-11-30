import base64

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from helpers import make_ctx, run, status_of

from mailchecker.checks import dkim
from mailchecker.checks.dkim import analyze_key, generated_selectors
from mailchecker.providers import cloud_tenant_from_cname

SPKI = serialization.PublicFormat.SubjectPublicKeyInfo
DER = serialization.Encoding.DER


def rsa_p(bits: int) -> str:
    k = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    return base64.b64encode(k.public_key().public_bytes(DER, SPKI)).decode()


P1024 = rsa_p(1024)
P2048 = rsa_p(2048)


def issue_ids(info):
    return {i for _, i, _ in info["issues"]}


def test_exact_rsa_key_sizes():
    assert analyze_key(f"v=DKIM1; k=rsa; p={P2048}")["bits"] == 2048
    info = analyze_key(f"v=DKIM1; p={P1024}")
    assert info["bits"] == 1024 and "short_key" in issue_ids(info)
    truncated = P1024[:40]
    assert "bad_key" in issue_ids(analyze_key(f"v=DKIM1; p={truncated}"))
    assert "bad_base64" in issue_ids(analyze_key("v=DKIM1; p=not*base64!"))


def test_whitespace_inside_key_is_allowed():
    spaced = " ".join(P2048[i:i + 64] for i in range(0, len(P2048), 64))
    assert analyze_key(f"v=DKIM1; p={spaced}")["bits"] == 2048


def test_ed25519_revoked_testing_sha1_service():
    raw = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    info = analyze_key(f"v=DKIM1; k=ed25519; p={base64.b64encode(raw).decode()}")
    assert info["key_type"] == "ed25519" and info["bits"] == 256 and not info["issues"]
    assert analyze_key("v=DKIM1; p=")["revoked"] is True
    assert "testing" in issue_ids(analyze_key(f"v=DKIM1; t=y; p={P2048}"))
    assert "sha1" in issue_ids(analyze_key(f"v=DKIM1; h=sha1; p={P2048}"))
    assert "service" in issue_ids(analyze_key(f"v=DKIM1; s=other; p={P2048}"))
    assert "duplicate_tag" in issue_ids(analyze_key(f"v=DKIM1; p={P2048}; p={P2048}"))


def test_no_domainkey_node_means_no_dkim_with_high_confidence():
    zone = {"example.com": {"TXT": ["v=spf1 include:_spf.google.com -all"]}}
    ctx = make_ctx(zone)
    ctx.report.sends_mail = True
    ctx.report.mail_profile = "active"
    ctx.check("spf").data["sending_service_keys"] = ["google"]
    c = run(dkim.run(ctx))
    assert status_of(c, "none") == "FAIL"
    assert c.confidence == "high"
    asked = [n for n, _ in ctx.dns.backend.asked if n.endswith("._domainkey.example.com")]
    # Only targeted selectors (service-derived + wildcard probe), no brute-force list.
    assert "google._domainkey.example.com" in asked
    assert "default._domainkey.example.com" not in asked


def test_finds_all_selectors_and_records_sources():
    zone = {
        "selector1._domainkey.example.com": {"TXT": [f"v=DKIM1; k=rsa; p={P2048}"]},
        "s1._domainkey.example.com": {"TXT": [f"v=DKIM1; p={P1024}"]},
        "old._domainkey.example.com": {"TXT": ["v=DKIM1; p="]},
        "example.com": {"TXT": ["MS=ms12345678"]},
    }
    ctx = make_ctx(zone, dkim_selectors=["old"])
    ctx.report.sends_mail = True
    c = run(dkim.run(ctx))
    found = {s["selector"]: s for s in c.data["selectors"]}
    assert set(found) == {"selector1", "s1", "old"}
    assert any(src.startswith("service:Microsoft") for src in found["selector1"]["found_via"])
    assert found["old"]["found_via"] == ["user"] and found["old"]["revoked"]
    assert found["s1"]["bits"] == 1024
    assert status_of(c, "short_key") == "WARN"
    assert c.data["domainkey_node"] == "present"


def test_wildcard_matches_are_discounted():
    zone = {"*._domainkey.example.com": {"TXT": ["v=DKIM1; p="]}}
    ctx = make_ctx(zone)
    ctx.report.sends_mail = True
    ctx.report.mail_profile = "active"
    c = run(dkim.run(ctx))
    assert c.data["selectors"] == []
    assert c.data["wildcard"] is True
    assert status_of(c, "wildcard_revoked") == "INFO"
    assert status_of(c, "not_found") == "WARN"


def test_dangling_cname_and_cloud_tenant():
    target = "selector1-example-com._domainkey.contoso.onmicrosoft.com"
    zone = {target: {"TXT": [f"v=DKIM1; p={P2048}"]}, "onmicrosoft.com": {"NS": ["ns.test"]}}
    cnames = {"selector1._domainkey.example.com": target,
              "selector2._domainkey.example.com": "selector2-example-com._domainkey.contoso.onmicrosoft.com",
              "k1._domainkey.example.com": "k1.unregistered-target.test"}
    ctx = make_ctx(zone, cnames=cnames)
    ctx.report.sends_mail = True
    c = run(dkim.run(ctx))
    assert c.data["cloud_tenant"] == "contoso"
    assert status_of(c, "dangling_cname") == "WARN"
    f = next(x for x in c.findings if x.id == "dkim.dangling_cname")
    assert "rotation" in f.message and "Mail is unaffected while the other selector signs" in f.detail
    assert status_of(c, "dangling_cname_takeover") == "FAIL"


def test_non_mail_domain_needs_no_dkim():
    ctx = make_ctx({"example.com": {"MX": ["0 ."]}})
    ctx.report.sends_mail = False
    ctx.report.mail_profile = "null_mx"
    c = run(dkim.run(ctx))
    assert status_of(c, "none_needed") == "PASS"


def test_helpers():
    assert cloud_tenant_from_cname("selector1-x-com._domainkey.acme.onmicrosoft.com.") == "acme"
    assert cloud_tenant_from_cname("selector1-x-com._domainkey.acme.n-v1.dkim.mail.microsoft") == "acme"
    import datetime as dt

    sels = generated_selectors(dt.date(2026, 3, 15))
    assert "2026" in sels and "202603" in sels and "202512" in sels


def test_hubspot_account_selectors_from_spf_include():
    zone = {"hs1-20250970._domainkey.example.com": {"TXT": [f"k=rsa; t=s; p={P2048}"]},
            "hs2-20250970._domainkey.example.com": {"TXT": [f"k=rsa; t=s; p={P2048}"]}}
    ctx = make_ctx(zone, dkim_brute=False)
    ctx.report.sends_mail = True
    ctx.check("spf").data["includes"] = ["20250970.spf08.hubspotemail.net"]
    c = run(dkim.run(ctx))
    found = {s["selector"]: s for s in c.data["selectors"]}
    assert set(found) == {"hs1-20250970", "hs2-20250970"}
    assert found["hs1-20250970"]["found_via"] == ["spf_account:HubSpot"]
    assert found["hs1-20250970"]["likely_service"] == "HubSpot"


def test_organization_name_selector():
    ctx = make_ctx({"pima._domainkey.pima.edu": {"TXT": [f"v=DKIM1; k=rsa; p={P2048}"]}}, domain="pima.edu",
                   dkim_brute=False)
    ctx.report.sends_mail = True
    c = run(dkim.run(ctx))
    assert [s["selector"] for s in c.data["selectors"]] == ["pima"]
    assert c.data["selectors"][0]["found_via"] == ["org_name"]


def test_cname_targets_label_the_service():
    zone = {"dkim2.mcsv.net": {"TXT": [f"v=DKIM1; p={P2048}"]},
            "100._domainkey.dkim1.ccsend.com": {"TXT": [f"v=DKIM1; p={P2048}"]}}
    ctx = make_ctx(zone, cnames={"k2._domainkey.example.com": "dkim2.mcsv.net",
                                 "ctct1._domainkey.example.com": "100._domainkey.dkim1.ccsend.com"})
    ctx.report.sends_mail = True
    c = run(dkim.run(ctx))
    hosted = {s["selector"]: s["hosted_by"] for s in c.data["selectors"]}
    assert hosted == {"k2": "Mailchimp / Mandrill", "ctct1": "Constant Contact"}


def test_noerror_for_everything_makes_the_node_unreliable():
    class Lying(type(make_ctx({}).dns.backend)):
        async def resolve(self, name, rdtype):
            ans = await super().resolve(name, rdtype)
            if ans.nxdomain and "._domainkey." in name:
                from mailchecker.dns import NOERROR, Answer

                return Answer(name, rdtype, NOERROR)
            return ans

    ctx = make_ctx({}, dkim_brute=False)
    ctx.dns.backend = Lying({})
    ctx.report.sends_mail = True
    ctx.report.mail_profile = "active"
    c = run(dkim.run(ctx))
    assert c.data["domainkey_node"] == "unreliable"
    assert status_of(c, "noerror_everything") == "INFO"
    assert status_of(c, "not_found") == "WARN" and c.confidence == "low"
    assert status_of(c, "none") is None  # never claims "no DKIM" on such servers


def test_random_selector_service_gets_a_coverage_note():
    ctx = make_ctx({"s1._domainkey.example.com": {"TXT": [f"v=DKIM1; p={P2048}"]}}, dkim_brute=False,
                   dkim_selectors=["s1"])
    ctx.report.sends_mail = True
    ctx.check("spf").data["sending_service_keys"] = ["amazon_ses"]
    c = run(dkim.run(ctx))
    f = next(x for x in c.findings if x.id == "dkim.random_selectors")
    assert f.status.value == "INFO" and "Amazon SES" in f.message


def test_receive_only_domain_with_spf_dash_all_needs_no_dkim():
    ctx = make_ctx({"example.com": {"MX": ["10 mx.example.com"]}})
    ctx.report.sends_mail = False
    ctx.report.mail_profile = "active"
    ctx.check("spf").data.update(record="v=spf1 -all", authorizes_senders=False)
    c = run(dkim.run(ctx))
    assert status_of(c, "none_needed") == "PASS" and status_of(c, "none") is None


def test_false_nxdomain_at_domainkey_triggers_the_full_list():
    class Rfc8020Violator(type(make_ctx({}).dns.backend)):
        async def resolve(self, name, rdtype):
            from mailchecker.dns import NXDOMAIN, Answer

            if name.rstrip(".") == "_domainkey.example.com":
                return Answer(name, rdtype, NXDOMAIN)  # wrong: names exist below it
            return await super().resolve(name, rdtype)

    zone = {"s1._domainkey.example.com": {"TXT": [f"v=DKIM1; p={P2048}"]},
            "default._domainkey.example.com": {"TXT": [f"v=DKIM1; p={P2048}"]}}
    ctx = make_ctx(zone)
    ctx.dns.backend = Rfc8020Violator(zone)
    ctx.report.sends_mail = True
    ctx.check("spf").data["sending_service_keys"] = ["sendgrid"]
    c = run(dkim.run(ctx))
    assert {s["selector"] for s in c.data["selectors"]} == {"s1", "default"}  # default comes from the common list
    assert c.data["domainkey_node"] == "noncompliant" and status_of(c, "rfc8020") == "WARN"


def test_no_dkim_on_a_domain_with_no_signs_of_sending_is_info():
    ctx = make_ctx({"example.com": {"A": ["192.0.2.1"]}})
    ctx.report.sends_mail = False
    ctx.report.mail_profile = "implicit_mx"
    c = run(dkim.run(ctx))
    assert status_of(c, "none_no_mail_signs") == "INFO" and status_of(c, "none") is None


def test_cname_entered_as_txt_is_named():
    ctx = make_ctx({"s2._domainkey.example.com": {"TXT": ["s2.domainkey.u123.wl106.sendgrid.net"]}},
                   dkim_selectors=["s2"], dkim_brute=False)
    ctx.report.sends_mail = True
    c = run(dkim.run(ctx))
    f = next(x for x in c.findings if x.id == "dkim.not_a_key")
    assert "a CNAME was entered as TXT" in f.message and "sendgrid.net" in f.message


def test_mistyped_cname_target_is_diagnosed():
    zone = {"s1.domainkey.u1.wl1.sendgrid.net": {"TXT": [f"k=rsa; p={P2048}"]}, "sendgrid.net": {"NS": ["ns.test"]}}
    ctx = make_ctx(zone, cnames={"s1._domainkey.example.com": "s1._domainkey.u1.wl1.sendgrid.net"},
                   dkim_selectors=["s1"], dkim_brute=False)
    ctx.report.sends_mail = True
    c = run(dkim.run(ctx))
    f = next(x for x in c.findings if x.id == "dkim.dangling_cname")
    assert "looks mistyped: s1.domainkey.u1.wl1.sendgrid.net exists" in f.message
    assert c.data["dangling"][0]["suggested_target"] == "s1.domainkey.u1.wl1.sendgrid.net"


def test_non_dkim_wildcard_txt_does_not_flood_findings():
    zone = {"*._domainkey.example.com": {"TXT": ["v=spf1 include:_spf.example.net -all"]},
            "s1._domainkey.example.com": {"TXT": [f"v=DKIM1; p={P2048}"]}}
    ctx = make_ctx(zone)
    ctx.report.sends_mail = True
    c = run(dkim.run(ctx))
    assert status_of(c, "not_a_key") is None
    assert status_of(c, "wildcard") == "INFO" and "not a DKIM key" in next(
        f.message for f in c.findings if f.id == "dkim.wildcard")
    assert [s["selector"] for s in c.data["selectors"]] == ["s1"] and c.data["domainkey_node"] == "present"


def test_duplicate_selector_records_same_vs_different_keys():
    same = {"s1._domainkey.example.com": {"TXT": [f"k=rsa; t=s; p={P2048}", f"k=rsa; t=s;p={P2048}"]}}
    ctx = make_ctx(same, dkim_selectors=["s1"], dkim_brute=False)
    ctx.report.sends_mail = True
    c = run(dkim.run(ctx))
    assert status_of(c, "duplicate_records") == "WARN" and status_of(c, "multiple_records") is None
    diff = {"s1._domainkey.example.com": {"TXT": [f"v=DKIM1; p={P2048}", f"v=DKIM1; p={P1024}"]}}
    ctx = make_ctx(diff, dkim_selectors=["s1"], dkim_brute=False)
    ctx.report.sends_mail = True
    assert status_of(run(dkim.run(ctx)), "multiple_records") == "FAIL"


def test_truncated_key_is_named():
    truncated = P1024[:186]  # cut short, as seen in the wild
    msgs = [m for st, i, m in analyze_key(f"v=DKIM1; k=rsa; p={truncated}")["issues"] if i == "bad_key"]
    assert msgs and "truncated" in msgs[0]


def test_failed_selector_lookups_are_reported():
    zone = {"s1._domainkey.example.com": {"TXT": [f"v=DKIM1; p={P2048}"]}}
    ctx = make_ctx(zone, dkim_selectors=["s1", "s2"], dkim_brute=False, fail=["s2._domainkey.example.com"])
    ctx.report.sends_mail = True
    c = run(dkim.run(ctx))
    f = next(x for x in c.findings if x.id == "dkim.lookups_failed")
    assert f.status.value == "INFO" and "s2" in f.detail and c.confidence == "medium"
    assert c.data["selector_lookups_failed"] == ["s2"]


def test_inconsistent_answers_for_missing_names_are_recognized():
    class Flipper(type(make_ctx({}).dns.backend)):
        n = 0

        async def resolve(self, name, rdtype):
            from mailchecker.dns import NOERROR, Answer

            ans = await super().resolve(name, rdtype)
            if ans.nxdomain and name.startswith("mc-"):
                Flipper.n += 1
                if Flipper.n % 2 == 0:  # every other server answers NOERROR
                    return Answer(name, rdtype, NOERROR)
            return ans

    ctx = make_ctx({}, dkim_brute=False)
    ctx.dns.backend = Flipper({})
    ctx.report.sends_mail = True
    ctx.report.mail_profile = "active"
    c = run(dkim.run(ctx))
    assert status_of(c, "noerror_inconsistent") == "INFO"
    assert c.data["domainkey_node"] == "unreliable" and status_of(c, "none") is None


def test_cname_target_with_invalid_characters_is_a_typo_not_a_takeover():
    zone = {"s2.domainkey.u1.wl200.sendgrid.net": {"TXT": [f"k=rsa; p={P2048}"]}}
    ctx = make_ctx(zone, cnames={"s2._domainkey.example.com": "s2.domainkey.u1.wl200.sendgrid.net)"},
                   dkim_selectors=["s2"], dkim_brute=False)
    ctx.report.sends_mail = True
    c = run(dkim.run(ctx))
    assert status_of(c, "dangling_cname_takeover") is None
    f = next(x for x in c.findings if x.id == "dkim.dangling_cname")
    assert "not a valid host name" in f.message and "')'" in f.message
    assert "s2.domainkey.u1.wl200.sendgrid.net exists" in f.message


def test_truncated_base64_length_is_named():
    msgs = [m for st, i, m in analyze_key("v=DKIM1; p=" + "A" * 113)["issues"] if i == "bad_base64"]
    assert msgs and "truncated or corrupted" in msgs[0] and "113 characters" in msgs[0]


def test_domainkey_node_is_taken_from_the_nameservers_not_the_resolver():
    # The resolver says _domainkey exists (it has names below it cached); the
    # domain's nameserver says NXDOMAIN: that is the RFC 8020 violation.
    import dns.flags
    import dns.message
    import dns.rcode

    zone = {"s1._domainkey.example.com": {"TXT": [f"v=DKIM1; p={P2048}"]}}
    ctx = make_ctx(zone)
    ctx.dns.backend.supports_direct = True
    ctx.report.sends_mail = True
    ctx.check("spf").data["sending_service_keys"] = ["sendgrid"]
    ctx.check("nameservers").data.update(zone="example.com", probes=[
        {"host": "ns1.example.com", "ip": "192.0.2.53", "responding": True, "authoritative": True,
         "rcode": "NOERROR"}])

    async def fake(ip, name, rdtype, **kw):
        r = dns.message.make_response(dns.message.make_query(name, rdtype))
        r.flags |= dns.flags.AA
        r.set_rcode(dns.rcode.NXDOMAIN)
        return r, ""

    ctx.dns.query_server = fake
    c = run(dkim.run(ctx))
    assert status_of(c, "resolver_disagrees") == "INFO"
    assert c.data["domainkey_node"] == "noncompliant" and c.data["domainkey_node_source"] == "nameservers"
    assert status_of(c, "rfc8020") == "WARN"

    # Without direct queries, the resolver's answer stands.
    ctx = make_ctx(zone)
    ctx.report.sends_mail = True
    c = run(dkim.run(ctx))
    assert c.data["domainkey_node"] == "present" and c.data["domainkey_node_source"] == "resolver"


def test_compact_denial_zone_is_judged_on_the_nameservers_plain_answers():
    # A signed zone with compact denial: the (DNSSEC-requesting) resolver gets
    # NOERROR for every missing name; asked plainly, the nameserver says
    # NXDOMAIN. With no keys, that is "no DKIM", not "every name exists".
    import dns.flags
    import dns.message
    import dns.rcode

    class CompactDenial(type(make_ctx({}).dns.backend)):
        async def resolve(self, name, rdtype):
            from mailchecker.dns import NOERROR, Answer

            if name.rstrip(".").endswith("_domainkey.example.com"):
                return Answer(name, rdtype, NOERROR)
            return await super().resolve(name, rdtype)

    ctx = make_ctx({})
    ctx.dns.backend = CompactDenial({})
    ctx.dns.backend.supports_direct = True
    ctx.report.sends_mail = True
    ctx.report.mail_profile = "active"
    ctx.check("nameservers").data.update(zone="example.com", probes=[
        {"host": "ns1.example.com", "ip": "192.0.2.53", "responding": True, "authoritative": True,
         "rcode": "NOERROR"}])

    async def fake(ip, name, rdtype, **kw):
        r = dns.message.make_response(dns.message.make_query(name, rdtype))
        r.flags |= dns.flags.AA
        r.set_rcode(dns.rcode.NXDOMAIN)
        return r, ""

    ctx.dns.query_server = fake
    c = run(dkim.run(ctx))
    assert status_of(c, "noerror_everything") is None
    assert status_of(c, "none") == "FAIL" and c.data["domainkey_node"] == "absent"


def test_nxname_marks_a_missing_name_even_with_noerror():
    # A signer that answers NOERROR for missing names even to plain queries;
    # its DNSSEC answer lists NXNAME (RFC 9824) in the NSEC at the name.
    import dns.flags
    import dns.message
    import dns.rrset

    from mailchecker.checks.dkim import _authoritative_answer

    ctx = make_ctx({})
    ctx.dns.backend.supports_direct = True
    ctx.check("nameservers").data.update(zone="example.com", probes=[
        {"host": "ns1.example.com", "ip": "192.0.2.53", "responding": True, "authoritative": True,
         "rcode": "NOERROR"}])

    def answer(name, rdtype, nsec_types):
        r = dns.message.make_response(dns.message.make_query(name, rdtype))
        r.flags |= dns.flags.AA
        if nsec_types:
            r.authority.append(dns.rrset.from_text(name + ".", 300, "IN", "NSEC", f"\\000.{name}. {nsec_types}"))
        return r

    for types, expect in (("RRSIG NSEC TYPE128", ("NXDOMAIN", False)), ("RRSIG NSEC", ("NOERROR", False))):
        async def fake(ip, name, rdtype, dnssec=False, **kw):
            return answer(name, rdtype, types if dnssec else ""), ""

        ctx.dns.query_server = fake
        assert run(_authoritative_answer(ctx, "_domainkey.example.com")) == expect


def _nsec_ctx(chain):
    """A ctx whose nameserver answers DNSSEC queries from a sorted NSEC chain."""
    import dns.flags
    import dns.message
    import dns.name
    import dns.rcode
    import dns.rrset

    ctx = make_ctx({"irs-20130926._domainkey.example.com": {"TXT": [f"v=DKIM1; k=rsa; p={P2048}"]}})
    ctx.dns.backend.supports_direct = True
    ctx.report.sends_mail = True
    ctx.check("nameservers").data.update(zone="example.com", probes=[
        {"host": "ns1.example.com", "ip": "192.0.2.53", "responding": True, "authoritative": True,
         "rcode": "NOERROR"}])
    names = [dns.name.from_text(n) for n in chain]
    asked = []

    async def fake(ip, name, rdtype, dnssec=False, **kw):
        asked.append(name)
        q = dns.name.from_text(name)
        r = dns.message.make_response(dns.message.make_query(name, rdtype))
        r.flags |= dns.flags.AA
        if q in names and not dnssec:
            return r, ""
        if dnssec:
            # The NSEC whose owner is at or before q covers it.
            i = max(i for i, n in enumerate(names) if n <= q)
            nxt = names[(i + 1) % len(names)]
            r.authority.append(dns.rrset.from_text(names[i], 300, "IN", "NSEC", f"{nxt} TXT RRSIG NSEC"))
            if q not in names:
                r.set_rcode(dns.rcode.NXDOMAIN)
        else:
            r.set_rcode(dns.rcode.NXDOMAIN)
        return r, ""

    ctx.dns.query_server = fake
    return ctx, asked


def test_selectors_are_read_from_the_nsec_chain():
    chain = ["example.com.", "_dmarc.example.com.", "_adsp._domainkey.example.com.",
             "irs-20130926._domainkey.example.com.", "zz-2024._domainkey.example.com.", "www.example.com."]
    ctx, asked = _nsec_ctx(chain)
    c = run(dkim.run(ctx))
    assert status_of(c, "nsec_selectors") == "INFO"
    found = {s["selector"]: s for s in c.data["selectors"]}
    assert "irs-20130926" in found and "dnssec_nsec" in found["irs-20130926"]["found_via"]
    from mailchecker.checks.dkim import _nsec_selectors
    assert run(_nsec_selectors(ctx, "_domainkey.example.com")) == (["irs-20130926", "zz-2024"], True)
    assert c.data["nsec_complete"] is True and status_of(c, "partial") is None
    # The common list is skipped after a complete walk.
    assert c.data["selectors_tried"] < 100
    assert not any(n.startswith("default._domainkey") for n, _ in ctx.dns.backend.asked)
    assert "(the complete list)" in next(f.message for f in c.findings if f.id == "dkim.nsec_selectors")


def test_compact_denial_chain_gives_no_selectors():
    import dns.flags
    import dns.message
    import dns.rrset

    from mailchecker.checks.dkim import _nsec_selectors

    ctx, _ = _nsec_ctx(["example.com."])

    async def fake(ip, name, rdtype, dnssec=False, **kw):
        r = dns.message.make_response(dns.message.make_query(name, rdtype))
        r.flags |= dns.flags.AA
        r.authority.append(dns.rrset.from_text(name, 300, "IN", "NSEC", f"\\000.{name} RRSIG NSEC"))
        return r, ""

    ctx.dns.query_server = fake
    assert run(_nsec_selectors(ctx, "_domainkey.example.com")) == ([], False)
