from helpers import make_ctx, run, status_of

from mailchecker.checks import mx


def test_null_mx():
    ctx = make_ctx({"example.com": {"MX": ["0 ."]}})
    c = run(mx.run(ctx))
    assert ctx.report.mail_profile == "null_mx"
    assert status_of(c, "null_mx") == "PASS"


def test_null_mx_mixed_with_real_mx():
    ctx = make_ctx({"example.com": {"MX": ["0 .", "10 mx.example.com"]},
                    "mx.example.com": {"A": ["8.8.8.8"]}})
    assert status_of(run(mx.run(ctx)), "null_mx_mixed") == "FAIL"


def test_implicit_mx_and_no_mail():
    ctx = make_ctx({"example.com": {"A": ["93.184.215.14"]}})
    c = run(mx.run(ctx))
    assert ctx.report.mail_profile == "implicit_mx"
    assert status_of(c, "implicit_mx") == "WARN"
    ctx = make_ctx({"example.com": {"TXT": ["x"]}})
    run(mx.run(ctx))
    assert ctx.report.mail_profile == "no_mail"


def test_host_problems_and_provider():
    zone = {
        "example.com": {"MX": ["10 example-com.mail.protection.outlook.com", "20 gone.example.com",
                               "30 alias.example.com", "40 private.example.com"]},
        "example-com.mail.protection.outlook.com": {"A": ["52.101.1.1"]},
        "real.example.com": {"A": ["8.8.8.8"]},
        "private.example.com": {"A": ["10.0.0.5"]},
    }
    ctx = make_ctx(zone, cnames={"alias.example.com": "real.example.com"})
    c = run(mx.run(ctx))
    mx.rdns_findings(ctx)  # SPF not evaluated: addresses are assumed to send
    assert status_of(c, "host_nxdomain") == "FAIL"
    assert status_of(c, "cname") == "WARN"
    assert status_of(c, "private_ip") == "FAIL"
    assert status_of(c, "no_ptr") == "WARN"
    assert c.data["inbound_provider_keys"] == ["m365"]
    assert c.data["hosts"][0] == "example-com.mail.protection.outlook.com"


def test_forward_confirmed_reverse_dns():
    zone = {"example.com": {"MX": ["10 mx.example.com"]},
            "mx.example.com": {"A": ["8.8.8.8"]},
            "8.8.8.8.in-addr.arpa": {"PTR": ["mx.example.com"]}}
    ctx = make_ctx(zone)
    c = run(mx.run(ctx))
    mx.rdns_findings(ctx)
    assert status_of(c, "rdns") == "PASS"


def test_lookup_failures_are_errors_not_absence():
    from mailchecker.checks import nameservers

    # MX answers NOERROR with no data, but the address lookups time out.
    zone = {"example.com": {"MX": []}}
    ctx = make_ctx(zone)

    class Partial(type(ctx.dns.backend)):
        async def resolve(self, name, rdtype):
            from mailchecker.dns import TIMEOUT, Answer

            if rdtype in ("A", "AAAA"):
                return Answer(name, rdtype, TIMEOUT)
            return await super().resolve(name, rdtype)

    ctx.dns.backend = Partial(zone)
    c = run(mx.run(ctx))
    assert status_of(c, "lookup_failed") == "ERROR" and ctx.report.mail_profile != "no_mail"

    nzone = {"example.com": {"NS": ["ns1.example.com"], "SOA": ["ns1.example.com h.example.com 1 7200 900 1209600 3600"]}}
    ctx = make_ctx(nzone)
    ctx.dns.backend = Partial(nzone)
    c = run(nameservers.run(ctx))
    assert status_of(c, "ns_lookup") == "ERROR" and status_of(c, "ns_no_address") is None


def test_missing_ptr_on_inbound_only_mx_is_info():
    zone = {"example.com": {"MX": ["10 mx1.provider.test", "20 mx2.example.com"]},
            "mx1.provider.test": {"A": ["8.8.8.8"]}, "mx2.example.com": {"A": ["9.9.9.9"]}}
    ctx = make_ctx(zone)
    run(mx.run(ctx))
    ctx.check("spf").data.update(record="v=spf1 a:mx2.example.com -all", own_ips=["9.9.9.9"], relay_ips=[])
    mx.rdns_findings(ctx)
    c = ctx.check("mx")
    f = {x.id.split(".", 1)[1]: x for x in c.findings}
    assert f["no_ptr"].status.value == "WARN" and "9.9.9.9" in f["no_ptr"].message  # also sends
    assert f["no_ptr_inbound"].status.value == "INFO" and "8.8.8.8" in f["no_ptr_inbound"].message


def test_cloud_hosting_is_not_a_mail_service():
    from mailchecker.providers import from_mx_host

    assert from_mx_host("inbound-smtp.us-east-1.amazonaws.com").key == "amazon_ses"
    assert from_mx_host("ec2-34-215-158-227.us-west-2.compute.amazonaws.com") is None


def test_network_owner_is_not_reported_as_the_mail_service(monkeypatch):
    from mailchecker import rdap

    async def owner(run, ip):
        return "Amazon Technologies Inc."

    monkeypatch.setattr(rdap, "ip_owner", owner)
    ctx = make_ctx({"example.com": {"MX": ["10 mail.example.com"]}, "mail.example.com": {"A": ["34.215.158.227"]}},
                   rdap=True)
    c = run(mx.run(ctx))
    assert c.data["inbound_providers"] == [] and c.data["network_provider_keys"] == ["amazon_ses"]
    assert status_of(c, "provider") is None
    assert "belong(s) to: Amazon Technologies Inc." in next(f.message for f in c.findings if f.id == "mx.network_owner")


def test_government_cloud_m365_is_recognized():
    from mailchecker.providers import cloud_tenant_from_cname, from_mx_host

    assert from_mx_host("boeing.mail.protection.office365.us").key == "m365"
    assert cloud_tenant_from_cname("selector1-x-com._domainkey.acme.onmicrosoft.us") == "acme"


def test_reverse_dns_on_implicit_mx_web_host_is_info():
    zone = {"example.com": {"A": ["8.8.8.8"]}}
    ctx = make_ctx(zone)
    run(mx.run(ctx))
    mx.rdns_findings(ctx)  # no SPF evaluated, but the fallback host is a web server
    assert status_of(ctx.check("mx"), "no_ptr_inbound") == "INFO"
    assert status_of(ctx.check("mx"), "no_ptr") is None
