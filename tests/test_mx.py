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
    c = run(mx.run(make_ctx(zone)))
    assert status_of(c, "rdns") == "PASS"
