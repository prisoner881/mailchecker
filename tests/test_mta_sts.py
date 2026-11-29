import httpx
import respx
from helpers import make_ctx, run, status_of

from mailchecker.checks import mta_sts
from mailchecker.checks.mta_sts import mx_matches, parse_policy

URL = "https://mta-sts.example.com/.well-known/mta-sts.txt"
GOOD = "version: STSv1\r\nmode: enforce\r\nmx: mx1.example.com\r\nmx: *.backup.example.com\r\nmax_age: 604800\r\n"


def ctx_with(record="v=STSv1; id=20240101", hosts=("mx1.example.com",)):
    ctx = make_ctx({"_mta-sts.example.com": {"TXT": [record]}, "mta-sts.example.com": {"A": ["192.0.2.10"]}})
    ctx.report.mail_profile = "active"
    ctx.check("mx").data["hosts"] = list(hosts)
    return ctx


def test_wildcard_matching_is_one_label():
    assert mx_matches("a.backup.example.com", "*.backup.example.com")
    assert not mx_matches("a.b.backup.example.com", "*.backup.example.com")
    assert not mx_matches("backup.example.com", "*.backup.example.com")
    assert mx_matches("MX1.example.com.", "mx1.example.com")


def test_parse_policy():
    fields, mx, bad = parse_policy(GOOD)
    assert fields["mode"] == "enforce" and fields["max_age"] == "604800"
    assert mx == ["mx1.example.com", "*.backup.example.com"] and not bad


@respx.mock
def test_good_policy():
    respx.get(URL).mock(return_value=httpx.Response(200, text=GOOD, headers={"content-type": "text/plain"}))
    c = run(mta_sts.run(ctx_with()))
    assert status_of(c, "mode_enforce") == "PASS"
    assert c.status.value == "PASS"


@respx.mock
def test_redirect_content_type_and_uncovered_mx():
    respx.get(URL).mock(return_value=httpx.Response(301, headers={"location": "https://x.test/"}))
    assert status_of(run(mta_sts.run(ctx_with())), "policy_redirect") == "FAIL"
    respx.get(URL).mock(return_value=httpx.Response(200, text=GOOD, headers={"content-type": "text/html"}))
    c = run(mta_sts.run(ctx_with(hosts=("mx1.example.com", "mx9.other.test"))))
    assert status_of(c, "policy_content_type") == "FAIL"
    assert status_of(c, "mx_uncovered") == "FAIL"


@respx.mock
def test_testing_mode_short_max_age():
    body = "version: STSv1\nmode: testing\nmx: mx1.example.com\nmax_age: 3600\n"
    respx.get(URL).mock(return_value=httpx.Response(200, text=body, headers={"content-type": "text/plain"}))
    c = run(mta_sts.run(ctx_with()))
    assert status_of(c, "mode_testing") == "WARN"
    assert status_of(c, "short_max_age") == "WARN"


def test_record_problems():
    assert status_of(run(mta_sts.run(ctx_with("v=STSv1;"))), "no_id") == "FAIL"
    ctx = make_ctx({"example.com": {"MX": ["10 mx1.example.com"]}})
    ctx.report.mail_profile = "active"
    assert status_of(run(mta_sts.run(ctx)), "missing") == "WARN"


def test_tls_rpt():
    ctx = make_ctx({"_smtp._tls.example.com": {"TXT": ["v=TLSRPTv1; rua=mailto:tls@example.com"]}})
    ctx.report.mail_profile = "active"
    assert run(mta_sts.run_tls_rpt(ctx)).status.value == "PASS"
    ctx = make_ctx({"_smtp._tls.example.com": {"TXT": ["v=TLSRPTv1; rua=ftp://x"]}})
    ctx.report.mail_profile = "active"
    assert status_of(run(mta_sts.run_tls_rpt(ctx)), "bad_rua") == "FAIL"


def test_skipped_for_non_mail_domains():
    ctx = make_ctx({})
    ctx.report.mail_profile = "null_mx"
    assert run(mta_sts.run(ctx)).status.value == "SKIP"


@respx.mock
def test_certificate_failure_reason_is_in_the_message():
    respx.get(URL).mock(side_effect=httpx.ConnectError(
        "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: certificate has expired (_ssl.c:1035)"))
    c = run(mta_sts.run(ctx_with()))
    f = next(x for x in c.findings if x.id == "mta_sts.policy_cert")
    assert f.status.value == "FAIL" and "(certificate has expired)" in f.message


@respx.mock
def test_policy_timeout_is_error_not_fail(monkeypatch):
    import asyncio as _a

    async def no_sleep(*a, **k):
        return None

    monkeypatch.setattr(_a, "sleep", no_sleep)
    respx.get(URL).mock(side_effect=httpx.ConnectTimeout("slow"))
    c = run(mta_sts.run(ctx_with()))
    assert status_of(c, "policy_fetch") == "ERROR"


def test_policy_host_that_does_not_resolve():
    ctx = make_ctx({"_mta-sts.example.com": {"TXT": ["v=STSv1; id=1"]}, "gone.cdn.test": {"TXT": ["x"]}},
                   cnames={"mta-sts.example.com": "gone.cdn.test"})
    ctx.report.mail_profile = "active"
    c = run(mta_sts.run(ctx))
    f = next(x for x in c.findings if x.id == "mta_sts.policy_host_missing")
    assert f.status.value == "FAIL" and "CNAME to gone.cdn.test, which has no address" in f.message
