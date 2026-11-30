import io
import json

from helpers import make_ctx, status_of

from mailchecker.checks import posture
from mailchecker.models import DomainReport, Status, new_check
from mailchecker.output import console, csvout, jsonout


def test_parked_domain_without_reject_fails():
    ctx = make_ctx({})
    ctx.report.mail_profile = "null_mx"
    ctx.check("spf").data.update(record="v=spf1 -all", authorizes_senders=False, effective_all="-")
    ctx.check("dmarc").data.update(record="v=DMARC1; p=none", policy="none", effective_policy="none")
    c = posture.run(ctx)
    assert status_of(c, "parked_spf") == "PASS"
    assert status_of(c, "parked_dmarc") == "FAIL"


def test_softfail_without_enforcing_dmarc_warns():
    ctx = make_ctx({})
    ctx.report.mail_profile = "active"
    ctx.report.sends_mail = True
    ctx.check("spf").data.update(record="v=spf1 mx ~all", authorizes_senders=True, effective_all="~")
    ctx.check("dmarc").data.update(record="v=DMARC1; p=none", policy="none", enforcing=False)
    assert status_of(posture.run(ctx), "softfail_no_dmarc") == "WARN"


def sample_report() -> DomainReport:
    rep = DomainReport(domain="example.com", evaluated_utc="2026-01-01T00:00:00+00:00", mail_profile="active",
                       sends_mail=True, input_index=1)
    spf = new_check("spf")
    spf.data.update(record="v=spf1 -all", lookups=0)
    spf.fail("x", "a failure")
    dkim = new_check("dkim")
    dkim.data["selectors"] = [{"selector": "s1", "key_type": "rsa", "bits": 2048, "revoked": False}]
    dkim.ok("found", "found")
    rep.checks = {"spf": spf, "dkim": dkim}
    return rep


def test_csv_row():
    buf = io.StringIO()
    csvout.write(buf, [sample_report()])
    lines = buf.getvalue().splitlines()
    assert lines[0].startswith("input_index,domain,evaluated_utc")
    assert "example.com" in lines[1] and "[FAIL] a failure" in lines[1] and "s1 (rsa 2048)" in lines[1]


def test_json_document():
    buf = io.StringIO()
    jsonout.write(buf, [sample_report()])
    doc = json.loads(buf.getvalue())
    assert doc["tool"] == "mailchecker 1.1.2"
    d = doc["domains"][0]
    assert d["overall_status"] == "FAIL" and d["checks"]["spf"]["findings"][0]["id"] == "spf.x"


def test_console_render():
    from rich.console import Console

    buf = io.StringIO()
    console.render(Console(file=buf, width=120, force_terminal=False), [sample_report(), sample_report()])
    out = buf.getvalue()
    assert "example.com" in out and "a failure" in out and "Summary" in out
    assert sample_report().overall_status == Status.FAIL


def test_implicit_mx_domain_without_senders_gets_parked_domain_advice():
    ctx = make_ctx({})
    ctx.report.mail_profile = "implicit_mx"
    ctx.check("spf").data.update(record="", authorizes_senders=False)
    ctx.check("dmarc").data.update(record="v=DMARC1; p=reject", policy="reject", effective_policy="reject")
    c = posture.run(ctx)
    assert status_of(c, "parked_spf") == "INFO" and status_of(c, "parked_dmarc") == "PASS"
    assert status_of(c, "consistent") is None


def test_neutral_or_missing_all_without_enforcing_dmarc_warns():
    for eall in ("?", None):
        ctx = make_ctx({})
        ctx.report.mail_profile = "active"
        ctx.report.sends_mail = True
        ctx.check("spf").data.update(record="v=spf1 mx ?all", authorizes_senders=True, effective_all=eall)
        ctx.check("dmarc").data.update(record="v=DMARC1; p=none", policy="none", enforcing=False)
        assert status_of(posture.run(ctx), "softfail_no_dmarc") == "WARN"


def test_console_shows_the_reason_for_an_info_status():
    from rich.console import Console

    from mailchecker.models import DomainReport, new_check

    rep = DomainReport(domain="example.com", evaluated_utc="2026-01-01T00:00:00+00:00", mail_profile="active",
                       sends_mail=True, input_index=1)
    dkim = new_check("dkim")
    dkim.ok("none_needed", "none needed")
    dkim.info("resolver_disagrees", "the resolver disagrees")  # not a key INFO, but the only reason for INFO
    rep.checks = {"dkim": dkim}
    buf = io.StringIO()
    console.render(Console(file=buf, width=160, force_terminal=False), [rep])
    assert "the resolver disagrees" in buf.getvalue()
