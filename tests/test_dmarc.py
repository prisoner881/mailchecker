from helpers import make_ctx, run, status_of

from mailchecker.checks import dmarc


def z(record, extra=None, name="_dmarc.example.com"):
    d = {name: {"TXT": [record]}}
    d.update(extra or {})
    return d


def test_policy_none_and_missing_rua():
    c = run(dmarc.run(make_ctx(z("v=DMARC1; p=none"))))
    assert status_of(c, "policy_none") == "WARN"
    assert status_of(c, "no_rua") == "WARN"
    assert c.data["enforcing"] is False


def test_reject_is_enforcing():
    c = run(dmarc.run(make_ctx(z("v=DMARC1; p=reject; rua=mailto:d@example.com"))))
    assert c.data["enforcing"] is True
    assert c.status.value == "PASS"


def test_weaker_subdomain_and_np_policies_and_pct():
    c = run(dmarc.run(make_ctx(z("v=DMARC1; p=reject; sp=none; np=quarantine; pct=50; rua=mailto:d@example.com"))))
    assert status_of(c, "weak_sp") == "WARN"
    assert status_of(c, "weak_np") == "WARN"
    assert status_of(c, "partial_pct") == "WARN"


def test_missing_semicolon_is_malformed():
    c = run(dmarc.run(make_ctx(z("v=DMARC1; p=reject rua=mailto:d@example.com"))))
    assert status_of(c, "bad_policy") == "FAIL"


def test_external_report_destination_authorization():
    rec = "v=DMARC1; p=reject; rua=mailto:a@reports.test,mailto:b@ok.test"
    extra = {"example.com._report._dmarc.ok.test": {"TXT": ["v=DMARC1"]}}
    c = run(dmarc.run(make_ctx(z(rec, extra))))
    auth = {d["destination"]: d["authorized"] for d in c.data["external_destinations"]}
    assert auth == {"reports.test": False, "ok.test": True}
    assert status_of(c, "external_unauthorized") == "WARN"


def test_subdomain_inherits_organizational_policy():
    ctx = make_ctx(z("v=DMARC1; p=reject; sp=quarantine; rua=mailto:d@example.com"), domain="mail.example.com")
    c = run(dmarc.run(ctx))
    assert c.data["inherited"] is True
    assert c.data["effective_policy"] == "quarantine"


def test_multiple_and_missing():
    c = run(dmarc.run(make_ctx({"_dmarc.example.com": {"TXT": ["v=DMARC1; p=none", "v=DMARC1; p=reject"]}})))
    assert status_of(c, "multiple") == "FAIL"
    c = run(dmarc.run(make_ctx({"example.com": {"TXT": []}})))
    assert status_of(c, "missing") == "FAIL"


def test_missing_separator_between_tags_is_named():
    rec = "v=DMARC1; p=none; pct=100; rua=mailto:d@example.com ruf=mailto:d@example.com"
    c = run(dmarc.run(make_ctx(z(rec))))
    f = next(x for x in c.findings if x.id == "dmarc.missing_separator")
    assert f.status.value == "WARN" and "before 'ruf='" in f.message and "reporting address is invalid" in f.message
    assert status_of(c, "rua_uri") is None  # not reported twice
