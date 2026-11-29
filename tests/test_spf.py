from helpers import make_ctx, run, status_of

from mailchecker.checks import spf
from mailchecker.checks.spf import effective_all, parse_terms


def spf_zone(records: dict[str, str], extra=None):
    z = {k: {"TXT": [v]} for k, v in records.items()}
    z.update(extra or {})
    return z


def test_parse_terms_modifiers_and_unknowns():
    terms, bad = parse_terms("v=spf1 a mx/24 ip4:1.2.3.4 -all redirect=x.com foo=bar bogus:1")
    names = [(t.name, t.modifier) for t in terms]
    assert ("redirect", True) in names and ("foo", True) in names
    assert bad == ["bogus:1"]


def test_lookup_count_is_recursive_across_includes():
    recs = {"example.com": "v=spf1 include:a.test include:b.test -all"}
    for p in ("a", "b"):
        recs[f"{p}.test"] = "v=spf1 " + " ".join(f"include:{p}{i}.test" for i in range(5)) + " -all"
        for i in range(5):
            recs[f"{p}{i}.test"] = "v=spf1 ip4:192.0.2.1 -all"
    c = run(spf.run(make_ctx(spf_zone(recs))))
    assert c.data["lookups"] == 12  # 2 + 2*5, counted through nesting
    assert status_of(c, "lookup_limit") == "FAIL"


def test_void_lookups_counted():
    recs = {"example.com": "v=spf1 a:gone1.test a:gone2.test mx:gone3.test -all"}
    c = run(spf.run(make_ctx(spf_zone(recs))))
    assert c.data["void_lookups"] == 3
    assert status_of(c, "void_limit") == "FAIL"


def test_include_loop_detected():
    recs = {"example.com": "v=spf1 include:a.test -all", "a.test": "v=spf1 include:b.test -all",
            "b.test": "v=spf1 include:a.test -all"}
    c = run(spf.run(make_ctx(spf_zone(recs))))
    assert status_of(c, "loop") == "FAIL"


def test_include_without_spf_and_duplicates():
    recs = {"example.com": "v=spf1 include:nospf.test include:ok.test include:ok.test -all",
            "ok.test": "v=spf1 -all"}
    zone = spf_zone(recs, {"nospf.test": {"TXT": ["some verification"]}})
    c = run(spf.run(make_ctx(zone)))
    assert status_of(c, "include_no_record") == "FAIL"
    assert status_of(c, "duplicate_include") == "WARN"


def test_multiple_records_and_missing():
    z = {"example.com": {"TXT": ["v=spf1 -all", "v=spf1 mx -all"]}}
    assert status_of(run(spf.run(make_ctx(z))), "multiple") == "FAIL"
    assert status_of(run(spf.run(make_ctx({"example.com": {"TXT": ["hello"]}}))), "missing") == "FAIL"


def test_all_qualifiers_and_terms_after_all():
    c = run(spf.run(make_ctx(spf_zone({"example.com": "v=spf1 +all"}))))
    assert status_of(c, "pass_all") == "FAIL"
    c = run(spf.run(make_ctx(spf_zone({"example.com": "v=spf1 ?all ip4:192.0.2.1"}))))
    assert status_of(c, "neutral_all") == "WARN"
    assert status_of(c, "after_all") == "WARN"
    c = run(spf.run(make_ctx(spf_zone({"example.com": "v=spf1 ip4:192.0.2.1"}))))
    assert status_of(c, "no_all") == "WARN"


def test_redirect_supplies_effective_all_and_is_ignored_with_all():
    recs = {"example.com": "v=spf1 redirect=_spf.example.com", "_spf.example.com": "v=spf1 ip4:192.0.2.0/24 -all"}
    c = run(spf.run(make_ctx(spf_zone(recs))))
    assert c.data["effective_all"] == "-"
    assert c.data["authorizes_senders"] is True
    recs["example.com"] = "v=spf1 -all redirect=_spf.example.com"
    c = run(spf.run(make_ctx(spf_zone(recs))))
    assert status_of(c, "redirect_ignored") == "WARN"


def test_ptr_broad_ranges_and_bad_cidr():
    c = run(spf.run(make_ctx(spf_zone({"example.com": "v=spf1 ptr ip4:10.0.0.0/7 ip4:198.51.0.0/12 ip4:1.2.3.999 -all"}))))
    assert status_of(c, "ptr") == "WARN"
    assert status_of(c, "broad_range") == "FAIL"
    assert status_of(c, "syntax") == "FAIL"


def test_services_and_own_ips_collected():
    recs = {"example.com": "v=spf1 ip4:192.0.2.10 include:sendgrid.net -all", "sendgrid.net": "v=spf1 -all"}
    c = run(spf.run(make_ctx(spf_zone(recs))))
    assert "SendGrid" in c.data["sending_services"]
    assert "192.0.2.10" not in c.data["own_ips"]  # documentation range is not global
    recs["example.com"] = "v=spf1 ip4:8.8.4.4 -all"
    c = run(spf.run(make_ctx(spf_zone(recs))))
    assert c.data["own_ips"] == ["8.8.4.4"]


def test_lookup_failure_is_error_not_fail():
    c = run(spf.run(make_ctx({}, fail=["example.com"])))
    assert c.status.value == "ERROR"


def test_effective_all_helper():
    node = spf.Node("x", "root", record="v=spf1 ~all")
    assert effective_all(node) == "~"


def test_a_terms_outside_the_domain_are_third_party_relays():
    recs = {"example.com": "v=spf1 a:mail.example.com a:relay.provider.test mx -all"}
    extra = {"mail.example.com": {"A": ["8.8.4.4"]}, "relay.provider.test": {"A": ["1.1.1.1"]},
             "mx.provider.test": {"A": ["9.9.9.9"]}}
    zone = spf_zone(recs, extra)
    zone["example.com"]["MX"] = ["10 mx.provider.test"]
    c = run(spf.run(make_ctx(zone)))
    assert c.data["own_ips"] == ["8.8.4.4"]
    assert {r["ip"]: r["host"] for r in c.data["relay_ips"]} == {"1.1.1.1": "relay.provider.test",
                                                                "9.9.9.9": "mx.provider.test"}


def test_macro_location_is_reported():
    recs = {"example.com": "v=spf1 include:_spf.vendor.test -all",
            "_spf.vendor.test": "v=spf1 exists:%{i}._spf.vendor.test -all"}
    c = run(spf.run(make_ctx(spf_zone(recs))))
    f = next(f for f in c.findings if f.id == "spf.macros")
    assert "included record _spf.vendor.test" in f.message and "own record" not in f.message
    assert c.data["macro_records"] == ["_spf.vendor.test"]
    recs["example.com"] = "v=spf1 include:%{ir}.%{d}.spf.test -all"
    c = run(spf.run(make_ctx(spf_zone(recs))))
    assert "the domain's own record" in next(f for f in c.findings if f.id == "spf.macros").message


def test_private_ranges_reported_once_per_record():
    recs = {"example.com": "v=spf1 ip4:10.0.0.1 ip4:172.16.0.0/16 ip4:192.168.1.1 -all"}
    c = run(spf.run(make_ctx(spf_zone(recs))))
    hits = [f for f in c.findings if f.id == "spf.private_range"]
    assert len(hits) == 1 and hits[0].message.startswith("3 private/reserved")
