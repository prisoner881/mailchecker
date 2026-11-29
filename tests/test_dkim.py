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
