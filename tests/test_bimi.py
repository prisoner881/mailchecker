import base64
import datetime as dt
import gzip

import httpx
import pytest
import respx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from helpers import make_ctx, run, status_of

from mailchecker.checks import bimi
from mailchecker.checks.bimi import embedded_logo, trusted_roots, validate_chain, validate_svg, vmc_issues

GOOD_SVG = (b'<svg xmlns="http://www.w3.org/2000/svg" version="1.2" baseProfile="tiny-ps" viewBox="0 0 100 100">'
            b'<title>Example</title><circle cx="50" cy="50" r="40" fill="#c00"/></svg>')
BAD_SVG = (b'<svg xmlns="http://www.w3.org/2000/svg" version="1.2" viewBox="0 0 100 100" x="0">'
           b'<script>alert(1)</script></svg>')
NOW = dt.datetime.now(dt.timezone.utc)


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _ca(cn, key, issuer_name=None, issuer_key=None):
    b = (x509.CertificateBuilder().subject_name(_name(cn)).issuer_name(issuer_name or _name(cn))
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(NOW - dt.timedelta(days=10)).not_valid_after(NOW + dt.timedelta(days=3650))
         .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True))
    return b.sign(issuer_key or key, hashes.SHA256())


def _logotype(svg: bytes) -> bytes:
    uri = b"data:image/svg+xml;base64," + base64.b64encode(gzip.compress(svg))
    return b"\x30\x82\x00\x00" + uri  # opaque wrapper; the parser locates the data: URI


@pytest.fixture(scope="module")
def chain():
    root_key, int_key, leaf_key = (ec.generate_private_key(ec.SECP256R1()) for _ in range(3))
    root = _ca("Test BIMI Root", root_key)
    inter = _ca("Test BIMI Intermediate", int_key, root.subject, root_key)
    leaf = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Example Mark"),
                                     x509.NameAttribute(x509.ObjectIdentifier(bimi.MARK_TYPE_OID),
                                                        "Registered Mark")]))
            .issuer_name(inter.subject).public_key(leaf_key.public_key()).serial_number(1)
            .not_valid_before(NOW - dt.timedelta(days=1)).not_valid_after(NOW + dt.timedelta(days=200))
            .add_extension(x509.ExtendedKeyUsage([x509.ObjectIdentifier(bimi.EKU_BIMI)]), False)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("example.com")]), False)
            .add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier(bimi.LOGOTYPE_EXT),
                                                      _logotype(GOOD_SVG)), False)
            .sign(int_key, hashes.SHA256()))
    pem = b"".join(c.public_bytes(serialization.Encoding.PEM) for c in (leaf, inter))
    return {"root": root, "inter": inter, "leaf": leaf, "pem": pem,
            "root_pem": root.public_bytes(serialization.Encoding.PEM)}


def test_svg_schema_validation():
    assert validate_svg(GOOD_SVG) == (True, [], [])
    ok, errors, hints = validate_svg(BAD_SVG)
    assert not ok and errors
    assert any("baseProfile" in h for h in hints) and any("script" in h for h in hints)
    assert validate_svg(b"<svg")[0] is False  # not well-formed


def test_svg_parser_does_not_expand_entities():
    evil = (b'<?xml version="1.0"?><!DOCTYPE svg [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
            b'<svg xmlns="http://www.w3.org/2000/svg" version="1.2" baseProfile="tiny-ps"><title>&x;</title></svg>')
    ok, errors, _ = validate_svg(evil)
    assert "root:" not in " ".join(errors)


def test_bundled_roots_load():
    roots = trusted_roots("")
    assert len(roots) >= 5
    assert all(r.issuer == r.subject for r in roots)


def test_chain_to_custom_root_and_untrusted_with_bundled_roots(chain):
    certs = [chain["leaf"], chain["inter"]]
    anchor, problems = validate_chain(certs, (chain["root"],))
    assert anchor == "Test BIMI Root" and problems == []
    anchor, problems = validate_chain(certs, trusted_roots(""))
    assert anchor is None and "not a recognized BIMI authority" in problems[0]
    anchor, problems = validate_chain([chain["leaf"]], (chain["root"],))  # intermediate missing
    assert anchor is None and "intermediate missing" in problems[0]


def test_vmc_facts_and_embedded_logo(chain):
    info, issues, logo = vmc_issues(chain["pem"], "example.com", (chain["root"],))
    assert logo == GOOD_SVG == embedded_logo(chain["leaf"])
    assert info["certificate_type"] == "VMC" and info["trust_anchor"] == "Test BIMI Root"
    ids = {i for _, i, _ in issues}
    assert "vmc_trusted" in ids and "vmc_domain" not in ids and "vmc_eku" not in ids
    _, issues, _ = vmc_issues(chain["pem"], "other.test", (chain["root"],))
    assert "vmc_domain" in {i for _, i, _ in issues}


@respx.mock
def test_full_check_with_extra_root_and_logo_mismatch(chain, tmp_path):
    roots = tmp_path / "roots.pem"
    roots.write_bytes(chain["root_pem"])
    respx.get("https://example.com/logo.svg").mock(return_value=httpx.Response(
        200, content=GOOD_SVG.replace(b"#c00", b"#00c"), headers={"content-type": "image/svg+xml"}))
    respx.get("https://example.com/vmc.pem").mock(return_value=httpx.Response(200, content=chain["pem"]))
    ctx = make_ctx({"default._bimi.example.com": {
        "TXT": ["v=BIMI1; l=https://example.com/logo.svg; a=https://example.com/vmc.pem"]}},
        bimi_roots=str(roots))
    ctx.check("dmarc").data.update(enforcing=True, pct=100)
    c = run(bimi.run(ctx))
    assert status_of(c, "logo_svg_valid") == "PASS"
    assert status_of(c, "vmc_trusted") == "PASS"
    assert status_of(c, "logo_mismatch") == "WARN"
    assert c.data["vmc_certificate"]["mark_type"] == "Registered Mark"


@respx.mock
def test_untrusted_issuer_and_dmarc_prerequisite(chain):
    respx.get("https://example.com/vmc.pem").mock(return_value=httpx.Response(200, content=chain["pem"]))
    ctx = make_ctx({"default._bimi.example.com": {"TXT": ["v=BIMI1; l=; a=https://example.com/vmc.pem"]}})
    ctx.check("dmarc").data.update(enforcing=False)
    c = run(bimi.run(ctx))
    assert status_of(c, "vmc_untrusted") == "FAIL"
    assert status_of(c, "dmarc_required") == "FAIL"


def test_real_published_vmc_chains_to_bundled_root():
    """A real mark certificate (public, published at its owner's a= URL),
    validated at a fixed date so the test outlives the certificate."""
    from pathlib import Path

    pem = (Path(__file__).parent / "fixtures" / "vmc_real_sample.pem").read_bytes()
    certs = x509.load_pem_x509_certificates(pem)
    anchor, problems = validate_chain(certs, trusted_roots(""), now=dt.datetime(2026, 11, 28, tzinfo=dt.timezone.utc))
    assert anchor and "Verified Mark Root" in anchor and problems == []
    assert embedded_logo(certs[0]).lstrip().startswith(b"<")


@respx.mock
def test_logo_timeout_is_error_not_fail(monkeypatch):
    import asyncio as _a

    async def no_sleep(*a, **k):
        return None

    monkeypatch.setattr(_a, "sleep", no_sleep)
    route = respx.get("https://example.com/logo.svg").mock(side_effect=httpx.ReadTimeout("slow"))
    ctx = make_ctx({"default._bimi.example.com": {"TXT": ["v=BIMI1; l=https://example.com/logo.svg"]}})
    ctx.check("dmarc").data.update(enforcing=True, pct=100)
    c = run(bimi.run(ctx))
    assert status_of(c, "logo_fetch") == "ERROR" and route.call_count == 2  # retried once


def test_a_equals_self_means_no_certificate():
    ctx = make_ctx({"default._bimi.example.com": {"TXT": ["v=BIMI1; l=https://example.com/logo.svg;a=self;"]}},
                   passive=True)
    ctx.check("dmarc").data.update(enforcing=True, pct=100)
    c = run(bimi.run(ctx))
    assert status_of(c, "vmc_url") is None
    assert status_of(c, "a_self") == "INFO" and status_of(c, "no_vmc") == "INFO"
