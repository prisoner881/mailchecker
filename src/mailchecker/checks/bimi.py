"""BIMI (Brand Indicators for Message Identification).

* Record syntax and the DMARC-enforcement prerequisite.
* The logo (l=) validated against the official SVG Tiny Portable/Secure
  RELAX NG schema.
* The mark certificate (a=): expiry, BIMI key usage, domain coverage, and
  a chain validated against the root certificates of the Mark Verifying
  Authorities the BIMI Group lists. The logo embedded in the certificate is
  extracted, validated, and compared with the l= logo.
"""

from __future__ import annotations

import base64
import datetime as dt
import gzip
import re
import zlib
from functools import lru_cache
from importlib import resources

import httpx

from ..context import Ctx
from ..domains import org_domain
from ..models import CheckResult, Status

BIMI_RE = re.compile(r"^v=BIMI1\s*(;|$)", re.IGNORECASE)
EKU_BIMI = "1.3.6.1.5.5.7.3.31"
LOGOTYPE_EXT = "1.3.6.1.5.5.7.1.12"
MARK_TYPE_OID = "1.3.6.1.4.1.53087.1.13"
MAX_SVG = 32 * 1024
MAX_CHAIN = 6
# Mark types: VMCs carry a registered or government mark; CMCs a prior-use
# or modified registered mark.
CMC_MARK_TYPES = {"prior use mark", "modified registered mark"}


def parse(record: str) -> dict[str, str]:
    out = {}
    for part in record.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            out.setdefault(k.strip().lower(), v.strip())
    return out


# ---------------------------------------------------------------------------
# Logo validation
# ---------------------------------------------------------------------------

@lru_cache(maxsize=1)
def _schema():
    from lxml import etree

    with resources.files("mailchecker.data").joinpath("svg_tiny_ps.rng").open("rb") as fh:
        return etree.RelaxNG(etree.parse(fh))


def _hints(svg: str) -> list[str]:
    """Plain-language reasons for the most common schema failures."""
    hints = []
    head = svg[:4000]
    if not re.search(r'baseProfile\s*=\s*["\']tiny-ps["\']', head):
        hints.append('the root element lacks baseProfile="tiny-ps"')
    if not re.search(r"<title[\s>]", svg):
        hints.append("there is no <title> element")
    if re.search(r"<script", svg, re.IGNORECASE):
        hints.append("it contains script")
    if re.search(r"""(xlink:)?href\s*=\s*["']https?:""", svg, re.IGNORECASE) or re.search(r"<image[\s>]", svg):
        hints.append("it references external resources or embeds raster images")
    root = re.search(r"<svg[^>]*>", svg, re.DOTALL)
    if root and re.search(r"\s(x|y)\s*=", root.group(0)):
        hints.append("the root element has x=/y= attributes")
    if re.search(r"<animate|<set[\s>]", svg):
        hints.append("it contains animation")
    return hints


def validate_svg(data: bytes) -> tuple[bool, list[str], list[str]]:
    """Validate an SVG against SVG Tiny PS. Returns (valid, schema errors, hints)."""
    from lxml import etree

    parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False, huge_tree=False)
    try:
        doc = etree.fromstring(data, parser)
    except etree.XMLSyntaxError as e:
        return False, [f"not well-formed XML: {e}"[:200]], []
    schema = _schema()
    if schema.validate(doc):
        return True, [], []
    errors = []
    for err in schema.error_log:
        msg = err.message
        if msg not in errors:
            errors.append(msg)
    text = data.decode("utf-8", "replace")
    return False, errors[:5], _hints(text)


def svg_findings(c: CheckResult, data: bytes, prefix: str, what: str) -> None:
    valid, errors, hints = validate_svg(data)
    if valid:
        c.ok(f"{prefix}svg_valid", f"{what} conforms to SVG Tiny Portable/Secure")
        return
    msg = f"{what} does not conform to SVG Tiny Portable/Secure"
    if hints:
        msg += ": " + "; ".join(hints)
    c.fail(f"{prefix}svg_invalid", msg, "Schema errors: " + " | ".join(errors))


# ---------------------------------------------------------------------------
# Mark certificate
# ---------------------------------------------------------------------------

@lru_cache(maxsize=4)
def trusted_roots(extra_path: str = "") -> tuple:
    from cryptography import x509

    data = resources.files("mailchecker.data").joinpath("bimi_roots.pem").read_bytes()
    roots = list(x509.load_pem_x509_certificates(data))
    if extra_path:
        with open(extra_path, "rb") as fh:
            roots += x509.load_pem_x509_certificates(fh.read())
    return tuple(roots)


def _issued_by(cert, issuer) -> bool:
    if cert.issuer != issuer.subject:
        return False
    try:
        cert.verify_directly_issued_by(issuer)
        return True
    except Exception:  # noqa: BLE001 - bad signature, unsupported algorithm, name mismatch
        return False


def _cn(name) -> str:
    from cryptography.x509.oid import NameOID

    attrs = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    return attrs[0].value if attrs else name.rfc4514_string()


def validate_chain(certs: list, roots: tuple, now: dt.datetime | None = None) -> tuple[str | None, list[str]]:
    """Build a path from the leaf to a trusted root using the supplied
    intermediates. Returns (root common name or None, problems)."""
    from cryptography import x509

    now = now or dt.datetime.now(dt.timezone.utc)
    problems: list[str] = []
    current = certs[0]
    pool = list(certs[1:])
    for _ in range(MAX_CHAIN):
        root = next((r for r in roots if _issued_by(current, r)), None)
        if root is not None:
            if not root.not_valid_before_utc <= now <= root.not_valid_after_utc:
                problems.append(f"root {_cn(root.subject)} is outside its validity period")
            return _cn(root.subject), problems
        issuer = next((c for c in pool if c is not current and _issued_by(current, c)), None)
        if issuer is None:
            if current.issuer == current.subject:
                problems.append(f"chain ends at a self-signed certificate ({_cn(current.subject)}) that is not "
                                "a recognized BIMI root")
            else:
                problems.append(f"no certificate for the issuer {_cn(current.issuer)} (intermediate missing "
                                "from the a= file, or not a recognized BIMI authority)")
            return None, problems
        try:
            bc = issuer.extensions.get_extension_for_class(x509.BasicConstraints).value
            if not bc.ca:
                problems.append(f"{_cn(issuer.subject)} is not a CA certificate")
        except x509.ExtensionNotFound:
            problems.append(f"{_cn(issuer.subject)} has no basic constraints")
        if not issuer.not_valid_before_utc <= now <= issuer.not_valid_after_utc:
            problems.append(f"intermediate {_cn(issuer.subject)} is outside its validity period")
        pool.remove(issuer)
        current = issuer
    problems.append("certificate chain too long")
    return None, problems


def embedded_logo(cert) -> bytes | None:
    """The SVG carried in the RFC 3709 logotype extension (a gzip'd data: URI)."""
    for ext in cert.extensions:
        if ext.oid.dotted_string != LOGOTYPE_EXT:
            continue
        raw = ext.value.value
        m = re.search(rb"data:image/svg\+xml(?:;[a-z0-9=._-]+)*;base64,([A-Za-z0-9+/=]+)", raw)
        if not m:
            return None
        try:
            data = base64.b64decode(m.group(1))
        except ValueError:
            return None
        if data[:2] == b"\x1f\x8b":
            try:
                return gzip.decompress(data)
            except (OSError, EOFError, zlib.error):
                return None
        return data
    return None


def _norm_svg(b: bytes) -> bytes:
    return re.sub(rb"\s+", b"", b.strip())


def vmc_issues(pem: bytes, domain: str, roots: tuple) -> tuple[dict, list[tuple[str, str, str]], bytes | None]:
    """Returns (facts, [(status, id, message)], embedded logo bytes)."""
    from cryptography import x509

    issues: list[tuple[str, str, str]] = []
    try:
        certs = x509.load_pem_x509_certificates(pem)
    except Exception:  # noqa: BLE001
        return {}, [("FAIL", "vmc_parse", "certificate file at a= does not parse as PEM certificates")], None
    if not certs:
        return {}, [("FAIL", "vmc_parse", "no certificates in the a= file")], None
    leaf = certs[0]
    now = dt.datetime.now(dt.timezone.utc)
    exp = leaf.not_valid_after_utc
    info = {"subject": leaf.subject.rfc4514_string(), "issuer": leaf.issuer.rfc4514_string(),
            "expires": exp.isoformat(), "chain_length": len(certs)}
    mark = [a.value for a in leaf.subject if a.oid.dotted_string == MARK_TYPE_OID]
    if mark:
        info["mark_type"] = mark[0]
        info["certificate_type"] = "CMC" if str(mark[0]).lower() in CMC_MARK_TYPES else "VMC"

    if exp < now:
        issues.append(("FAIL", "vmc_expired", f"mark certificate expired on {exp.date()}"))
    elif (exp - now).days < 30:
        issues.append(("WARN", "vmc_expiring", f"mark certificate expires in {(exp - now).days} days"))
    if leaf.not_valid_before_utc > now:
        issues.append(("FAIL", "vmc_not_yet_valid", "mark certificate is not valid yet"))
    try:
        eku = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        if EKU_BIMI not in [o.dotted_string for o in eku]:
            issues.append(("FAIL", "vmc_eku", "certificate lacks the BIMI extended key usage"))
    except x509.ExtensionNotFound:
        issues.append(("FAIL", "vmc_eku", "certificate has no extended key usage"))
    try:
        san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names = [n.lower() for n in san.get_values_for_type(x509.DNSName)]
        info["domains"] = names
        if domain not in names and org_domain(domain) not in names:
            issues.append(("FAIL", "vmc_domain", f"certificate does not cover {domain}"))
    except x509.ExtensionNotFound:
        issues.append(("FAIL", "vmc_domain", "certificate has no subject alternative names"))

    root, problems = validate_chain(certs, roots, now)
    info["trust_anchor"] = root
    if root is None:
        issues.append(("FAIL", "vmc_untrusted", "certificate chain does not lead to a recognized BIMI mark "
                       "verifying authority: " + "; ".join(problems)))
    else:
        for p in problems:
            issues.append(("FAIL", "vmc_chain", f"certificate chain problem: {p}"))
        if not problems:
            issues.append(("PASS", "vmc_trusted", f"certificate chain validates to {root}, a recognized BIMI "
                           "mark verifying authority"))

    logo = embedded_logo(leaf)
    if LOGOTYPE_EXT not in [e.oid.dotted_string for e in leaf.extensions]:
        issues.append(("FAIL", "vmc_logotype", "certificate has no embedded logo (logotype extension)"))
    elif logo is None:
        issues.append(("FAIL", "vmc_logotype", "embedded logo in the certificate could not be decoded"))
    return info, issues, logo


async def _fetch(ctx: Ctx, url: str):
    """Returns (response, error, transient): transient errors (timeouts, dropped
    connections) say nothing definite about the remote site."""
    from ..http import TRANSIENT, get_with_retry

    try:
        r = await get_with_retry(ctx.http, url, web=True, timeout=15, follow_redirects=True)
        return r, "", False
    except TRANSIENT as e:
        return None, f"{type(e).__name__}: {e}"[:200], True
    except httpx.HTTPError as e:
        return None, f"{type(e).__name__}: {e}"[:200], False


async def run(ctx: Ctx) -> CheckResult:
    c = ctx.check("bimi")
    name = f"default._bimi.{ctx.domain}"
    ans = await ctx.dns.txt(name)
    if ans.failed:
        c.error("lookup_failed", f"BIMI lookup failed: {ans.describe_failure()}")
        return c
    recs = [r for r in ans.records if BIMI_RE.match(r.strip())]
    if not recs:
        c.info("missing", "No BIMI record (optional: shows a verified logo in supporting mailboxes)")
        c.data["record"] = ""
        return c
    if len(recs) > 1:
        c.fail("multiple", f"{len(recs)} BIMI records at {name}")
        return c
    record = recs[0].strip()
    tags = parse(record)
    c.data.update(record=record, logo=tags.get("l", ""), vmc=tags.get("a", ""))

    dm = ctx.data("dmarc")
    sp = dm.get("subdomain_policy")
    if not dm.get("enforcing") or dm.get("pct", 100) < 100 or sp == "none":
        c.fail("dmarc_required", "BIMI requires DMARC at enforcement (p=quarantine or reject, pct=100, "
               "sp not none); logos will not be shown")

    logo_url = tags.get("l", "")
    vmc_url = tags.get("a", "")
    if not logo_url and not vmc_url:
        c.info("declined", "BIMI record declines to publish a logo (empty l=)")
        return c

    logo_bytes: bytes | None = None
    if logo_url and not logo_url.lower().startswith("https://"):
        c.fail("logo_url", "l= must be an https:// URL")
    elif logo_url and not ctx.settings.passive:
        r, err, transient = await _fetch(ctx, logo_url)
        if r is None and transient:
            c.error("logo_fetch", "Logo could not be checked from here (timeout or dropped connection); the "
                    "server may be slow or blocking automated clients", err)
        elif r is None:
            c.fail("logo_fetch", "Logo could not be fetched", err)
        elif r.status_code != 200:
            c.fail("logo_fetch", f"Logo URL returned HTTP {r.status_code}")
        else:
            logo_bytes = r.content
            ctype = r.headers.get("content-type", "")
            if "svg" not in ctype.lower():
                c.warn("logo_type", f"Logo served as '{ctype}'; expected image/svg+xml")
            if len(logo_bytes) > MAX_SVG:
                c.warn("logo_size", f"Logo is {len(logo_bytes)} bytes; 32 KB is the recommended maximum")
            svg_findings(c, logo_bytes, "logo_", "Logo")

    if vmc_url.lower() == "self":
        c.info("a_self", "a=self: an early-draft BIMI value meaning no mark certificate (self-asserted logo)")
        vmc_url = ""
    if not vmc_url:
        c.info("no_vmc", "No mark certificate (a=): several large mailbox providers show logos only with one")
    elif not vmc_url.lower().startswith("https://"):
        c.fail("vmc_url", "a= must be an https:// URL")
    elif not ctx.settings.passive:
        r, err, transient = await _fetch(ctx, vmc_url)
        if r is None and transient:
            c.error("vmc_fetch", "Mark certificate could not be checked from here (timeout or dropped "
                    "connection)", err)
        elif r is None or r.status_code != 200:
            c.fail("vmc_fetch", "Mark certificate could not be fetched", err or f"HTTP {r.status_code}")
        else:
            try:
                roots = trusted_roots(ctx.settings.bimi_roots)
            except OSError as e:
                c.error("roots", f"Could not read the extra BIMI roots file: {e}")
                roots = trusted_roots("")
            info, issues, embedded = vmc_issues(r.content, ctx.domain, roots)
            c.data["vmc_certificate"] = info
            for st, i, m in issues:
                c.add(i, Status(st), m[:1].upper() + m[1:])
            if info.get("mark_type"):
                c.info("mark_type", f"{info.get('certificate_type')}: mark type '{info['mark_type']}'")
            if embedded is not None:
                svg_findings(c, embedded, "vmc_logo_", "Logo embedded in the certificate")
                if logo_bytes is not None:
                    same = _norm_svg(embedded) == _norm_svg(logo_bytes)
                    c.data["logo_matches_certificate"] = same
                    if same:
                        c.ok("logo_match", "The l= logo matches the logo in the certificate")
                    else:
                        c.warn("logo_mismatch", "The l= logo differs from the logo embedded in the certificate",
                               "Mailbox providers that use the certificate show its logo; update one to "
                               "match the other.")
    if not c.problems() and not any(f.status == Status.PASS for f in c.findings):
        c.ok("valid", "BIMI record looks valid")
    return c
