"""BIMI (Brand Indicators for Message Identification)."""

from __future__ import annotations

import datetime as dt
import re

import httpx

from ..context import Ctx
from ..domains import org_domain
from ..models import CheckResult

BIMI_RE = re.compile(r"^v=BIMI1\s*(;|$)", re.IGNORECASE)
EKU_BIMI = "1.3.6.1.5.5.7.3.31"
LOGOTYPE_EXT = "1.3.6.1.5.5.7.1.12"
MAX_SVG = 32 * 1024


def parse(record: str) -> dict[str, str]:
    out = {}
    for part in record.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            out.setdefault(k.strip().lower(), v.strip())
    return out


def svg_issues(svg: str) -> list[tuple[str, str, str]]:
    issues = []
    head = svg[:4000]
    if "<svg" not in head:
        return [("FAIL", "svg_not_svg", "logo is not an SVG document")]
    if not re.search(r'baseProfile\s*=\s*["\']tiny-ps["\']', head):
        issues.append(("FAIL", "svg_profile", "logo is not SVG Tiny Portable/Secure (baseProfile=\"tiny-ps\")"))
    if not re.search(r"<title[\s>]", svg):
        issues.append(("WARN", "svg_title", "logo has no <title> element (required by SVG Tiny PS)"))
    if re.search(r"<script", svg, re.IGNORECASE):
        issues.append(("FAIL", "svg_script", "logo contains script, which is forbidden"))
    if re.search(r"""(xlink:)?href\s*=\s*["']https?:""", svg, re.IGNORECASE):
        issues.append(("FAIL", "svg_external", "logo references external resources, which is forbidden"))
    root = re.search(r"<svg[^>]*>", svg, re.DOTALL)
    if root and re.search(r"\s(x|y)\s*=", root.group(0)):
        issues.append(("FAIL", "svg_xy", "root <svg> element has x=/y= attributes, which SVG Tiny PS forbids"))
    return issues


def vmc_issues(pem: bytes, domain: str) -> tuple[dict, list[tuple[str, str, str]]]:
    from cryptography import x509

    issues = []
    try:
        certs = x509.load_pem_x509_certificates(pem)
    except Exception:  # noqa: BLE001
        return {}, [("FAIL", "vmc_parse", "certificate file at a= does not parse as PEM certificates")]
    if not certs:
        return {}, [("FAIL", "vmc_parse", "no certificates in the a= file")]
    leaf = certs[0]
    now = dt.datetime.now(dt.timezone.utc)
    exp = leaf.not_valid_after_utc
    info = {"subject": leaf.subject.rfc4514_string(), "issuer": leaf.issuer.rfc4514_string(),
            "expires": exp.isoformat(), "chain_length": len(certs)}
    if exp < now:
        issues.append(("FAIL", "vmc_expired", f"mark certificate expired on {exp.date()}"))
    elif (exp - now).days < 30:
        issues.append(("WARN", "vmc_expiring", f"mark certificate expires in {(exp - now).days} days"))
    try:
        eku = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        if EKU_BIMI not in [o.dotted_string for o in eku]:
            issues.append(("FAIL", "vmc_eku", "certificate lacks the BIMI extended key usage"))
    except x509.ExtensionNotFound:
        issues.append(("FAIL", "vmc_eku", "certificate has no extended key usage"))
    if LOGOTYPE_EXT not in [e.oid.dotted_string for e in leaf.extensions]:
        issues.append(("WARN", "vmc_logotype", "certificate has no embedded logotype extension"))
    try:
        san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names = [n.lower() for n in san.get_values_for_type(x509.DNSName)]
        info["domains"] = names
        if domain not in names and org_domain(domain) not in names:
            issues.append(("FAIL", "vmc_domain", f"certificate does not cover {domain}"))
    except x509.ExtensionNotFound:
        issues.append(("FAIL", "vmc_domain", "certificate has no subject alternative names"))
    for i, cert in enumerate(certs[:-1]):
        if cert.issuer != certs[i + 1].subject:
            issues.append(("WARN", "vmc_chain", "certificate chain in the a= file is out of order or incomplete"))
            break
    return info, issues


async def _fetch(ctx: Ctx, url: str):
    try:
        r = await ctx.http.client.get(url, timeout=15, follow_redirects=True)
        return r, ""
    except httpx.HTTPError as e:
        return None, f"{type(e).__name__}: {e}"[:200]


async def run(ctx: Ctx) -> CheckResult:
    from ..models import Status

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

    logo = tags.get("l", "")
    if not logo:
        if not tags.get("a"):
            c.info("declined", "BIMI record declines to publish a logo (empty l=)")
            return c
    elif not logo.lower().startswith("https://"):
        c.fail("logo_url", "l= must be an https:// URL")
    elif not ctx.settings.passive:
        r, err = await _fetch(ctx, logo)
        if r is None:
            c.fail("logo_fetch", "Logo could not be fetched", err)
        elif r.status_code != 200:
            c.fail("logo_fetch", f"Logo URL returned HTTP {r.status_code}")
        else:
            ctype = r.headers.get("content-type", "")
            if "svg" not in ctype.lower():
                c.warn("logo_type", f"Logo served as '{ctype}'; expected image/svg+xml")
            if len(r.content) > MAX_SVG:
                c.warn("logo_size", f"Logo is {len(r.content)} bytes; 32 KB is the recommended maximum")
            for st, i, m in svg_issues(r.text):
                c.add(i, Status(st), m)

    vmc = tags.get("a", "")
    if not vmc:
        c.info("no_vmc", "No mark certificate (a=): several large mailbox providers show logos only with one")
    elif not vmc.lower().startswith("https://"):
        c.fail("vmc_url", "a= must be an https:// URL")
    elif not ctx.settings.passive:
        r, err = await _fetch(ctx, vmc)
        if r is None or r.status_code != 200:
            c.fail("vmc_fetch", "Mark certificate could not be fetched", err or f"HTTP {r.status_code}")
        else:
            info, issues = vmc_issues(r.content, ctx.domain)
            c.data["vmc_certificate"] = info
            for st, i, m in issues:
                c.add(i, Status(st), m)
            if info:
                c.info("vmc_issuer", f"Mark certificate issued by {info.get('issuer')}",
                       "Chain trust against the BIMI root store is not validated.")
    if not c.problems():
        c.ok("valid", "BIMI record and assets look valid")
    return c
