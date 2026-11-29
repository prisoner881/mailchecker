"""MTA-STS (RFC 8461) and TLS-RPT (RFC 8460)."""

from __future__ import annotations

import datetime as dt
import re
import ssl

import httpx

from ..context import Ctx
from ..http import peer_certificate
from ..models import CheckResult

STS_RE = re.compile(r"^v=STSv1\s*(;|$)", re.IGNORECASE)
RPT_RE = re.compile(r"^v=TLSRPTv1\s*(;|$)", re.IGNORECASE)
ID_RE = re.compile(r"^[A-Za-z0-9]{1,32}$")
MAX_AGE_LIMIT = 31557600
MIN_MAX_AGE = 86400
MAX_POLICY_BYTES = 64 * 1024


def receives_mail(ctx: Ctx) -> bool:
    return ctx.report.mail_profile in ("active", "implicit_mx")


def parse_kv(record: str) -> dict[str, str]:
    out = {}
    for part in record.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            out.setdefault(k.strip().lower(), v.strip())
    return out


def parse_policy(text: str) -> tuple[dict[str, str], list[str], list[str]]:
    """Returns (fields, mx patterns, malformed lines)."""
    fields: dict[str, str] = {}
    mx: list[str] = []
    bad: list[str] = []
    for line in re.split(r"\r?\n", text):
        if not line.strip():
            continue
        if ":" not in line:
            bad.append(line)
            continue
        k, v = line.split(":", 1)
        k, v = k.strip().lower(), v.strip()
        if k == "mx":
            mx.append(v.lower().rstrip("."))
        else:
            fields.setdefault(k, v)
    return fields, mx, bad


def mx_matches(host: str, pattern: str) -> bool:
    """RFC 8461 3.2: a leading '*.' matches exactly one label."""
    host, pattern = host.lower().rstrip("."), pattern.lower().rstrip(".")
    if pattern.startswith("*."):
        suffix = pattern[1:]
        return host.endswith(suffix) and "." not in host[: -len(suffix)] and len(host) > len(suffix)
    return host == pattern


def _cert_days_left(cert: dict | None) -> int | None:
    if not cert or "notAfter" not in cert:
        return None
    try:
        exp = dt.datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), dt.timezone.utc)
    except (ValueError, OverflowError):
        return None
    return (exp - dt.datetime.now(dt.timezone.utc)).days


async def run(ctx: Ctx) -> CheckResult:
    c = ctx.check("mta_sts")
    if not receives_mail(ctx):
        return c.skip("domain receives no mail")
    ans = await ctx.dns.txt(f"_mta-sts.{ctx.domain}")
    if ans.failed:
        c.error("lookup_failed", f"_mta-sts lookup failed: {ans.describe_failure()}")
        return c
    recs = [r for r in ans.records if STS_RE.match(r.strip())]
    if not recs:
        c.warn("missing", "No MTA-STS policy: senders cannot require TLS, so inbound mail can be downgraded "
               "to plaintext by an attacker on the path")
        c.data.update(record="", mode=None)
        return c
    if len(recs) > 1:
        c.fail("multiple", f"{len(recs)} MTA-STS records; senders treat this as no policy (RFC 8461 3.1)")
        return c
    record = recs[0].strip()
    kv = parse_kv(record)
    if not record.startswith("v=STSv1"):
        c.fail("version", "Record must start with 'v=STSv1' (case-sensitive)")
    sts_id = kv.get("id", "")
    if not sts_id:
        c.fail("no_id", "MTA-STS record has no id= field; senders ignore it")
    elif not ID_RE.match(sts_id):
        c.fail("bad_id", f"id={sts_id} must be 1-32 letters and digits")
    c.data.update(record=record, id=sts_id)

    if ctx.settings.passive:
        c.info("policy_not_fetched", "Policy file not fetched (--passive)")
        return c

    url = f"https://mta-sts.{ctx.domain}/.well-known/mta-sts.txt"
    c.data["policy_url"] = url
    host = f"mta-sts.{ctx.domain}"
    ips, answers = await ctx.dns.addresses(host)
    if not ips and not any(a.failed for a in answers):
        target = next((a.cname for a in answers if a.cname), "")
        c.fail("policy_host_missing", f"Policy host {host} does not resolve"
               + (f": it is a CNAME to {target}, which has no address" if target else ""),
               "Senders cannot fetch the policy, so MTA-STS is not in effect. Publish the policy host, or remove "
               "the _mta-sts record.")
        return c
    try:
        from ..http import get_with_retry

        r = await get_with_retry(ctx.http, url, timeout=15)
    except httpx.ProxyError as e:
        c.error("policy_fetch", "Policy could not be fetched through the local HTTPS proxy", str(e)[:200])
        return c
    except (httpx.TimeoutException, httpx.RemoteProtocolError, httpx.ReadError) as e:
        c.error("policy_fetch", f"Policy could not be checked from here ({type(e).__name__}, after a retry); "
                "the host may be slow or blocking automated clients", str(e)[:200])
        return c
    except httpx.ConnectError as e:
        msg = str(e)
        if "CERTIFICATE_VERIFY_FAILED" in msg or "certificate verify failed" in msg.lower():
            m = re.search(r"certificate verify failed: ([^(]+)", msg)
            reason = m.group(1).strip() if m else "it does not validate"
            c.fail("policy_cert", f"Policy host certificate for mta-sts.{ctx.domain} is invalid ({reason}); "
                   "senders ignore the policy", msg[:200])
        else:
            c.fail("policy_unreachable", f"Policy host mta-sts.{ctx.domain} is unreachable", msg[:200])
        return c
    except httpx.HTTPError as e:
        c.fail("policy_fetch", f"Fetching the policy failed: {type(e).__name__}", str(e)[:200])
        return c
    if 300 <= r.status_code < 400:
        c.fail("policy_redirect", f"Policy URL redirects (HTTP {r.status_code}); RFC 8461 forbids following "
               "redirects, so senders get no policy", r.headers.get("location", ""))
        return c
    if r.status_code != 200:
        c.fail("policy_status", f"Policy URL returned HTTP {r.status_code}")
        return c
    ctype = r.headers.get("content-type", "")
    if not ctype.lower().startswith("text/plain"):
        c.fail("policy_content_type", f"Policy served as '{ctype or 'no content type'}'; it must be text/plain")
    if len(r.content) > MAX_POLICY_BYTES:
        c.warn("policy_size", f"Policy is {len(r.content)} bytes; senders may refuse policies over 64 KB")
    days = _cert_days_left(peer_certificate(r))
    if days is not None:
        c.data["policy_cert_days_left"] = days
        if days < 14:
            c.warn("policy_cert_expiring", f"Policy host certificate expires in {days} days")

    fields, patterns, bad = parse_policy(r.text)
    for b in bad:
        c.fail("policy_syntax", f"Malformed policy line '{b[:60]}'")
    version = fields.get("version")
    mode = fields.get("mode", "")
    max_age = fields.get("max_age")
    if version != "STSv1":
        c.fail("policy_version", f"Policy version is '{version}'; must be STSv1")
    if mode not in ("enforce", "testing", "none"):
        c.fail("policy_mode", f"Invalid or missing mode '{mode}'")
    elif mode == "testing":
        c.warn("mode_testing", "mode: testing; TLS failures are reported but mail is still delivered without TLS")
    elif mode == "none":
        c.warn("mode_none", "mode: none; the policy is withdrawn and provides no protection")
    else:
        c.ok("mode_enforce", "mode: enforce; senders require valid TLS to the listed MX hosts")
    if max_age is None:
        c.fail("policy_max_age", "Policy has no max_age")
    else:
        try:
            age = int(max_age)
            if age < 0 or age > MAX_AGE_LIMIT:
                c.fail("policy_max_age", f"max_age {age} is outside 0-{MAX_AGE_LIMIT}")
            elif age < MIN_MAX_AGE:
                c.warn("short_max_age", f"max_age {age}s is under a day; the policy gives little protection "
                       "between fetches (weeks are recommended)")
        except ValueError:
            c.fail("policy_max_age", f"max_age '{max_age}' is not an integer")
    if mode in ("enforce", "testing") and not patterns:
        c.fail("policy_no_mx", "Policy lists no mx: patterns")
    hosts = ctx.data("mx").get("hosts") or []
    uncovered = [h for h in hosts if patterns and not any(mx_matches(h, p) for p in patterns)]
    if uncovered:
        msg = f"MX host(s) not covered by the policy: {', '.join(uncovered)}"
        if mode == "enforce":
            c.fail("mx_uncovered", msg + "; enforcing senders will refuse to deliver to them")
        else:
            c.warn("mx_uncovered", msg)
    c.data.update(mode=mode or None, max_age=max_age, mx_patterns=patterns, uncovered_mx=uncovered)
    return c


async def run_tls_rpt(ctx: Ctx) -> CheckResult:
    c = ctx.check("tls_rpt")
    if not receives_mail(ctx):
        return c.skip("domain receives no mail")
    ans = await ctx.dns.txt(f"_smtp._tls.{ctx.domain}")
    if ans.failed:
        c.error("lookup_failed", f"_smtp._tls lookup failed: {ans.describe_failure()}")
        return c
    recs = [r for r in ans.records if RPT_RE.match(r.strip())]
    has_sts = bool(ctx.data("mta_sts").get("record"))
    if not recs:
        if has_sts:
            c.warn("missing", "No TLS-RPT record: MTA-STS is published but TLS delivery failures go unreported")
        else:
            c.info("missing", "No TLS-RPT record (reports of TLS delivery failures)")
        c.data["record"] = ""
        return c
    if len(recs) > 1:
        c.fail("multiple", f"{len(recs)} TLS-RPT records; senders ignore them all (RFC 8460 3)")
        return c
    record = recs[0].strip()
    kv = parse_kv(record)
    rua = kv.get("rua", "")
    if not rua:
        c.fail("no_rua", "TLS-RPT record has no rua= destination")
    else:
        for uri in [u.strip() for u in rua.split(",") if u.strip()]:
            if not re.match(r"^(mailto:[^@\s]+@[^@\s]+|https://\S+)$", uri, re.IGNORECASE):
                c.fail("bad_rua", f"rua destination '{uri}' must be a mailto: or https: URI")
    if not c.problems():
        c.ok("valid", "TLS-RPT record is valid")
    c.data.update(record=record, rua=rua)
    return c
