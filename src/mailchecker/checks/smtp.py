"""SMTP probes of the MX hosts on port 25: connection, banner, EHLO
extensions, STARTTLS and certificate, VRFY, and (opt-in) open relay.

The open-relay probe never sends DATA: it stops at RCPT TO, resets the
transaction and quits, so no message is ever delivered.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import socket
import ssl
import time

from ..context import Ctx
from ..dns import is_public_ip
from ..models import CheckResult

PORT = 25


class SmtpError(Exception):
    pass


class Session:
    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, timeout: float):
        self.reader = reader
        self.writer = writer
        self.timeout = timeout
        self.transcript: list[str] = []

    async def reply(self) -> tuple[int, list[str]]:
        lines = []
        while True:
            raw = await asyncio.wait_for(self.reader.readline(), self.timeout)
            if not raw:
                raise SmtpError("connection closed by server")
            line = raw.decode("utf-8", "replace").rstrip("\r\n")
            self.transcript.append("S: " + line)
            lines.append(line[4:] if len(line) > 3 else "")
            if len(line) < 4 or line[3] != "-":
                try:
                    return int(line[:3]), lines
                except ValueError as e:
                    raise SmtpError(f"malformed reply: {line[:60]}") from e

    async def cmd(self, line: str) -> tuple[int, list[str]]:
        self.transcript.append("C: " + line)
        self.writer.write((line + "\r\n").encode())
        await self.writer.drain()
        return await self.reply()

    async def close(self) -> None:
        try:
            self.writer.write(b"QUIT\r\n")
            await asyncio.wait_for(self.writer.drain(), 3)
        except Exception:  # noqa: BLE001
            pass
        try:
            self.writer.close()
            await asyncio.wait_for(self.writer.wait_closed(), 3)
        except Exception:  # noqa: BLE001
            pass


def parse_ehlo(lines: list[str]) -> dict[str, str]:
    exts = {}
    for line in lines[1:]:
        parts = line.split(None, 1)
        if parts:
            exts[parts[0].upper()] = parts[1] if len(parts) > 1 else ""
    return exts


def cert_facts(der: bytes | None, host: str) -> dict:
    if not der:
        return {}
    from cryptography import x509

    try:
        cert = x509.load_der_x509_certificate(der)
    except Exception:  # noqa: BLE001
        return {"parse_error": True}
    try:
        names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(
            x509.DNSName)
    except x509.ExtensionNotFound:
        names = []
    now = dt.datetime.now(dt.timezone.utc)
    exp = cert.not_valid_after_utc
    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "self_signed": cert.issuer == cert.subject,
        "not_after": exp.isoformat(),
        "days_left": (exp - now).days,
        "names": [n.lower() for n in names],
        "name_match": any(_name_match(host, n) for n in names),
    }


def _name_match(host: str, pattern: str) -> bool:
    host, pattern = host.lower().rstrip("."), pattern.lower().rstrip(".")
    if pattern.startswith("*."):
        rest = pattern[2:]
        return host.endswith("." + rest) and "." not in host[: -len(rest) - 1]
    return host == pattern


async def _open(ip: str, timeout: float, port: int = PORT) -> tuple[Session, float]:
    t0 = time.monotonic()
    reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
    return Session(reader, writer, timeout), (time.monotonic() - t0) * 1000


async def egress_ok(ctx: Ctx) -> tuple[bool, str]:
    """Can this host reach port 25 on the internet at all? Tested once per run."""
    run = ctx.run
    async with run.smtp_egress_lock:
        if run.smtp_egress is None:
            canary = ctx.settings.smtp_canary
            if not canary:
                run.smtp_egress = (True, "not tested")
            else:
                # IPv4, like the MX probes: a host with an IPv6 address but no
                # working IPv6 route would otherwise hang on the IPv6 address.
                family = 0 if ctx.settings.ipv6 else socket.AF_INET
                try:
                    _, w = await asyncio.wait_for(
                        asyncio.open_connection(canary, ctx.settings.smtp_port, family=family,
                                                happy_eyeballs_delay=0.25), 10)
                    w.close()
                    run.smtp_egress = (True, f"reached {canary}:25")
                except Exception as e:  # noqa: BLE001
                    run.smtp_egress = (False, f"could not reach {canary}:25 ({type(e).__name__})")
        return run.smtp_egress


async def _starttls(sess: Session, host: str, verify: bool) -> dict:
    sctx = ssl.create_default_context()
    if not verify:
        sctx.check_hostname = False
        sctx.verify_mode = ssl.CERT_NONE
    code, lines = await sess.cmd("STARTTLS")
    if code != 220:
        return {"ok": False, "error": f"STARTTLS refused: {code} {' '.join(lines)[:80]}"}
    await asyncio.wait_for(sess.writer.start_tls(sctx, server_hostname=host), sess.timeout)
    sslobj = sess.writer.get_extra_info("ssl_object")
    der = sslobj.getpeercert(binary_form=True) if sslobj else None
    return {"ok": True, "version": sslobj.version() if sslobj else None,
            "cipher": sslobj.cipher()[0] if sslobj and sslobj.cipher() else None,
            "verified": verify, "cert": cert_facts(der, host)}


async def _ehlo(sess: Session, helo: str) -> tuple[bool, dict]:
    code, lines = await sess.cmd(f"EHLO {helo}")
    if code == 250:
        return True, parse_ehlo(lines)
    code, _ = await sess.cmd(f"HELO {helo}")
    return code == 250, {}


async def _relay(ctx: Ctx, sess: Session) -> list[dict]:
    s = ctx.settings
    local, _, ext = s.relay_to.partition("@")
    variants = [
        ("plain", f"<{s.relay_to}>"),
        ("percent_hack", f"<{local}%{ext}@{ctx.domain}>"),
        ("source_route", f"<@{ctx.domain}:{s.relay_to}>"),
        ("quoted_local", f'<"{s.relay_to}"@{ctx.domain}>'),
        ("bang_path", f"<{ext}!{local}@{ctx.domain}>"),
    ]
    out = []
    for name, rcpt in variants:
        await sess.cmd("RSET")
        code, lines = await sess.cmd(f"MAIL FROM:<{s.relay_from}>")
        if code != 250:
            out.append({"variant": name, "rcpt": rcpt, "result": "sender_rejected", "code": code,
                        "reply": " ".join(lines)[:120]})
            break
        code, lines = await sess.cmd(f"RCPT TO:{rcpt}")
        out.append({"variant": name, "rcpt": rcpt, "result": "accepted" if code in (250, 251) else "rejected",
                    "code": code, "reply": " ".join(lines)[:120]})
    await sess.cmd("RSET")
    return out


async def probe(ctx: Ctx, host: str, ip: str) -> dict:
    s = ctx.settings
    helo = s.effective_helo()
    res: dict = {"host": host, "ip": ip, "connected": False}
    try:
        sess, ms = await _open(ip, s.smtp_timeout, s.smtp_port)
    except asyncio.TimeoutError:
        res["error"] = "connection timed out"
        return res
    except OSError as e:
        res["error"] = f"connection failed: {e.strerror or type(e).__name__}"
        return res
    res.update(connected=True, connect_ms=round(ms))
    try:
        t0 = time.monotonic()
        code, lines = await sess.reply()
        res["banner_ms"] = round((time.monotonic() - t0) * 1000)
        res["banner_code"] = code
        res["banner"] = " ".join(lines)[:200]
        if code != 220:
            return res
        ok, exts = await _ehlo(sess, helo)
        res["ehlo"] = ok
        res["extensions"] = sorted(exts)
        auth = exts.get("AUTH", "").upper().split()
        res["auth_before_tls"] = [m for m in auth if m in ("PLAIN", "LOGIN")]
        res["starttls_offered"] = "STARTTLS" in exts
        if res["starttls_offered"]:
            try:
                res["tls"] = await _starttls(sess, host, verify=True)
            except ssl.SSLCertVerificationError as e:
                await sess.close()
                res["tls_verify_error"] = e.verify_message or str(e)
                sess, _ = await _open(ip, s.smtp_timeout, s.smtp_port)
                await sess.reply()
                await _ehlo(sess, helo)
                res["tls"] = await _starttls(sess, host, verify=False)
            except (ssl.SSLError, SmtpError, asyncio.TimeoutError, OSError) as e:
                res["tls"] = {"ok": False, "error": f"TLS handshake failed: {type(e).__name__}: {e}"[:160]}
            if res["tls"].get("ok"):
                await _ehlo(sess, helo)
        code, lines = await sess.cmd("VRFY postmaster")
        res["vrfy_code"] = code
        if s.relay_test:
            t0 = time.monotonic()
            res["relay"] = await _relay(ctx, sess)
            res["transaction_ms"] = round((time.monotonic() - t0) * 1000)
    except asyncio.TimeoutError:
        res["error"] = "server stopped responding (timeout)"
    except (SmtpError, OSError, ssl.SSLError) as e:
        res["error"] = f"{type(e).__name__}: {e}"[:160]
    finally:
        await sess.close()
        res["transcript"] = sess.transcript[-40:]
    return res


async def run(ctx: Ctx) -> CheckResult:
    c = ctx.check("smtp")
    s = ctx.settings
    if ctx.report.mail_profile not in ("active", "implicit_mx"):
        return c.skip("domain receives no mail")
    if not s.smtp or s.passive:
        return c.skip("SMTP probes switched off" + (" (--passive)" if s.passive else ""))
    # The port-25 test only explains failures; it never stops the probes.
    egress, why = await egress_ok(ctx)

    mx = ctx.data("mx")
    hosts = (mx.get("hosts") or [])[: s.max_mx]
    host_ips = mx.get("host_ips") or {}
    targets = []
    for h in hosts:
        ips = [i for i in host_ips.get(h, []) if is_public_ip(i)]
        v4 = [i for i in ips if ":" not in i]
        v6 = [i for i in ips if ":" in i]
        if v4:
            targets.append((h, v4[0]))
        if s.ipv6 and v6:
            targets.append((h, v6[0]))
        elif not v4 and v6:
            targets.append((h, v6[0]))
    if not targets:
        return c.skip("no MX host with a public address to probe")

    results = await asyncio.gather(*(probe(ctx, h, ip) for h, ip in targets))
    c.data["hosts"] = results

    reachable = [r for r in results if r.get("banner_code") == 220]
    unreachable = [r for r in results if not r["connected"]]
    if not egress and len(unreachable) == len(results):
        # Nothing answered, and neither did the test host: the problem is most
        # likely on this side, so don't blame the domain's servers.
        c.error("egress_blocked", "No connection on port 25 to the MX hosts or to the port-25 test host; "
                "outbound port 25 is probably blocked from this host, so SMTP results are unavailable",
                f"{why}. MX attempts: " + "; ".join(f"{r['host']}: {r.get('error')}" for r in results))
        c.confidence = "low"
        return c
    for r in unreachable:
        c.warn("unreachable", f"{r['host']} ({r['ip']}): {r.get('error')}")
    if unreachable and len(unreachable) == len(results):
        c.fail("all_unreachable", "No MX host accepted a connection on port 25; the domain cannot receive mail")
    ptrs = {e["ip"]: e["ptr"] for e in mx.get("reverse_dns") or []}
    for r in results:
        if not r["connected"]:
            continue
        label = f"{r['host']} ({r['ip']})"
        if r.get("error"):
            c.warn("session_error", f"{label}: {r['error']}")
        code = r.get("banner_code")
        if code and code != 220:
            c.fail("banner_code", f"{label} greeted with {code} instead of 220: {r.get('banner', '')[:100]}",
                   "A 554 greeting can also mean this host's own address is blocked by the server.")
            continue
        if r.get("banner_ms", 0) > 10000:
            c.warn("slow_banner", f"{label} took {r['banner_ms'] / 1000:.1f}s to send its greeting")
        banner_host = (r.get("banner") or "").split(" ", 1)[0].lower().rstrip(".")
        if banner_host and ptrs.get(r["ip"]) and banner_host not in ptrs[r["ip"]]:
            c.info("banner_ptr", f"{label} greeting names '{banner_host}', which differs from its reverse DNS "
                   f"({', '.join(ptrs[r['ip']])})")
        if code == 220 and not r.get("starttls_offered") and not r.get("error"):
            c.fail("no_starttls", f"{label} does not offer STARTTLS: mail to it travels unencrypted")
        if r.get("auth_before_tls"):
            c.warn("auth_plaintext", f"{label} offers {'/'.join(r['auth_before_tls'])} authentication before "
                   "TLS; credentials could be sent in clear text")
        tls = r.get("tls") or {}
        if r.get("starttls_offered") and tls and not tls.get("ok"):
            c.fail("tls_failed", f"{label}: {tls.get('error')}")
        if tls.get("ok"):
            cert = tls.get("cert") or {}
            if tls.get("version") in ("TLSv1", "TLSv1.1", "SSLv3"):
                c.warn("old_tls", f"{label} negotiates {tls['version']}; TLS 1.2 or later is expected")
            if r.get("tls_verify_error"):
                c.warn("cert_invalid", f"{label} certificate does not validate: {r['tls_verify_error']}",
                       "Opportunistic TLS still encrypts, but MTA-STS and DANE senders will refuse it.")
            if cert.get("days_left") is not None:
                if cert["days_left"] < 0:
                    c.warn("cert_expired", f"{label} certificate expired {-cert['days_left']} days ago")
                elif cert["days_left"] < 14:
                    c.warn("cert_expiring", f"{label} certificate expires in {cert['days_left']} days")
        if r.get("vrfy_code") == 250:
            c.warn("vrfy", f"{label} answers VRFY: mailbox names can be enumerated")
        relay = r.get("relay") or []
        accepted = [v for v in relay if v["result"] == "accepted"]
        if any(v["variant"] == "plain" for v in accepted):
            c.fail("open_relay", f"{label} is an OPEN RELAY: it accepted a recipient at an outside domain "
                   f"from an outside sender ({s.relay_from} -> {s.relay_to})",
                   "Checked at RCPT TO only; no message was sent.")
        elif accepted:
            c.warn("relay_variant", f"{label} accepted relay-style recipient(s): "
                   f"{', '.join(v['variant'] for v in accepted)}; confirm manually whether it relays them",
                   "Some servers accept any recipient at RCPT and bounce later, which is not a relay.")
        if relay and relay[0]["result"] == "sender_rejected":
            c.info("relay_inconclusive", f"{label}: relay test inconclusive, the probe sender was rejected "
                   f"({relay[0]['code']}); try --relay-from with an address at a real domain")
        elif relay and not accepted:
            c.ok("not_relay", f"{label} is not an open relay")
    if reachable and not any(f.status.rank >= 4 for f in c.findings):
        c.ok("valid", f"{len(reachable)} MX host(s) accept connections and offer valid STARTTLS")
    return c
