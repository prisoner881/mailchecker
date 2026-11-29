import asyncio
import datetime as dt
import ssl

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from helpers import make_ctx, status_of

from mailchecker.checks import smtp


@pytest.fixture(scope="module")
def cert_files(tmp_path_factory):
    d = tmp_path_factory.mktemp("tls")
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "mx.example.com")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=5))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("mx.example.com")]), False)
            .sign(key, hashes.SHA256()))
    (d / "c.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (d / "k.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                serialization.NoEncryption()))
    return str(d / "c.pem"), str(d / "k.pem")


def make_server(cert_files, starttls=True, open_relay=False, vrfy=252):
    sctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    sctx.load_cert_chain(*cert_files)

    async def handle(reader, writer):
        def send(s):
            writer.write((s + "\r\n").encode())

        send("220 mx.example.com ESMTP test")
        await writer.drain()
        while True:
            line = await reader.readline()
            if not line:
                break
            cmd = line.decode().strip().upper()
            if cmd.startswith("EHLO"):
                send("250-mx.example.com")
                if starttls and writer.get_extra_info("ssl_object") is None:
                    send("250-STARTTLS")
                send("250 SIZE 1000000")
            elif cmd.startswith("HELO"):
                send("250 mx.example.com")
            elif cmd == "STARTTLS":
                send("220 ready")
                await writer.drain()
                await writer.start_tls(sctx)
                continue
            elif cmd.startswith("MAIL FROM"):
                send("250 ok")
            elif cmd.startswith("RCPT TO"):
                send("250 ok" if open_relay and "EXAMPLE.NET>" in cmd and "@EXAMPLE.COM" not in cmd
                     else "550 relay denied")
            elif cmd.startswith("VRFY"):
                send(f"{vrfy} maybe")
            elif cmd == "RSET":
                send("250 ok")
            elif cmd == "QUIT":
                send("221 bye")
                await writer.drain()
                break
            else:
                send("502 no")
            await writer.drain()
        writer.close()

    return handle


def run_probe(cert_files, monkeypatch, **server_kw):
    monkeypatch.setattr(smtp, "is_public_ip", lambda ip: True)

    async def go():
        server = await asyncio.start_server(make_server(cert_files, **server_kw), "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        ctx = make_ctx({}, smtp=True, relay_test=True, smtp_port=port, smtp_canary="", smtp_timeout=5,
                       helo_name="probe.test")
        ctx.report.mail_profile = "active"
        ctx.check("mx").data.update(hosts=["mx.example.com"], host_ips={"mx.example.com": ["127.0.0.1"]})
        async with server:
            return await smtp.run(ctx)

    return asyncio.run(go())


def test_starttls_with_untrusted_cert_and_closed_relay(cert_files, monkeypatch):
    c = run_probe(cert_files, monkeypatch)
    host = c.data["hosts"][0]
    assert host["banner_code"] == 220 and host["starttls_offered"]
    assert host["tls"]["ok"] and host["tls"]["cert"]["name_match"]
    assert status_of(c, "cert_invalid") == "WARN"  # self-signed
    assert status_of(c, "cert_expiring") == "WARN"  # 5 days left
    assert status_of(c, "not_relay") == "PASS"
    assert all(v["result"] == "rejected" for v in host["relay"])


def test_open_relay_detected(cert_files, monkeypatch):
    c = run_probe(cert_files, monkeypatch, open_relay=True)
    assert status_of(c, "open_relay") == "FAIL"
    assert not any("DATA" in line for line in c.data["hosts"][0]["transcript"])


def test_no_starttls_and_vrfy(cert_files, monkeypatch):
    c = run_probe(cert_files, monkeypatch, starttls=False, vrfy=250)
    assert status_of(c, "no_starttls") == "FAIL"
    assert status_of(c, "vrfy") == "WARN"


def test_nothing_reachable_and_test_host_down_is_error_not_fail(monkeypatch):
    monkeypatch.setattr(smtp, "is_public_ip", lambda ip: True)

    async def go():
        ctx = make_ctx({}, smtp=True, smtp_canary="127.0.0.1", smtp_port=1, smtp_timeout=3)
        ctx.report.mail_profile = "active"
        ctx.check("mx").data.update(hosts=["mx.example.com"], host_ips={"mx.example.com": ["127.0.0.1"]})
        return await smtp.run(ctx)

    c = asyncio.run(go())
    assert status_of(c, "egress_blocked") == "ERROR"
    assert status_of(c, "all_unreachable") is None  # the domain is not blamed


def test_failed_port25_test_does_not_stop_the_probes(cert_files, monkeypatch):
    monkeypatch.setattr(smtp, "is_public_ip", lambda ip: True)

    async def go():
        server = await asyncio.start_server(make_server(cert_files), "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        ctx = make_ctx({}, smtp=True, smtp_port=port, smtp_canary="unreachable-canary.invalid", smtp_timeout=5)
        ctx.report.mail_profile = "active"
        ctx.check("mx").data.update(hosts=["mx.example.com"], host_ips={"mx.example.com": ["127.0.0.1"]})
        async with server:
            return await smtp.run(ctx)

    c = asyncio.run(go())
    assert ctx_ok(c)


def ctx_ok(c):
    return c.data["hosts"][0]["banner_code"] == 220 and status_of(c, "egress_blocked") is None
