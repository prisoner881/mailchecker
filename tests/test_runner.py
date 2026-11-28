import asyncio

from helpers import FakeBackend, settings

from mailchecker.context import RunState
from mailchecker.dns import DNS
from mailchecker.http import Http
from mailchecker.runner import evaluate

ZONE = {
    "example.com": {"SOA": ["ns1.example.com hostmaster.example.com 2026010101 7200 900 1209600 3600"],
                    "NS": ["ns1.example.com", "ns2.example.net"], "MX": ["10 mx.example.com"],
                    "TXT": ["v=spf1 mx -all"]},
    "ns1.example.com": {"A": ["8.8.8.8"]},
    "ns2.example.net": {"A": ["9.9.9.9"]},
    "mx.example.com": {"A": ["1.1.1.1"]},
    "_dmarc.example.com": {"TXT": ["v=DMARC1; p=reject; rua=mailto:d@example.com"]},
    "parked.example": {"SOA": ["ns1.example.com h.example.com 1 7200 900 1209600 3600"], "MX": ["0 ."]},
}


def go(domain):
    async def inner():
        http = Http()
        d = DNS(FakeBackend(ZONE))
        run = RunState(settings=settings(), dns=d, dnsbl_dns=d, http=http)
        try:
            return await evaluate(run, domain, 1)
        finally:
            await http.close()

    return asyncio.run(inner())


def test_full_evaluation_has_no_internal_errors():
    rep = go("example.com")
    assert rep.mail_profile == "active" and rep.sends_mail is True
    assert set(rep.checks) >= {"domain", "nameservers", "dnssec", "mx", "spf", "dkim", "dmarc", "mta_sts",
                               "tls_rpt", "bimi", "smtp", "blocklists", "posture"}
    assert not [f for c in rep.checks.values() for f in c.findings if f.id.endswith(".internal")]
    assert rep.checks["dkim"].data["domainkey_node"] == "absent"
    assert rep.checks["dkim"].status.value == "FAIL"


def test_parked_domain_flags_missing_spoofing_protection():
    rep = go("parked.example")
    assert rep.mail_profile == "null_mx"
    posture = rep.checks["posture"]
    assert {f.id for f in posture.findings} >= {"posture.parked_spf", "posture.parked_dmarc"}
    assert rep.checks["mta_sts"].status.value == "SKIP"


def test_nonexistent_domain_stops_early():
    rep = go("nope.example")
    assert rep.mail_profile == "nonexistent" and list(rep.checks) == ["domain"]
