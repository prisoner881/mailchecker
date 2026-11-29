"""Cross-checks that need several results at once."""

from __future__ import annotations

from ..context import Ctx
from ..models import CheckResult


def run(ctx: Ctx) -> CheckResult:
    c = ctx.check("posture")
    r = ctx.report
    spf = ctx.data("spf")
    dmarc = ctx.data("dmarc")
    dkim = ctx.data("dkim")
    sts = ctx.data("mta_sts")
    smtp = ctx.report.checks.get("smtp")

    profile = r.mail_profile
    if profile == "nonexistent":
        return c.skip("domain does not exist")

    # Domains that send no mail must say so, or they are free to spoof.
    # Also a domain with no MX whose address record would receive mail
    # (implicit MX) but which authorizes no senders.
    no_mail = profile in ("null_mx", "no_mail", "implicit_mx") and not spf.get("authorizes_senders")
    if no_mail:
        record = " ".join((spf.get("record") or "").lower().split())
        if not record:
            c.info("parked_spf", "Domain sends no mail and has no SPF record (see SPF); publish 'v=spf1 -all'")
        elif record == "v=spf1 -all" or spf.get("effective_all") == "-":
            c.ok("parked_spf", "SPF states the domain sends no mail (-all, no authorized senders)")
        else:
            c.warn("parked_spf", "Domain sends no mail but its SPF does not end in '-all'; publish 'v=spf1 -all'")
        if not dmarc.get("record"):
            c.info("parked_dmarc", "Domain sends no mail and has no DMARC record (see DMARC); publish "
                   "'v=DMARC1; p=reject;'")
        elif dmarc.get("effective_policy") == "reject":
            c.ok("parked_dmarc", "DMARC p=reject protects this non-mail domain from spoofing")
        else:
            c.fail("parked_dmarc", "Domain sends no mail but DMARC is not p=reject; spoofed mail using it "
                   "can still be delivered. Publish 'v=DMARC1; p=reject;'")

    eall = spf.get("effective_all")
    weak_all = {"~": "softfails (~all)", "?": "is neutral (?all)", None: "has no 'all' mechanism"}
    if spf.get("record") and eall in weak_all and dmarc.get("policy") and not dmarc.get("enforcing"):
        c.warn("softfail_no_dmarc", f"SPF {weak_all[eall]} and DMARC does not enforce: nothing tells receivers "
               "to reject spoofed mail")
    if dmarc.get("enforcing") and r.sends_mail and not dkim.get("selectors") and dkim.get("domainkey_node") == "absent":
        c.warn("dmarc_spf_only", "DMARC enforces but no DKIM keys exist: legitimate forwarded mail will fail "
               "DMARC (SPF breaks on forwarding)")

    if sts.get("mode") == "enforce" and smtp:
        bad = [f for f in smtp.findings if f.id in ("smtp.cert_invalid", "smtp.cert_expired", "smtp.no_starttls",
                                                     "smtp.tls_failed")]
        if bad:
            c.fail("sts_tls_mismatch", "MTA-STS is in enforce mode but an MX host's TLS would fail it; senders "
                   "honouring the policy will not deliver to that host", "; ".join(f.message for f in bad[:3]))

    if not c.findings:
        c.ok("consistent", "SPF, DKIM, DMARC and transport settings are consistent with each other")
    return c
