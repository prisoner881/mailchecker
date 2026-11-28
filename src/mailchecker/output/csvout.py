"""CSV: one row per domain."""

from __future__ import annotations

import csv
from typing import TextIO

from ..models import CHECK_ORDER, DomainReport, Status
from . import summary

BASE = ["input_index", "domain", "evaluated_utc", "mail_profile", "sends_mail", "overall_status", "confidence",
        "fail_count", "warn_count", "error_count"]
DATA = [
    "registration_expires", "ns_hosts", "dnssec", "mx_records", "mx_ips", "inbound_providers",
    "spf_record", "spf_lookups", "spf_void_lookups", "spf_all", "sending_services",
    "dkim_selectors", "dkim_domainkey_node", "dkim_selectors_tried", "cloud_tenant",
    "dmarc_record", "dmarc_policy", "dmarc_effective_policy",
    "mta_sts_record", "mta_sts_mode", "tls_rpt_record", "bimi_record",
    "smtp_summary", "blocklist_listings", "notes",
]


def fieldnames() -> list[str]:
    checks = []
    for name, _ in CHECK_ORDER:
        checks += [f"{name}_status", f"{name}_findings"]
    return BASE + checks + DATA


def _findings(rep: DomainReport, name: str) -> str:
    c = rep.checks.get(name)
    if not c:
        return ""
    return " | ".join(f"[{f.status.value}] {f.message}" for f in c.findings
                      if f.status not in (Status.PASS, Status.SKIP))


def row(rep: DomainReport) -> dict:
    counts = rep.counts()
    r = {
        "input_index": rep.input_index,
        "domain": rep.domain,
        "evaluated_utc": rep.evaluated_utc,
        "mail_profile": rep.mail_profile,
        "sends_mail": "" if rep.sends_mail is None else str(rep.sends_mail).lower(),
        "overall_status": rep.overall_status.value,
        "confidence": rep.confidence,
        "fail_count": counts["FAIL"],
        "warn_count": counts["WARN"],
        "error_count": counts["ERROR"],
    }
    for name, _ in CHECK_ORDER:
        c = rep.checks.get(name)
        r[f"{name}_status"] = c.status.value if c else ""
        r[f"{name}_findings"] = _findings(rep, name)

    def d(name):
        return rep.checks[name].data if name in rep.checks else {}

    r.update({
        "registration_expires": (d("domain").get("expires") or "")[:10],
        "ns_hosts": " ".join(d("nameservers").get("hosts") or []),
        "dnssec": summary.line(rep, "dnssec"),
        "mx_records": " | ".join(d("mx").get("records") or []),
        "mx_ips": " ".join(d("mx").get("ips") or []),
        "inbound_providers": " | ".join(d("mx").get("inbound_providers") or []),
        "spf_record": d("spf").get("record", ""),
        "spf_lookups": d("spf").get("lookups", ""),
        "spf_void_lookups": d("spf").get("void_lookups", ""),
        "spf_all": d("spf").get("effective_all") or "",
        "sending_services": " | ".join(d("spf").get("sending_services") or []),
        "dkim_selectors": summary.dkim_selectors(rep),
        "dkim_domainkey_node": d("dkim").get("domainkey_node", ""),
        "dkim_selectors_tried": d("dkim").get("selectors_tried", ""),
        "cloud_tenant": d("dkim").get("cloud_tenant") or "",
        "dmarc_record": d("dmarc").get("record", ""),
        "dmarc_policy": d("dmarc").get("policy") or "",
        "dmarc_effective_policy": d("dmarc").get("effective_policy") or "",
        "mta_sts_record": d("mta_sts").get("record", ""),
        "mta_sts_mode": d("mta_sts").get("mode") or "",
        "tls_rpt_record": d("tls_rpt").get("record", ""),
        "bimi_record": d("bimi").get("record", ""),
        "smtp_summary": summary.smtp_summary(rep),
        "blocklist_listings": " | ".join(f"{x['target']} on {x['zone']}" for x in d("blocklists").get("listings") or []),
        "notes": " | ".join(rep.notes),
    })
    return r


def write(fh: TextIO, reports: list[DomainReport]) -> None:
    w = csv.DictWriter(fh, fieldnames=fieldnames(), extrasaction="ignore")
    w.writeheader()
    for rep in reports:
        w.writerow(row(rep))
