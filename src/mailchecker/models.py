"""Result types shared by every check and output format."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Status(str, Enum):
    """Outcome of one finding (and, as the worst of its findings, of a check).

    PASS   the thing checked is configured well
    INFO   worth knowing; not a problem
    WARN   a weakness or a deviation from best practice
    FAIL   a misconfiguration or security problem
    ERROR  the check could not be completed (lookup failed, host unreachable)
    SKIP   not applicable, or switched off
    """

    PASS = "PASS"
    INFO = "INFO"
    WARN = "WARN"
    FAIL = "FAIL"
    ERROR = "ERROR"
    SKIP = "SKIP"

    @property
    def rank(self) -> int:
        return _RANK[self]


# Order used to pick a check's overall status: real findings outrank "could
# not test", which outranks a clean result.
_RANK = {Status.SKIP: 0, Status.PASS: 1, Status.INFO: 2, Status.ERROR: 3, Status.WARN: 4, Status.FAIL: 5}


def worst(statuses) -> Status:
    statuses = list(statuses)
    if not statuses:
        return Status.PASS
    return max(statuses, key=lambda s: s.rank)


@dataclass
class Finding:
    id: str  # stable machine identifier, e.g. "spf.lookup_limit"
    status: Status
    message: str
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        d = {"id": self.id, "status": self.status.value, "message": self.message}
        if self.detail:
            d["detail"] = self.detail
        return d


@dataclass
class CheckResult:
    name: str  # short key, e.g. "spf"
    title: str  # human title, e.g. "SPF"
    findings: list[Finding] = field(default_factory=list)
    data: dict[str, Any] = field(default_factory=dict)
    confidence: str = "high"  # high | medium | low: how sure the result is
    skipped: str = ""  # reason, when the whole check did not run

    def add(self, id: str, status: Status, message: str, detail: str = "") -> Finding:
        f = Finding(f"{self.name}.{id}", status, message, detail)
        self.findings.append(f)
        return f

    def ok(self, id: str, message: str, detail: str = "") -> Finding:
        return self.add(id, Status.PASS, message, detail)

    def info(self, id: str, message: str, detail: str = "") -> Finding:
        return self.add(id, Status.INFO, message, detail)

    def warn(self, id: str, message: str, detail: str = "") -> Finding:
        return self.add(id, Status.WARN, message, detail)

    def fail(self, id: str, message: str, detail: str = "") -> Finding:
        return self.add(id, Status.FAIL, message, detail)

    def error(self, id: str, message: str, detail: str = "") -> Finding:
        return self.add(id, Status.ERROR, message, detail)

    def skip(self, reason: str) -> "CheckResult":
        self.skipped = reason
        return self

    @property
    def status(self) -> Status:
        if self.skipped and not self.findings:
            return Status.SKIP
        return worst(f.status for f in self.findings)

    def problems(self) -> list[Finding]:
        return [f for f in self.findings if f.status in (Status.WARN, Status.FAIL, Status.ERROR)]

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "title": self.title,
            "status": self.status.value,
            "confidence": self.confidence,
            "findings": [f.to_dict() for f in self.findings],
            "data": self.data,
        }
        if self.skipped:
            d["skipped"] = self.skipped
        return d


# Checks in report order.
CHECK_ORDER = [
    ("domain", "Domain"),
    ("nameservers", "Nameservers"),
    ("cname", "CNAME"),
    ("dnssec", "DNSSEC"),
    ("mx", "MX"),
    ("spf", "SPF"),
    ("dkim", "DKIM"),
    ("dmarc", "DMARC"),
    ("mta_sts", "MTA-STS"),
    ("tls_rpt", "TLS-RPT"),
    ("bimi", "BIMI"),
    ("smtp", "SMTP"),
    ("blocklists", "Blocklists"),
    ("posture", "Posture"),
]
CHECK_TITLES = dict(CHECK_ORDER)


def new_check(name: str) -> CheckResult:
    return CheckResult(name, CHECK_TITLES[name])


@dataclass
class DomainReport:
    domain: str
    evaluated_utc: str
    mail_profile: str = "unknown"  # active | null_mx | implicit_mx | no_mail | nonexistent | unknown
    sends_mail: bool | None = None  # does SPF authorize any sender?
    checks: dict[str, CheckResult] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    input_index: int = 0

    def ordered_checks(self) -> list[CheckResult]:
        return [self.checks[name] for name, _ in CHECK_ORDER if name in self.checks]

    @property
    def overall_status(self) -> Status:
        return worst(c.status for c in self.checks.values())

    def counts(self) -> dict[str, int]:
        out = {s.value: 0 for s in Status}
        for c in self.checks.values():
            for f in c.findings:
                out[f.status.value] += 1
        return out

    @property
    def confidence(self) -> str:
        """Lowest confidence among the core authentication checks."""
        order = {"high": 2, "medium": 1, "low": 0}
        core = [self.checks[n].confidence for n in ("mx", "spf", "dkim", "dmarc") if n in self.checks]
        if not core:
            return "low"
        return min(core, key=lambda c: order.get(c, 0))

    def to_dict(self) -> dict[str, Any]:
        return {
            "input_index": self.input_index,
            "domain": self.domain,
            "evaluated_utc": self.evaluated_utc,
            "mail_profile": self.mail_profile,
            "sends_mail": self.sends_mail,
            "overall_status": self.overall_status.value,
            "confidence": self.confidence,
            "counts": self.counts(),
            "notes": self.notes,
            "checks": {c.name: c.to_dict() for c in self.ordered_checks()},
        }
