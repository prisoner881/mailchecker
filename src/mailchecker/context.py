"""Per-run and per-domain state handed to every check."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Any

from .config import Settings
from .dns import DNS
from .http import Http
from .models import CheckResult, DomainReport, new_check


@dataclass
class RunState:
    """Shared across all domains in one run."""

    settings: Settings
    dns: DNS
    dnsbl_dns: DNS
    http: Http
    # Caches of lookups that repeat across domains.
    rdap_ip: dict[str, Any] = field(default_factory=dict)
    ct: dict[str, Any] = field(default_factory=dict)
    whois: Any = None  # whois.Whois client, created on first use
    # Port-25 egress: None = not tested yet, then (ok: bool, detail: str).
    smtp_egress: tuple[bool, str] | None = None
    smtp_egress_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    # Blocklist zone health: zone -> (usable: bool, reason: str).
    dnsbl_health: dict[str, tuple[bool, str]] | None = None
    dnsbl_health_lock: asyncio.Lock = field(default_factory=asyncio.Lock)


@dataclass
class Ctx:
    run: RunState
    domain: str
    report: DomainReport

    @property
    def settings(self) -> Settings:
        return self.run.settings

    @property
    def dns(self) -> DNS:
        return self.run.dns

    @property
    def http(self) -> Http:
        return self.run.http

    def check(self, name: str) -> CheckResult:
        """The named check's result, creating an empty one if needed."""
        c = self.report.checks.get(name)
        if c is None:
            c = new_check(name)
            self.report.checks[name] = c
        return c

    def data(self, name: str) -> dict[str, Any]:
        c = self.report.checks.get(name)
        return c.data if c else {}
