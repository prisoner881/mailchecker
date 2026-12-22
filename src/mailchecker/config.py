"""Run settings, from the command line and the environment (.env supported)."""

from __future__ import annotations

import os
import socket
from dataclasses import dataclass, field


def _env_bool(name: str, default: bool) -> bool:
    v = os.environ.get(name)
    if v is None or v == "":
        return default
    return v.strip().lower() in ("1", "true", "yes", "on")


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, "") or default)
    except ValueError:
        return default


def _env_list(name: str) -> list[str]:
    return [x.strip() for x in os.environ.get(name, "").replace(";", ",").split(",") if x.strip()]


@dataclass
class Settings:
    # DNS
    dns_mode: str = "system"  # system | doh
    resolvers: list[str] = field(default_factory=list)  # empty = system resolver
    dnsbl_resolvers: list[str] = field(default_factory=list)  # empty = same as resolvers
    doh_url: str = "https://dns.google/resolve"
    dns_timeout: float = 5.0

    # Scheduling
    workers: int = 8  # domains evaluated in parallel

    # What runs
    passive: bool = False  # no direct contact with the domain's own servers
    smtp: bool = True  # connect to MX hosts on port 25
    relay_test: bool = False  # open-relay probe (opt-in)
    blocklists: bool = True
    rdap: bool = True  # domain expiry + MX IP ownership
    dkim_ct: bool = False  # certificate transparency search for DKIM selectors
    dkim_nsec: bool = True  # read selector names from the zone's NSEC records (DNSSEC)
    dkim_selectors: list[str] = field(default_factory=list)  # always tried
    dkim_brute: bool = True  # try the built-in common-selector list
    whois: bool = True  # port-43 WHOIS when RDAP has no registration data
    bimi_roots: str = ""  # extra PEM file of trusted BIMI roots

    # SMTP
    helo_name: str = ""
    smtp_timeout: float = 15.0
    smtp_port: int = 25  # only changed by tests
    source_proxy: str = ""  # shared cache for public sources (sourcecache); never the domain's own servers
    source_ca: str = ""  # its CA certificate
    web_proxy: str = ""  # its web port: BIMI logos and mark certificates (never the MTA-STS policy)
    fresh_after: float | None = None  # --fresh: the source cache refetches anything it stored before this
    whois_port: int = 43  # only changed by tests
    max_mx: int = 5  # MX hosts probed per domain
    smtp_canary: str = "gmail-smtp-in.l.google.com"  # port-25 egress test target
    relay_from: str = "mailchecker-probe@example.com"
    relay_to: str = "mailchecker-probe@example.net"
    ipv6: bool = False  # also probe MX hosts over IPv6

    # Blocklist keys (optional)
    spamhaus_dqs_key: str = ""
    abusix_key: str = ""

    def effective_helo(self) -> str:
        if self.helo_name:
            return self.helo_name
        fqdn = socket.getfqdn()
        return fqdn if "." in fqdn and not fqdn.endswith(".localdomain") else "mailchecker.invalid"

    @classmethod
    def from_env(cls) -> "Settings":
        try:
            from dotenv import load_dotenv

            load_dotenv()
        except ImportError:  # pragma: no cover
            pass
        s = cls()
        s.source_proxy = os.environ.get("MAILCHECKER_SOURCE_PROXY", "").strip()
        s.source_ca = os.environ.get("MAILCHECKER_SOURCE_CA", "").strip()
        s.web_proxy = os.environ.get("MAILCHECKER_WEB_PROXY", "").strip()
        s.dns_mode = os.environ.get("MAILCHECKER_DNS_MODE", s.dns_mode) or s.dns_mode
        s.resolvers = _env_list("MAILCHECKER_RESOLVERS")
        s.dnsbl_resolvers = _env_list("MAILCHECKER_DNSBL_RESOLVERS")
        s.doh_url = os.environ.get("MAILCHECKER_DOH_URL", s.doh_url) or s.doh_url
        s.workers = _env_int("MAILCHECKER_WORKERS", s.workers)
        s.helo_name = os.environ.get("MAILCHECKER_HELO", "")
        s.smtp_canary = os.environ.get("MAILCHECKER_SMTP_CANARY", s.smtp_canary)
        s.relay_from = os.environ.get("MAILCHECKER_RELAY_FROM", s.relay_from) or s.relay_from
        s.relay_to = os.environ.get("MAILCHECKER_RELAY_TO", s.relay_to) or s.relay_to
        s.dkim_ct = _env_bool("MAILCHECKER_DKIM_CT", s.dkim_ct)
        s.dkim_nsec = _env_bool("MAILCHECKER_DKIM_NSEC", s.dkim_nsec)
        s.rdap = _env_bool("MAILCHECKER_RDAP", s.rdap)
        s.whois = _env_bool("MAILCHECKER_WHOIS", s.whois)
        s.bimi_roots = os.environ.get("MAILCHECKER_BIMI_ROOTS", "").strip()
        s.dkim_selectors = _env_list("MAILCHECKER_DKIM_SELECTORS")
        s.spamhaus_dqs_key = os.environ.get("MAILCHECKER_SPAMHAUS_DQS_KEY", "").strip()
        s.abusix_key = os.environ.get("MAILCHECKER_ABUSIX_KEY", "").strip()
        return s
