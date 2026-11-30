"""JSON: everything, including per-check data."""

from __future__ import annotations

import datetime as dt
import json
from typing import TextIO

from .. import BANNER
from ..config import Settings
from ..models import DomainReport


def document(reports: list[DomainReport], settings: Settings | None = None) -> dict:
    doc = {
        "tool": BANNER,
        "generated_utc": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat(),
        "domains": [r.to_dict() for r in reports],
    }
    if settings is not None:
        doc["settings"] = {
            "dns_mode": settings.dns_mode,
            "resolvers": settings.resolvers,
            "dnsbl_resolvers": settings.dnsbl_resolvers,
            "passive": settings.passive,
            "smtp": settings.smtp,
            "relay_test": settings.relay_test,
            "blocklists": settings.blocklists,
            "rdap": settings.rdap,
            "dkim_ct": settings.dkim_ct,
            "dkim_nsec": settings.dkim_nsec,
            "dkim_selectors": settings.dkim_selectors,
        }
    return doc


def write(fh: TextIO, reports: list[DomainReport], settings: Settings | None = None) -> None:
    json.dump(document(reports, settings), fh, indent=2, default=str)
    fh.write("\n")
