"""RDAP lookups (via the rdap.org bootstrap redirector)."""

from __future__ import annotations

import logging
from typing import Any

log = logging.getLogger(__name__)
RDAP_BASE = "https://rdap.org"


async def fetch_status(http, path: str) -> tuple[dict[str, Any] | None, str]:
    """(object, status): status is "ok", "not_found" (no RDAP data for it) or
    "error" (the lookup failed, even after one retry)."""
    import asyncio

    last = "error"
    for attempt in range(2):
        try:
            r = await http.client.get(f"{RDAP_BASE}/{path}", follow_redirects=True, timeout=12,
                                      headers={"accept": "application/rdap+json, application/json"})
            if r.status_code == 200:
                return r.json(), "ok"
            if r.status_code in (404, 400, 501):
                return None, "not_found"
            last = f"HTTP {r.status_code}"  # 429/5xx: worth one more try
        except Exception as e:  # noqa: BLE001
            log.debug("RDAP %s failed: %s", path, e)
            last = type(e).__name__
        if attempt == 0:
            await asyncio.sleep(1.0)
    return None, f"error ({last})"


async def fetch(http, path: str) -> dict[str, Any] | None:
    obj, _ = await fetch_status(http, path)
    return obj


def _vcard_fn(entity: dict) -> str:
    v = entity.get("vcardArray")
    if isinstance(v, list) and len(v) >= 2 and isinstance(v[1], list):
        for item in v[1]:
            if isinstance(item, list) and len(item) >= 4 and item[0] in ("fn", "org"):
                val = item[3]
                if isinstance(val, list):
                    val = " ".join(str(x) for x in val)
                if isinstance(val, str) and val.strip():
                    return val.strip()
    return ""


def network_owner(obj: dict | None) -> str:
    """Best-effort owner name of an IP network RDAP object."""
    if not isinstance(obj, dict):
        return ""
    for ent in obj.get("entities") or []:
        if isinstance(ent, dict) and "registrant" in (ent.get("roles") or []):
            fn = _vcard_fn(ent)
            if fn:
                return fn
    for ent in obj.get("entities") or []:
        if isinstance(ent, dict):
            fn = _vcard_fn(ent)
            if fn:
                return fn
    name = obj.get("name")
    return name.strip() if isinstance(name, str) else ""


async def ip_owner_status(run, ip: str) -> tuple[str, str]:
    """(owner, status) for the network holding ``ip``; status as for
    fetch_status. Failed lookups are not cached, so a later domain retries."""
    if ip in run.rdap_ip:
        return run.rdap_ip[ip], "ok"
    obj, status = await fetch_status(run.http, f"ip/{ip}")
    owner = network_owner(obj)
    if status in ("ok", "not_found"):
        run.rdap_ip[ip] = owner
    return owner, status


async def ip_owner(run, ip: str) -> str:
    owner, _ = await ip_owner_status(run, ip)
    return owner
