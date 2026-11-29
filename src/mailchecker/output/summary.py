"""One-line summaries of each check's key data, shared by console and CSV."""

from __future__ import annotations

from ..models import DomainReport


def dkim_selectors(rep: DomainReport) -> str:
    sels = rep.checks.get("dkim").data.get("selectors", []) if "dkim" in rep.checks else []
    parts = []
    for s in sels:
        if s.get("revoked"):
            parts.append(f"{s['selector']} (revoked)")
        else:
            kt = s.get("key_type") or "?"
            bits = s.get("bits")
            who = s.get("hosted_by") or (f"{s['likely_service']}?" if s.get("likely_service") else "")
            parts.append(f"{s['selector']} ({kt}{' ' + str(bits) if bits else ''}{', ' + who if who else ''})")
    return ", ".join(parts)


def smtp_summary(rep: DomainReport) -> str:
    c = rep.checks.get("smtp")
    if not c or c.skipped:
        return c.skipped if c else ""
    hosts = c.data.get("hosts") or []
    if not hosts:
        return ""
    tls = sum(1 for h in hosts if (h.get("tls") or {}).get("ok"))
    relay = [h for h in hosts if h.get("relay")]
    open_ = any(f.id == "smtp.open_relay" for f in c.findings)
    rtxt = "OPEN RELAY" if open_ else ("not a relay" if relay else "relay not tested")
    return f"{len(hosts)} probed, STARTTLS on {tls}, {rtxt}"


def line(rep: DomainReport, name: str) -> str:
    c = rep.checks.get(name)
    if not c:
        return ""
    d = c.data
    if c.skipped and not c.findings:
        return c.skipped
    if name == "domain":
        if not d.get("expires"):
            return ""
        src = d.get("registration_source", "rdap")
        return f"registration expires {d['expires'][:10]}" + ("" if src == "rdap" else f" [{src}]")
    if name == "cname":
        al = d.get("aliases") or {}
        return ", ".join(f"{k} -> {v}" for k, v in al.items())
    if name == "nameservers":
        return ", ".join(d.get("hosts") or [])
    if name == "dnssec":
        return "signed" if d.get("ds") and d.get("dnskey") else "unsigned"
    if name == "mx":
        hosts = ", ".join(d.get("records") or [])
        prov = ", ".join(d.get("inbound_providers") or [])
        return hosts + (f"  [{prov}]" if prov else "")
    if name == "spf":
        if not d.get("record"):
            return ""
        extra = f"  [{d['lookups']}/10 lookups]" if "lookups" in d else ""
        return d["record"] + extra
    if name == "dkim":
        sel = dkim_selectors(rep)
        tried = d.get("selectors_tried")
        return (sel or "no keys found") + (f"  [{tried} selectors tried]" if tried else "")
    if name == "dmarc":
        return d.get("record") or ""
    if name == "mta_sts":
        return f"mode {d['mode']}" if d.get("mode") else (d.get("record") or "")
    if name in ("tls_rpt", "bimi"):
        return d.get("record") or ""
    if name == "smtp":
        return smtp_summary(rep)
    if name == "blocklists":
        if "listings" not in d:
            return ""
        return f"{len(d['listings'])} listing(s); {len(d.get('addresses_checked') or [])} IPs, " \
               f"{len(d.get('domains_checked') or [])} domains, {len(d.get('zones_used') or [])} lists"
    return ""
