"""DKIM key discovery and key analysis.

DNS gives no way to list a domain's DKIM selectors, so this module works out
which ones to try and then tries all of them, not just until the first hit:

1. ``_domainkey.<domain>`` existence (RFC 8020). NXDOMAIN means nothing exists
   beneath it, so the domain publishes no DKIM keys at all; the large
   brute-force list is skipped and the result is reported with high
   confidence. A small targeted set is still tried, to catch nameservers
   that wrongly answer NXDOMAIN for names that have children.
2. Wildcard detection: a random selector is queried. A wildcard TXT or CNAME
   would make every guess look valid, so hits that match the wildcard are
   discarded.
3. Candidate selectors, each tagged with where it came from:
   user-supplied; services found in MX hosts, SPF includes (the whole tree)
   and apex verification TXT records; the wildcard target; Certificate
   Transparency logs (optional); generated year-style selectors; and the
   built-in common list.
4. Every candidate is looked up (CNAMEs followed, dangling CNAMEs reported).
5. Each key found is parsed for real: exact RSA modulus size, Ed25519,
   revocation, testing flag, hash and service restrictions.
"""

from __future__ import annotations

import asyncio
import base64
import datetime as dt
import re
import secrets
from importlib import resources

from .. import providers
from ..context import Ctx
from ..domains import org_domain
from ..models import CheckResult, Status

DOMAINKEY = "_domainkey"
KNOWN_TAGS = {"v", "h", "k", "n", "p", "s", "t", "g"}
PER_DOMAIN_CONCURRENCY = 16


def common_selectors() -> list[str]:
    text = resources.files("mailchecker.data").joinpath("dkim_selectors.txt").read_text(encoding="utf-8")
    out = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip().lower()
        if line and line not in out:
            out.append(line)
    return out


def org_selectors(domain: str, today: dt.date | None = None) -> list[str]:
    """Selectors named after the organization (its domain label), e.g. 'pima'."""
    from ..domains import org_domain as _org

    today = today or dt.date.today()
    labels = []
    for lbl in (_org(domain).split(".")[0], domain.split(".")[0]):
        if lbl and lbl not in labels:
            labels.append(lbl)
    out = []
    for lbl in labels:
        out += [lbl, f"{lbl}1", f"{lbl}2", f"{lbl}dkim", f"dkim{lbl}", f"{lbl}{today.year}", f"{lbl}{today.year - 1}",
                f"{lbl}-dkim", f"{lbl}mail"]
    return out


def generated_selectors(today: dt.date | None = None) -> list[str]:
    """Year- and year-month-style selectors used by key-rotation schemes."""
    today = today or dt.date.today()
    out = []
    for y in range(today.year, today.year - 7, -1):
        out += [str(y), f"s{y}", f"dkim{y}", f"k{y}"]
    for back in range(0, 13):
        m = (today.month - 1 - back) % 12 + 1
        y = today.year + ((today.month - 1 - back) // 12)
        out += [f"{y}{m:02d}", f"s{y}{m:02d}"]
    return out


# ---------------------------------------------------------------------------
# Key record parsing
# ---------------------------------------------------------------------------

def parse_tags(record: str) -> tuple[dict[str, str], list[str], list[str]]:
    tags: dict[str, str] = {}
    dups, bad = [], []
    for part in record.split(";"):
        part = part.strip()
        if not part:
            continue
        if "=" not in part:
            bad.append(part)
            continue
        k, v = part.split("=", 1)
        k = k.strip().lower()
        if k in tags:
            dups.append(k)
        else:
            tags[k] = v.strip()
    return tags, dups, bad


def analyze_key(record: str) -> dict:
    """Analyse one DKIM key record. Returns a dict with key facts and a list of
    (status, id, message) issues."""
    from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
    from cryptography.hazmat.primitives.serialization import load_der_public_key

    issues: list[tuple[str, str, str]] = []
    tags, dups, bad = parse_tags(record)
    info: dict = {"key_type": None, "bits": None, "revoked": False, "testing": False,
                  "hashes": None, "services": None, "issues": issues}
    for d in dups:
        issues.append(("FAIL", "duplicate_tag", f"duplicate tag '{d}' makes the record invalid"))
    for b in bad:
        issues.append(("FAIL", "syntax", f"malformed segment '{b[:40]}'"))
    if record.lstrip().lower().startswith("v=") and tags.get("v", "").upper() != "DKIM1":
        issues.append(("FAIL", "version", f"v={tags.get('v')} must be DKIM1"))
    elif "v" in tags and not record.lstrip().lower().startswith("v="):
        issues.append(("FAIL", "version_position", "v= must be the first tag when present"))
    for k in tags:
        if k not in KNOWN_TAGS:
            issues.append(("INFO", "unknown_tag", f"unknown tag '{k}' (ignored)"))

    ktype = tags.get("k", "rsa").lower()
    info["key_type"] = ktype
    if ktype not in ("rsa", "ed25519"):
        issues.append(("FAIL", "key_type", f"unsupported key type k={ktype}"))

    if "t" in tags:
        flags = [f.strip().lower() for f in tags["t"].split(":")]
        if "y" in flags:
            info["testing"] = True
            issues.append(("WARN", "testing", "t=y: testing mode; receivers may treat signatures as unsigned"))
    if "h" in tags:
        hashes = [h.strip().lower() for h in tags["h"].split(":") if h.strip()]
        info["hashes"] = hashes
        if hashes == ["sha1"]:
            issues.append(("FAIL", "sha1", "h=sha1 only: SHA-1 signatures must not be used (RFC 8301)"))
        elif "sha256" not in hashes:
            issues.append(("FAIL", "hash", f"h={tags['h']} does not allow sha256"))
    if "s" in tags:
        services = [s.strip().lower() for s in tags["s"].split(":") if s.strip()]
        info["services"] = services
        if not ({"*", "email"} & set(services)):
            issues.append(("FAIL", "service", f"s={tags['s']}: key is not usable for email"))
    if "g" in tags and tags["g"] not in ("", "*"):
        issues.append(("INFO", "granularity", f"g={tags['g']}: obsolete granularity restriction"))

    if "p" not in tags:
        issues.append(("FAIL", "no_key", "no p= public key tag"))
        return info
    p = re.sub(r"\s+", "", tags["p"])
    if p == "":
        info["revoked"] = True
        issues.append(("INFO", "revoked", "empty p=: key revoked"))
        return info
    try:
        der = base64.b64decode(p + "=" * (-len(p) % 4), validate=True)
    except (ValueError, base64.binascii.Error):
        if re.fullmatch(r"[A-Za-z0-9+/]*={0,2}", p) and len(p.rstrip("=")) % 4 == 1:
            issues.append(("FAIL", "bad_base64", f"p= is truncated or corrupted: {len(p)} characters is not a "
                           "possible base64 length"))
        else:
            issues.append(("FAIL", "bad_base64", "p= is not valid base64"))
        return info

    if ktype == "ed25519":
        if len(der) == 32:
            info["bits"] = 256
        else:
            issues.append(("FAIL", "bad_key", f"Ed25519 key is {len(der)} bytes; expected 32"))
        return info

    try:
        key = load_der_public_key(der)
    except Exception:  # noqa: BLE001
        key = _load_pkcs1(der)
        if key is not None:
            issues.append(("WARN", "pkcs1", "key is bare PKCS#1 RSAPublicKey; RFC 6376 requires "
                           "SubjectPublicKeyInfo and some verifiers reject it"))
    if key is None:
        declared = _der_length(der)
        if declared and declared > len(der):
            issues.append(("FAIL", "bad_key", f"p= is truncated: the key declares {declared} bytes but only "
                           f"{len(der)} are present (often a long TXT record that lost part of its text)"))
        else:
            issues.append(("FAIL", "bad_key", "p= does not decode to a public key"))
        return info
    if isinstance(key, rsa.RSAPublicKey):
        bits = key.key_size
        info["bits"] = bits
        if ktype != "rsa":
            issues.append(("FAIL", "key_mismatch", f"k={ktype} but the key is RSA"))
        if bits < 1024:
            issues.append(("FAIL", "weak_key", f"{bits}-bit RSA key: receivers ignore keys under 1024 bits "
                           "(RFC 8301) and it can be factored"))
        elif bits < 2048:
            issues.append(("WARN", "short_key", f"{bits}-bit RSA key: 2048 bits is the current recommendation"))
        e = key.public_numbers().e
        if e < 65537:
            issues.append(("WARN", "small_exponent", f"RSA public exponent {e} is unusually small"))
    elif isinstance(key, ed25519.Ed25519PublicKey):
        info["bits"] = 256
        issues.append(("FAIL", "key_mismatch", "Ed25519 key published without k=ed25519"))
    else:
        issues.append(("FAIL", "key_type", f"unsupported public key type {type(key).__name__}"))
    return info


def _der_length(der: bytes) -> int | None:
    """Total length an ASN.1 DER SEQUENCE declares for itself, or None."""
    if len(der) < 2 or der[0] != 0x30:
        return None
    first = der[1]
    if first < 0x80:
        return 2 + first
    n = first & 0x7F
    if n == 0 or n > 4 or len(der) < 2 + n:
        return None
    return 2 + n + int.from_bytes(der[2:2 + n], "big")


def _load_pkcs1(der: bytes):
    try:
        from cryptography.hazmat.primitives.serialization import load_pem_public_key

        pem = b"-----BEGIN RSA PUBLIC KEY-----\n" + base64.encodebytes(der) + b"-----END RSA PUBLIC KEY-----\n"
        return load_pem_public_key(pem)
    except Exception:  # noqa: BLE001
        return None


def looks_like_dkim(txt: str) -> bool:
    t = txt.strip().lower()
    return t.startswith("v=dkim1") or bool(re.search(r"(^|;)\s*p\s*=", t)) or "k=rsa" in t or "k=ed25519" in t


# ---------------------------------------------------------------------------
# Discovery
# ---------------------------------------------------------------------------

class Candidates:
    def __init__(self):
        self.order: list[str] = []
        self.sources: dict[str, list[str]] = {}

    def add(self, selectors, source: str) -> None:
        for s in selectors:
            s = s.strip().lower().rstrip(".")
            if not s or not re.fullmatch(r"[a-z0-9._-]+", s):
                continue
            if s not in self.sources:
                self.order.append(s)
                self.sources[s] = []
            if source not in self.sources[s]:
                self.sources[s].append(source)


async def _ct_selectors(ctx: Ctx) -> tuple[list[str], bool]:
    if ctx.domain in ctx.run.ct:
        return ctx.run.ct[ctx.domain]
    sels: list[str] = []
    ok = False
    try:
        r = await ctx.http.client.get("https://crt.sh/", params={"q": f"%._domainkey.{ctx.domain}", "output": "json"},
                                      timeout=20)
        if r.status_code == 200:
            ok = True
            pat = re.compile(r"^([a-z0-9._-]+)\._domainkey\." + re.escape(ctx.domain) + "$")
            for entry in r.json():
                for field in ("name_value", "common_name"):
                    for cand in str(entry.get(field) or "").lower().splitlines():
                        m = pat.match(cand.strip().lstrip("*."))
                        if m and m.group(1) not in sels:
                            sels.append(m.group(1))
    except Exception:  # noqa: BLE001
        pass
    ctx.run.ct[ctx.domain] = (sels, ok)
    return sels, ok


def _unescape(name: str) -> str:
    """Presentation-format escapes (\\) or \\041) back to characters, for display."""
    return re.sub(r"\\(\d{3}|.)", lambda m: chr(int(m.group(1))) if m.group(1).isdigit() else m.group(1), name)


async def _typo_fix(ctx: Ctx, target: str) -> str:
    """A likely intended CNAME target when the given one does not exist: stray
    characters that are invalid in host names removed, and the '._domainkey.' /
    '.domainkey.' mix-up (some services use the form without the underscore).
    Returns the first candidate that holds a DKIM key, else ""."""
    t = target.rstrip(".")
    cleaned = re.sub(r"[^a-z0-9._-]", "", t.lower())
    cands = [cleaned] if cleaned != t.lower() else []
    for base in [cleaned]:
        if "._domainkey." in base:
            cands.append(base.replace("._domainkey.", ".domainkey.", 1))
        elif ".domainkey." in base:
            cands.append(base.replace(".domainkey.", "._domainkey.", 1))
    for alt in cands:
        ans = await ctx.dns.txt(alt)
        if any(looks_like_dkim(r) for r in ans.records):
            return alt
    return ""


async def _lookup_selector(ctx: Ctx, selector: str) -> dict:
    name = f"{selector}.{DOMAINKEY}.{ctx.domain}"
    ans = await ctx.dns.txt(name)
    res = {"selector": selector, "name": name, "rcode": ans.rcode, "cname": ans.cname,
           "records": [r for r in ans.records if looks_like_dkim(r)], "other": [],
           "dangling": False}
    res["other"] = [r for r in ans.records if not looks_like_dkim(r)]
    if ans.nxdomain and ans.cname:
        res["dangling"] = True
    return res


async def _authoritative_answer(ctx: Ctx, name: str) -> tuple[str, bool] | None:
    """(rcode, has_answer) for a TXT query of ``name``, asked directly of one of
    the domain's nameservers that answered properly in the nameserver check,
    without requesting DNSSEC. Some DNSSEC signers answer NOERROR for missing
    names when DNSSEC is requested (compact denial of existence), and a
    resolver may answer from its cache; a plain direct query avoids both.
    None when direct queries aren't possible or no authoritative answer comes."""
    import dns.flags
    import dns.rcode

    if ctx.settings.passive or not ctx.dns.supports_direct:
        return None
    ns = ctx.data("nameservers")
    zone = ns.get("zone") or ""
    if not zone or not name.endswith("." + zone):
        return None
    sound = [p for p in ns.get("probes") or []
             if p.get("responding") and p.get("authoritative") and p.get("rcode") == "NOERROR"]
    for p in sound[:2]:
        resp, _ = await ctx.dns.query_server(p["ip"], name, "TXT")
        if resp is None or not resp.flags & dns.flags.AA:
            continue  # no answer, or a referral to a delegated zone
        if resp.rcode() == dns.rcode.NOERROR and not resp.answer and await _nxname(ctx, p["ip"], name):
            return "NXDOMAIN", False
        if resp.rcode() in (dns.rcode.NXDOMAIN, dns.rcode.NOERROR):
            return dns.rcode.to_text(resp.rcode()), bool(resp.answer)
    return None


NSEC_WALK_LIMIT = 40  # NSEC records followed under _domainkey at most


async def _nsec_selectors(ctx: Ctx, base: str) -> tuple[list[str], bool]:
    """(selectors, complete): selector names read from the zone's NSEC chain
    under ``base``; complete when the chain was followed past the last name
    under it, so the list is every name there.

    A zone signed with plain NSEC (not NSEC3, not compact denial) proves a
    name missing with an NSEC record naming the next name that exists. Asking
    for _domainkey and then for the name just after each "next" name walks
    the names under _domainkey in order. Asked of one of the domain's
    nameservers directly; nothing is returned for unsigned, NSEC3 or
    compact-denial zones (their NSEC "next" names are synthetic)."""
    import dns.name
    import dns.rdatatype

    s = ctx.settings
    if not s.dkim_nsec or s.passive or not ctx.dns.supports_direct:
        return [], False
    ns = ctx.data("nameservers")
    zone = ns.get("zone") or ""
    if not zone or not base.endswith("." + zone):
        return [], False
    ip = next((p["ip"] for p in ns.get("probes") or []
               if p.get("responding") and p.get("authoritative") and p.get("rcode") == "NOERROR"), None)
    if not ip:
        return [], False
    basen = dns.name.from_text(base)
    found: list[str] = []
    qname = basen
    for _ in range(NSEC_WALK_LIMIT):
        resp, _ = await ctx.dns.query_server(ip, qname.to_text(), "TXT", dnssec=True)
        if resp is None:
            return found, False
        ahead = None
        saw_nsec = False
        for rrset in list(resp.authority) + list(resp.answer):
            if rrset.rdtype != dns.rdatatype.NSEC:
                continue
            saw_nsec = True
            for r in rrset:
                nxt = r.next
                if nxt.labels and nxt.labels[0] == b"\x00":
                    return found, False  # compact denial: "next" names are made up
                if nxt != basen and nxt.is_subdomain(basen):
                    rel = nxt.relativize(basen).to_text()
                    if not rel.startswith("_") and rel not in found:
                        found.append(rel)  # _adsp and other underscore names are not selectors
                    if ahead is None or nxt > ahead:
                        ahead = nxt
        if ahead is None:
            # No NSEC (unsigned or NSEC3): nothing learned. Otherwise the chain
            # has left _domainkey: every name under it has been seen.
            return found, saw_nsec
        nq = dns.name.Name((b"\x00",) + ahead.labels)  # the name just after "ahead"
        if nq == qname:
            return found, False
        qname = nq
    return found, False  # step limit reached


NXNAME = 128  # RFC 9824: in an NSEC type list, marks a name that does not exist


async def _nxname(ctx: Ctx, ip: str, name: str) -> bool:
    """True when the server's DNSSEC answer for ``name`` denies it exists with
    compact denial (an NSEC at the name listing NXNAME). Some signers answer
    NOERROR for missing names even when DNSSEC is not requested."""
    import dns.rdatatype

    resp, _ = await ctx.dns.query_server(ip, name, "TXT", dnssec=True)
    if resp is None:
        return False
    qname = name.rstrip(".").lower()
    for rrset in resp.authority:
        if rrset.rdtype != dns.rdatatype.NSEC or rrset.name.to_text().rstrip(".").lower() != qname:
            continue
        for r in rrset:
            types = {w * 256 + i * 8 + b for w, bm in r.windows for i, byte in enumerate(bm)
                     for b in range(8) if byte & (0x80 >> b)}
            if NXNAME in types:
                return True
    return False


async def _authoritative_node(ctx: Ctx, base: str) -> str | None:
    """'absent' or 'present' for ``base`` from the domain's nameservers."""
    ans = await _authoritative_answer(ctx, base)
    if ans is None:
        return None
    return "absent" if ans[0] == "NXDOMAIN" else "present"


async def run(ctx: Ctx) -> CheckResult:
    c = ctx.check("dkim")
    s = ctx.settings
    base = f"{DOMAINKEY}.{ctx.domain}"

    # 1. Does anything exist under _domainkey? The domain's own nameservers
    # are asked when possible: RFC 8020 is about their answer, and a
    # resolver may answer from its cache of names below _domainkey.
    dk = await ctx.dns.txt(base)
    if dk.failed:
        node_state = "unknown"
    elif dk.nxdomain:
        node_state = "absent"
    else:
        node_state = "present"
    node_source = "resolver"
    auth_state = await _authoritative_node(ctx, base)
    if auth_state:
        node_source = "nameservers"
        if node_state in ("absent", "present") and auth_state != node_state:
            word = {"absent": "NXDOMAIN (does not exist)", "present": "that it exists"}
            c.info("resolver_disagrees", f"This host's resolver answers {word[node_state]} for {base}, but the "
                   f"domain's nameservers answer {word[auth_state]}; the nameservers' answer is used",
                   "The resolver may be answering from its cache, or passing on the NOERROR that some DNSSEC "
                   "signers give for missing names when DNSSEC records are requested (compact denial of "
                   "existence).")
        node_state = auth_state
    legacy = [r for r in dk.records if re.search(r"(^|;)\s*o\s*=", r, re.IGNORECASE)]
    if legacy:
        c.info("legacy_policy", f"Obsolete DomainKeys policy record at {base} (ignored by receivers)", legacy[0])

    # 2. Wildcard probe: two random selectors, so that nameservers which answer
    # missing names inconsistently are recognized rather than judged on one reply.
    wcs = await asyncio.gather(*(_lookup_selector(ctx, f"mc-{secrets.token_hex(6)}") for _ in range(2)))
    wildcard_records = {r for w in wcs for r in w["records"]}
    wildcard_other = {r for w in wcs for r in w["other"]}  # a wildcard TXT that is not a DKIM key (e.g. SPF)
    wildcard_cname = next((w["cname"] for w in wcs if w["cname"]), "")
    if node_source == "nameservers":
        # Whether missing names get NXDOMAIN is the nameservers' behaviour:
        # ask them, as for _domainkey itself. The resolver's answers still
        # show wildcard records.
        direct = await asyncio.gather(*(_authoritative_answer(ctx, w["name"]) for w in wcs))
        for w, d in zip(wcs, direct):
            if d is not None and not d[1]:
                w["rcode"] = d[0]
    empty_noerror = [w for w in wcs if w["rcode"] == "NOERROR" and not (w["records"] or w["other"] or w["cname"])]
    nx = [w for w in wcs if w["rcode"] == "NXDOMAIN" and not w["cname"]]
    if wildcard_records or wildcard_cname or wildcard_other:
        what = " (CNAME to " + wildcard_cname + ")" if wildcard_cname else (
            " (a TXT record that is not a DKIM key)" if wildcard_other and not wildcard_records else "")
        c.info("wildcard", f"Wildcard at *.{base}{what}; any selector appears to exist, so matches equal to the "
               "wildcard are discounted", next(iter(wildcard_other))[:120] if wildcard_other else "")
    elif empty_noerror and nx:
        # One random name "exists", the other doesn't: the nameservers disagree.
        node_state = "unreliable"
        c.info("noerror_inconsistent", f"The nameservers answer inconsistently for names under {base} that don't "
               "exist (NXDOMAIN for one random selector, NOERROR for another)", "Likely nameservers that disagree "
               "with each other; whether any DKIM keys exist cannot be inferred from the _domainkey name.")
    elif empty_noerror:
        # Random names that should not exist "exist" (with no records): the
        # nameservers answer NOERROR for missing names, or a wildcard of another
        # type covers them. Either way _domainkey's existence proves nothing.
        node_state = "unreliable"
        c.info("noerror_everything", f"The nameservers answer as if every name under {base} exists (NOERROR for "
               "random selectors)", "Non-standard behaviour or a wildcard of another record type; whether any "
               "DKIM keys exist cannot be inferred from the _domainkey name.")

    # 3. Candidates.
    cands = Candidates()
    cands.add(s.dkim_selectors, "user")
    mx = ctx.data("mx")
    spf = ctx.data("spf")
    service_keys: list[str] = []
    for key in (mx.get("inbound_provider_keys") or []) + (mx.get("network_provider_keys") or []):
        if key not in service_keys:
            service_keys.append(key)
    for key in (spf.get("sending_service_keys") or []):
        if key not in service_keys:
            service_keys.append(key)
    apex = await ctx.dns.txt(ctx.domain)
    verified: list[str] = []
    for txt in apex.records:
        p = providers.from_verification_txt(txt)
        if p and p.key not in service_keys:
            service_keys.append(p.key)
        if p and p.label not in verified:
            verified.append(p.label)
    for key in service_keys:
        p = providers.BY_KEY.get(key)
        if p:
            cands.add(p.selectors, f"service:{p.label}")
    for target in spf.get("includes") or []:
        for p, sel in providers.selectors_from_spf_target(target):
            cands.add([sel], f"spf_account:{p.label}")
            if p.key not in service_keys:
                service_keys.append(p.key)
    cands.add(org_selectors(ctx.domain), "org_name")
    if wildcard_cname:
        p = providers.from_dkim_cname(wildcard_cname)
        if p:
            cands.add(p.selectors, f"wildcard:{p.label}")
    nsec_sels, nsec_complete = await _nsec_selectors(ctx, base)
    nsec_complete = nsec_complete and bool(nsec_sels)
    if nsec_sels:
        cands.add(nsec_sels, "dnssec_nsec")
        c.info("nsec_selectors", f"The zone's DNSSEC records (NSEC) name {len(nsec_sels)} selector(s) under {base}"
               + (" (the complete list)" if nsec_complete else "") + ": "
               + ", ".join(nsec_sels[:15]) + (" …" if len(nsec_sels) > 15 else ""),
               "Signed zones using plain NSEC list their names in order; these were read from that chain.")
    ct_ok = None
    if s.dkim_ct and node_state != "absent":
        ct_sels, ct_ok = await _ct_selectors(ctx)
        cands.add(ct_sels, "ct_log")
    targeted = list(cands.order)
    # A complete NSEC walk has named every selector: guessing adds nothing.
    if s.dkim_brute and node_state != "absent" and not nsec_complete:
        cands.add(generated_selectors(), "generated")
        cands.add(common_selectors(), "common")

    # 4. Look them all up.
    sem = asyncio.Semaphore(PER_DOMAIN_CONCURRENCY)

    async def one(sel):
        async with sem:
            return await _lookup_selector(ctx, sel)

    results = await asyncio.gather(*(one(sel) for sel in cands.order))
    # NXDOMAIN at _domainkey skipped the common list. If a targeted selector
    # exists anyway, that answer was false (RFC 8020 violation): run the rest.
    rfc8020_violation = False
    if node_state == "absent" and any(r["records"] or (r["cname"] and not r["dangling"]) for r in results):
        rfc8020_violation = True
        if s.dkim_brute and not nsec_complete:
            before = set(cands.order)
            cands.add(generated_selectors(), "generated")
            cands.add(common_selectors(), "common")
            extra = [sel for sel in cands.order if sel not in before]
            results += await asyncio.gather(*(one(sel) for sel in extra))

    keys = []
    dangling = []
    tenant = ""
    for r in results:
        if r["dangling"]:
            if not (wildcard_cname and r["cname"] == wildcard_cname):
                dangling.append(r)
            continue
        if not r["records"]:
            if r["other"] and r["rcode"] == "NOERROR" and not set(r["other"]) <= wildcard_other:
                txt = r["other"][0].strip().rstrip(".")
                if re.fullmatch(r"(?:[a-z0-9-]+\.)+[a-z]{2,63}", txt, re.IGNORECASE):
                    c.warn("not_a_key", f"Selector {r['selector']} is a TXT record holding the host name {txt}: a "
                           "CNAME was entered as TXT, so the selector has no key",
                           "Replace the TXT record with a CNAME to that host name.")
                else:
                    c.warn("not_a_key", f"Selector {r['selector']} has a TXT record that is not a DKIM key",
                           r["other"][0][:200])
            continue
        if wildcard_records and set(r["records"]) <= wildcard_records:
            continue
        if wildcard_cname and r["cname"] == wildcard_cname:
            continue
        r["sources"] = cands.sources.get(r["selector"], [])
        keys.append(r)
        if r["cname"]:
            tenant = tenant or providers.cloud_tenant_from_cname(r["cname"])

    for d in dangling:
        d["cname"] = _unescape(d["cname"])
        bad_chars = sorted(set(re.sub(r"[a-z0-9._-]", "", d["cname"].lower())))
        if bad_chars:
            # Not a valid host name, so nobody can register it: a typo, not a takeover risk.
            fixed = await _typo_fix(ctx, d["cname"])
            d["suggested_target"] = fixed or None
            c.warn("dangling_cname", f"Selector {d['selector']} is a CNAME to '{d['cname']}', which is not a valid "
                   f"host name (it contains {' '.join(repr(ch) for ch in bad_chars)})"
                   + (f"; the intended target {fixed} exists and holds the key" if fixed else ""),
                   "Mail signed with this selector fails DKIM until the CNAME is corrected.")
            continue
        target_org = org_domain(d["cname"])
        org_ans = await ctx.dns.query(target_org, "NS")
        d["target_registered"] = not org_ans.nxdomain
        if org_ans.nxdomain:
            c.fail("dangling_cname_takeover", f"Selector {d['selector']} is a CNAME to {d['cname']}, whose domain "
                   f"{target_org} is not registered",
                   "Anyone who registers that domain can publish a key and sign mail as this domain.")
        else:
            fixed = await _typo_fix(ctx, d["cname"])
            hosted = providers.cloud_tenant_from_cname(d["cname"])
            if fixed:
                d["suggested_target"] = fixed
                c.warn("dangling_cname", f"Selector {d['selector']} is a CNAME to {d['cname']}, which does not exist; "
                       f"the target looks mistyped: {fixed} exists and holds the key",
                       "Mail signed with this selector fails DKIM until the CNAME is corrected.")
                continue
            if hosted:
                detail = ("The hosted mailbox service alternates between selector1 and selector2 when it rotates "
                          "keys. Mail is unaffected while the other selector signs, but a rotation onto this one "
                          "would make the domain's mail fail DKIM. Republish the key from the service's DKIM "
                          "settings (rotate keys, or disable and re-enable DKIM).")
                msg = (f"Selector {d['selector']} points to {d['cname']}, which does not exist: a key rotation "
                       "onto it would break DKIM")
            else:
                detail = ("Mail signed with this selector would fail DKIM. If the selector is no longer used, "
                          "remove the record; otherwise restore the target.")
                msg = f"Selector {d['selector']} is a CNAME to {d['cname']}, which does not exist"
            c.warn("dangling_cname", msg, detail)

    # 5. Analyse the keys.
    selectors_out = []
    seen_keys: dict[str, str] = {}
    active = 0
    for k in keys:
        if len(k["records"]) > 1:
            pkeys = {re.sub(r"\s+", "", parse_tags(r)[0].get("p", "")) for r in k["records"]}
            if len(pkeys) == 1:
                c.warn("duplicate_records", f"Selector {k['selector']} has {len(k['records'])} TXT records "
                       "publishing the same key; verification works, but the duplicates should be removed")
            else:
                c.fail("multiple_records", f"Selector {k['selector']} has {len(k['records'])} TXT records with "
                       "different keys; receivers pick one at random, so verification is unpredictable")
        rec = k["records"][0]
        info = analyze_key(rec)
        via = providers.from_dkim_cname(k["cname"]) if k["cname"] else None
        likely = None
        if via is None:
            # No CNAME to go by: name the service when exactly one detected
            # service uses this selector.
            users = [providers.BY_KEY[sk].label for sk in service_keys
                     if sk in providers.BY_KEY and k["selector"] in providers.BY_KEY[sk].selectors]
            for src in k["sources"]:
                if src.startswith("spf_account:"):
                    users = [src.split(":", 1)[1]]
            likely = users[0] if len(users) == 1 else None
        entry = {
            "selector": k["selector"],
            "name": k["name"],
            "cname": k["cname"] or None,
            "hosted_by": via.label if via else None,
            "likely_service": likely,
            "found_via": k["sources"],
            "key_type": info["key_type"],
            "bits": info["bits"],
            "revoked": info["revoked"],
            "testing": info["testing"],
            "record": rec,
            "issues": [{"status": st, "id": i, "message": m} for st, i, m in info["issues"]],
        }
        selectors_out.append(entry)
        if not info["revoked"] and not any(st == "FAIL" for st, _, _ in info["issues"]):
            active += 1
        pkey = re.sub(r"\s+", "", parse_tags(rec)[0].get("p", ""))
        if pkey and pkey in seen_keys:
            c.info("reused_key", f"Selectors {seen_keys[pkey]} and {k['selector']} publish the same key")
        elif pkey:
            seen_keys[pkey] = k["selector"]
        for st, i, m in info["issues"]:
            c.add(i, Status(st), f"Selector {k['selector']}: {m}")

    if rfc8020_violation and keys:
        node_state = "noncompliant"
        c.warn("rfc8020", f"{base} answers NXDOMAIN although keys exist below it; the nameservers violate "
               "RFC 8020 and some resolvers will treat every selector as missing")

    sends = ctx.report.sends_mail
    # No DKIM needed when the domain sends no mail: no MX/null MX, or an SPF
    # record that authorizes nobody (v=spf1 -all) on a receive-only domain.
    spf_no_senders = bool(spf.get("record")) and spf.get("authorizes_senders") is False
    no_mail = (sends is False and ctx.report.mail_profile in ("null_mx", "no_mail")) or spf_no_senders
    wildcard_revoked = any(analyze_key(r)["revoked"] for r in wildcard_records)
    if wildcard_revoked:
        c.info("wildcard_revoked", f"Wildcard key at *.{base} is revoked (empty p=): every selector not "
               "published explicitly is declared invalid")
    if keys:
        c.confidence = "high"
        if active:
            c.ok("found", f"{active} active DKIM key(s) found: " + ", ".join(e["selector"] for e in selectors_out
                                                                                 if not e["revoked"]))
        else:
            c.warn("no_active", "DKIM selectors found, but none has a usable key (all revoked or invalid)")
        if node_state in ("present", "unreliable") and not s.dkim_selectors and not nsec_complete:
            c.info("partial", "Other selectors may exist that could not be guessed")
    elif no_mail:
        c.confidence = "high" if node_state == "absent" or wildcard_revoked else "medium"
        c.ok("none_needed", "No DKIM keys found; none are needed for a domain that sends no mail")
    elif node_state == "absent" and not sends and ctx.report.mail_profile != "active":
        # No MX, and no SPF that authorizes senders: nothing suggests this
        # domain sends mail, so missing DKIM is not a failure in itself.
        c.confidence = "high"
        c.info("none_no_mail_signs", f"No DKIM keys published ({base} does not exist); the domain shows no sign "
               "of sending mail (no MX, no SPF senders)")
    elif node_state == "absent":
        c.confidence = "high"
        c.fail("none", f"No DKIM keys published: {base} does not exist (RFC 8020), so no selector can exist",
               "Mail from this domain cannot carry a valid DKIM signature; DMARC must rely on SPF alone.")
    elif node_state == "present":
        c.confidence = "low"
        c.warn("not_found", f"Names exist under {base}, but none of the {len(cands.order)} selectors tried "
               "has a key" + (" (beyond the wildcard)" if wildcard_records or wildcard_cname else ""),
               "Supply known selectors with --selector to assess the keys.")
    elif node_state == "unreliable":
        c.confidence = "low"
        c.warn("not_found", f"None of the {len(cands.order)} selectors tried has a key, and the nameservers' "
               "answers cannot show whether any keys exist",
               "Supply known selectors with --selector to assess the keys.")
    else:
        c.confidence = "low"
        c.error("lookup_failed", f"Lookup of {base} failed ({dk.rcode}); DKIM could not be assessed")

    failed = [r["selector"] for r in results if r["rcode"] not in ("NOERROR", "NXDOMAIN")]
    if failed:
        c.info("lookups_failed", f"{len(failed)} of {len(results)} selector lookups failed even after retries; keys "
               "under those selectors may have been missed", "Not checked: " + ", ".join(failed[:15])
               + (" …" if len(failed) > 15 else ""))
        if c.confidence == "high":
            c.confidence = "medium"
    if tenant:
        c.info("cloud_tenant", f"DKIM delegation reveals the hosted-mailbox tenant name '{tenant}'")
    hosts_found = {e["hosted_by"] for e in selectors_out} | {e["likely_service"] for e in selectors_out}
    for sk in service_keys:
        p = providers.BY_KEY.get(sk)
        if p and p.random_selectors and p.label not in hosts_found:
            c.info("random_selectors", f"{p.label} is in use, but it signs with random per-domain selectors, so "
                   "its DKIM keys cannot be found from DNS", "Supply them with --selector (the s= value in the "
                   "DKIM-Signature header of a message sent through it) to assess them.")
    if ct_ok is False:
        c.info("ct_failed", "Certificate Transparency search failed or timed out")

    c.data.update(
        domainkey_node=node_state,
        domainkey_node_source=node_source,
        nsec_selectors=nsec_sels,
        nsec_complete=nsec_complete,
        wildcard=bool(wildcard_records or wildcard_cname or wildcard_other),
        selectors=selectors_out,
        selectors_tried=len(cands.order),
        selector_lookups_failed=failed,
        targeted_selectors=targeted,
        services_considered=[providers.BY_KEY[k].label for k in service_keys if k in providers.BY_KEY],
        verification_records=verified,
        cloud_tenant=tenant or None,
        dangling=[{"selector": d["selector"], "cname": d["cname"], "target_registered": d.get("target_registered"),
                   "suggested_target": d.get("suggested_target")}
                  for d in dangling],
    )
    return c
