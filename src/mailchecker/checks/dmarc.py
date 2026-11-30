"""DMARC (RFC 7489, with the DMARCbis additions np= and t=)."""

from __future__ import annotations

import re

from ..context import Ctx
from ..domains import org_domain
from ..models import CheckResult

KNOWN_TAGS = {"v", "p", "sp", "np", "pct", "rua", "ruf", "fo", "rf", "ri", "adkim", "aspf", "psd", "t"}
POLICIES = ("none", "quarantine", "reject")
STRENGTH = {"none": 0, "quarantine": 1, "reject": 2}
_MAILTO = re.compile(r"^mailto:([^@\s!]+)@([^\s!]+?)(![0-9]+[kmgt]?)?$", re.IGNORECASE)


def parse(record: str) -> tuple[dict[str, str], list[str], list[str]]:
    """Returns (tags, duplicate tag names, malformed segments)."""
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
        k, v = k.strip().lower(), v.strip()
        if k in tags:
            dups.append(k)
        else:
            tags[k] = v
    return tags, dups, bad


def missing_separators(record: str) -> list[tuple[str, str]]:
    """(tag, following tag) pairs where a known tag follows another tag's value
    with no ';' between them, e.g. "rua=mailto:a@x ruf=mailto:b@x"."""
    out = []
    for part in record.split(";"):
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        for m in re.finditer(r"\s([a-z]{1,5})\s*=", v, re.IGNORECASE):
            if m.group(1).lower() in KNOWN_TAGS:
                out.append((k.strip().lower(), m.group(1).lower()))
    return out


def find_dmarc(records: list[str]) -> list[str]:
    return [r for r in records if re.match(r"^\s*v\s*=\s*DMARC1\s*(;|$)", r, re.IGNORECASE)]


async def _lookup(ctx: Ctx, domain: str):
    ans = await ctx.dns.txt(f"_dmarc.{domain}")
    return ans, find_dmarc(ans.records) if not ans.failed else []


async def run(ctx: Ctx) -> CheckResult:
    c = ctx.check("dmarc")
    domain = ctx.domain
    org = org_domain(domain)
    ans, recs = await _lookup(ctx, domain)
    if ans.failed:
        c.error("lookup_failed", f"_dmarc lookup failed: {ans.describe_failure()}")
        c.confidence = "low"
        return c

    policy_domain = domain
    inherited = False
    if not recs and org != domain:
        oans, orecs = await _lookup(ctx, org)
        if orecs:
            recs, policy_domain, inherited = orecs, org, True

    near = [r for r in ans.records if "dmarc1" in r.lower() and r not in recs]
    for r in near:
        c.warn("malformed", "TXT record at _dmarc resembles DMARC but is not valid (must start 'v=DMARC1;')", r)

    if not recs:
        c.data.update(record="", policy=None)
        c.fail("missing", "No DMARC record published",
               "Without DMARC, receivers have no instruction to reject mail that spoofs this domain.")
        return c
    if len(recs) > 1:
        c.data.update(record=" || ".join(recs), policy=None)
        c.fail("multiple", f"{len(recs)} DMARC records published; receivers ignore DMARC entirely (RFC 7489 6.6.3)")
        return c

    record = recs[0].strip()
    tags, dups, bad = parse(record)
    first = record.split(";", 1)[0].replace(" ", "").lower()
    if first != "v=dmarc1":
        c.fail("version", "DMARC record must begin with 'v=DMARC1'")
    for d in dups:
        c.fail("duplicate_tag", f"Duplicate DMARC tag '{d}'")
    for b in bad:
        c.fail("syntax", f"Malformed DMARC segment '{b}' (missing '='? a missing ';' joins tags together)")
    for k in tags:
        if k not in KNOWN_TAGS:
            c.warn("unknown_tag", f"Unknown DMARC tag '{k}' is ignored by receivers")
    glued = missing_separators(record)
    for prev, nxt in glued:
        c.warn("missing_separator", f"Missing ';' before '{nxt}=': receivers read it as part of the {prev}= value, "
               f"so {nxt}= is ignored" + (" and the reporting address is invalid" if prev in ("rua", "ruf") else ""),
               "Separate DMARC tags with semicolons.")

    if inherited:
        c.info("inherited", f"No record at _dmarc.{domain}; the organizational domain's policy ({org}) applies")

    p = tags.get("p", "").lower()
    sp = tags.get("sp", "").lower()
    np_ = tags.get("np", "").lower()
    if not p:
        c.fail("no_policy", "DMARC record has no p= tag; it is treated as invalid (or as p=none if rua= is valid)")
    elif p not in POLICIES:
        c.fail("bad_policy", f"Invalid p={p}")
        p = ""
    elif p == "none":
        c.warn("policy_none", "p=none: monitoring only; spoofed mail is still delivered")
    elif p == "quarantine":
        c.ok("policy", "p=quarantine: failing mail goes to spam")
    else:
        c.ok("policy", "p=reject: failing mail is rejected")

    # The policy that applies to this exact domain when it is a subdomain.
    effective = p
    if inherited:
        effective = sp or p
        if sp and sp in POLICIES:
            c.info("subdomain_policy", f"Effective policy for {domain} is sp={sp} from {org}")

    for tag, val in (("sp", sp), ("np", np_)):
        if not val:
            continue
        if val not in POLICIES:
            c.fail(f"bad_{tag}", f"Invalid {tag}={val}")
        elif p in POLICIES and STRENGTH[val] < STRENGTH[p]:
            what = "subdomains" if tag == "sp" else "non-existent subdomains"
            c.warn(f"weak_{tag}", f"{tag}={val} is weaker than p={p}: {what} can be spoofed more easily")

    pct = tags.get("pct")
    if pct is not None:
        try:
            n = int(pct)
            if not 0 <= n <= 100:
                c.fail("bad_pct", f"pct={pct} is outside 0-100")
            elif n < 100 and p in ("quarantine", "reject"):
                c.warn("partial_pct", f"pct={n}: the policy applies to only {n}% of failing mail")
        except ValueError:
            c.fail("bad_pct", f"pct={pct} is not an integer")

    if tags.get("t", "").lower() == "y":
        c.warn("testing", "t=y (testing mode): receivers apply one level less strict than the stated policy")

    for tag in ("adkim", "aspf"):
        v = tags.get(tag, "r").lower()
        if v not in ("r", "s"):
            c.fail(f"bad_{tag}", f"{tag}={v} must be 'r' or 's'")
        elif v == "s":
            c.info(f"strict_{tag}", f"{tag}=s: strict alignment (exact domain match) is required")

    fo = tags.get("fo")
    if fo is not None:
        opts = [x.strip() for x in fo.split(":")]
        if any(o not in ("0", "1", "d", "s") for o in opts):
            c.fail("bad_fo", f"fo={fo} has invalid options (allowed: 0, 1, d, s)")
    if "rf" in tags and tags["rf"].lower() != "afrf":
        c.warn("bad_rf", f"rf={tags['rf']} is not a supported report format (afrf)")
    if "ri" in tags:
        try:
            int(tags["ri"])
        except ValueError:
            c.fail("bad_ri", f"ri={tags['ri']} is not an integer")

    # Reporting addresses, and external destination authorization (RFC 7489 7.1).
    external_checked = []
    for tag in ("rua", "ruf"):
        if tag not in tags:
            continue
        for uri in [u.strip() for u in tags[tag].split(",") if u.strip()]:
            m = _MAILTO.match(uri)
            if not m and any(prev == tag for prev, _ in glued):
                continue  # already reported as a missing separator
            if not m:
                c.warn(f"{tag}_uri", f"{tag} destination '{uri}' is not a mailto: URI; receivers will not use it")
                continue
            dest = m.group(2).lower().rstrip(".")
            if org_domain(dest) == org_domain(policy_domain):
                continue
            auth_name = f"{policy_domain}._report._dmarc.{dest}"
            a = await ctx.dns.txt(auth_name)
            authorized = bool(find_dmarc(a.records))
            external_checked.append({"tag": tag, "destination": dest, "authorized": authorized})
            if a.failed:
                c.error("external_auth", f"Could not check external {tag} authorization at {auth_name}")
            elif not authorized:
                c.warn("external_unauthorized",
                       f"{tag} destination {dest} has not authorized reports for {policy_domain}; "
                       "receivers will not send them", f"Expected a v=DMARC1 TXT record at {auth_name}")
    if "rua" not in tags:
        c.warn("no_rua", "No rua= aggregate report address: no visibility into who sends as this domain")
    if "ruf" in tags:
        c.info("ruf", "ruf= forensic reports requested; few receivers send them and they may contain personal data")

    c.data.update(
        record=record,
        policy_domain=policy_domain,
        inherited=inherited,
        policy=p or None,
        subdomain_policy=sp or None,
        nonexistent_policy=np_ or None,
        effective_policy=effective or None,
        pct=int(pct) if pct and pct.isdigit() else 100,
        adkim=tags.get("adkim", "r"),
        aspf=tags.get("aspf", "r"),
        rua=tags.get("rua", ""),
        ruf=tags.get("ruf", ""),
        external_destinations=external_checked,
        enforcing=effective in ("quarantine", "reject") and tags.get("t", "").lower() != "y",
    )
    return c
