"""Mail service fingerprints.

Each entry ties a hosted mail service to the traces it leaves in DNS (MX host
names, SPF include targets, apex verification TXT records, DKIM CNAME
targets, network owner names) and to the DKIM selectors it is known to use.
They identify the services a domain uses, which in turn tells the DKIM
discovery which selectors to try first.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Provider:
    key: str
    label: str
    mx: tuple[str, ...] = ()  # MX host name suffixes ("re:" prefix: a regular expression)
    spf: tuple[str, ...] = ()  # substrings of SPF include:/redirect= targets
    verification: tuple[str, ...] = ()  # case-insensitive prefixes of apex TXT records
    dkim_cname: tuple[str, ...] = ()  # substrings of DKIM selector CNAME targets
    rdap: tuple[str, ...] = ()  # lower-case substrings of network owner names
    selectors: tuple[str, ...] = ()  # DKIM selectors, most likely first
    roles: tuple[str, ...] = field(default=("mailbox",))  # mailbox | gateway | sender
    # (regex on an SPF include target, selector templates using its groups):
    # selectors that embed an account ID also found in the SPF include.
    spf_selector_patterns: tuple[tuple[str, tuple[str, ...]], ...] = ()
    random_selectors: bool = False  # signs with unguessable per-domain selectors


PROVIDERS: tuple[Provider, ...] = (
    Provider("m365", "Microsoft 365 / Exchange Online",
             mx=("mail.protection.outlook.com", "mx.microsoft", "mail.protection.office365.us"),
             spf=("spf.protection.outlook.com", "spf.protection.office365.us"),
             verification=("ms=",),
             dkim_cname=("onmicrosoft.com", "onmicrosoft.us", "dkim.mail.microsoft"),
             rdap=("microsoft",),
             selectors=("selector1", "selector2")),
    Provider("google", "Google Workspace",
             mx=("google.com", "googlemail.com"),
             spf=("_spf.google.com", "_netblocks.google.com"),
             verification=("google-site-verification=",),
             rdap=("google",),
             selectors=("google", "google1", "google2", "googlemail", "20230601", "20221208",
                        "20210112", "20161025")),
    Provider("amazon_ses", "Amazon SES",
             mx=(r"re:^inbound-smtp\.[a-z0-9-]+\.amazonaws\.com$",),
             spf=("amazonses.com",),
             verification=("amazonses:",),
             dkim_cname=("dkim.amazonses.com",),
             rdap=("amazon",),
             selectors=("amazonses", "ses"), roles=("sender",), random_selectors=True),
    Provider("proofpoint", "Proofpoint",
             mx=("pphosted.com", "ppe-hosted.com", "gpphosted.com"),
             spf=("pphosted.com", "ppe-hosted.com", "gpphosted.com"),
             rdap=("proofpoint",),
             selectors=("proofpoint", "pp", "pp1", "pp2", "proofpoint20190222"), roles=("gateway",)),
    Provider("mimecast", "Mimecast",
             mx=("mimecast.com", "mimecast.co.za", "mimecast-offshore.com"),
             spf=("mimecast.com", "mimecast.co.za"),
             rdap=("mimecast",),
             selectors=("mimecast", "mimecast20120113", "mimecast20190104", "mimecast20190301",
                        "mimecast20190502", "mimecast20200901", "mimecast20230622", "mc", "mc1", "mc2"),
             roles=("gateway",)),
    Provider("barracuda", "Barracuda Email Security",
             mx=("barracudanetworks.com",),
             spf=("barracudanetworks.com",),
             rdap=("barracuda",), roles=("gateway",)),
    Provider("cisco", "Cisco Secure Email",
             mx=("iphmx.com",),
             spf=("iphmx.com",),
             rdap=("cisco", "ironport"), roles=("gateway",)),
    Provider("trendmicro", "Trend Micro Email Security",
             mx=("tmes.trendmicro.com", "tmes.trendmicro.eu", "trendmicro.com"),
             spf=("tmes.trendmicro.com", "trendmicro.com"),
             rdap=("trend micro",), roles=("gateway",)),
    Provider("sendgrid", "SendGrid",
             spf=("sendgrid.net",),
             dkim_cname=("sendgrid.net",),
             rdap=("sendgrid",),
             selectors=("s1", "s2", "smtpapi", "sm", "sg", "em"), roles=("sender",)),
    Provider("mailchimp", "Mailchimp / Mandrill",
             spf=("mcsv.net", "mandrillapp.com", "mailchimp"),
             verification=("mandrill_verify.",),
             dkim_cname=("mcsv.net", "mandrillapp.com"),
             selectors=("k1", "k2", "k3", "mte1", "mte2", "mandrill"), roles=("sender",)),
    Provider("mailgun", "Mailgun",
             mx=("mailgun.org",),
             spf=("mailgun.org", "mailgun.com"),
             dkim_cname=("mailgun.org",),
             rdap=("mailgun",),
             selectors=("mailo", "mg", "krs", "pic", "smtp", "mx", "k1", "s1"), roles=("sender",)),
    Provider("sparkpost", "SparkPost / Bird",
             spf=("sparkpostmail.com", "sparkpost.com"),
             dkim_cname=("sparkpostmail.com",),
             selectors=("scph0316", "scph1220", "scph0619", "scph0820", "scph0221", "scph0622", "sp"),
             roles=("sender",)),
    Provider("postmark", "Postmark",
             spf=("mtasv.net", "postmarkapp.com"),
             dkim_cname=("mtasv.net",),
             selectors=("pm", "postmark", "pm1", "pm2"), roles=("sender",), random_selectors=True),
    Provider("hubspot", "HubSpot",
             spf=("hubspotemail.net", "hubspot"),
             verification=("hubspot-developer-verification=",),
             dkim_cname=("hubspotemail.net",),
             selectors=("hs1", "hs2", "hubspot"), roles=("sender",),
             spf_selector_patterns=((r"^(\d+)\.spf\d*\.hubspotemail\.net$", ("hs1-{0}", "hs2-{0}")),)),
    Provider("salesforce", "Salesforce / Marketing Cloud",
             spf=("salesforce.com", "exacttarget.com"),
             dkim_cname=("exacttarget.com", "salesforce.com"),
             selectors=("sf1", "sf2", "salesforce", "200608", "et", "sf"), roles=("sender",)),
    Provider("zoho", "Zoho Mail",
             mx=("zoho.com", "zoho.eu", "zoho.in", "zoho.com.au", "zohomail.com"),
             spf=("zoho.com", "zoho.eu", "zoho.in", "zohomail"),
             verification=("zoho-verification=",),
             rdap=("zoho",),
             selectors=("zmail", "zoho", "zm1", "zm2", "zohomail")),
    Provider("fastmail", "Fastmail",
             mx=("messagingengine.com",),
             spf=("messagingengine.com",),
             dkim_cname=("fmhosted.com", "messagingengine.com"),
             rdap=("fastmail",),
             selectors=("fm1", "fm2", "fm3", "mesmtp")),
    Provider("rackspace", "Rackspace Email",
             mx=("emailsrvr.com",),
             spf=("emailsrvr.com",),
             rdap=("rackspace",),
             selectors=("rackspace", "rs1", "rs2")),
    Provider("proton", "Proton Mail",
             mx=("protonmail.ch", "proton.ch"),
             spf=("protonmail.ch", "proton.ch"),
             verification=("protonmail-verification=",),
             dkim_cname=("protonmail.ch", "proton.ch"),
             selectors=("protonmail", "protonmail2", "protonmail3")),
    Provider("zendesk", "Zendesk",
             spf=("mail.zendesk.com", "zendesk.com"),
             verification=("zendeskverification=",),
             dkim_cname=("zendesk.com",),
             selectors=("zendesk1", "zendesk2"), roles=("sender",)),
    Provider("mailjet", "Mailjet",
             spf=("mailjet.com",),
             verification=("mailjet-domain-validation=",),
             selectors=("mailjet",), roles=("sender",)),
    Provider("brevo", "Brevo (Sendinblue)",
             spf=("sendinblue.com", "brevo.com"),
             verification=("sendinblue-code:", "brevo-code:"),
             dkim_cname=("sendinblue.com", "brevo.com"),
             selectors=("mail", "brevo1", "brevo2"), roles=("sender",)),
    Provider("constantcontact", "Constant Contact",
             spf=("constantcontact.com",),
             dkim_cname=("ccsend.com",),
             selectors=("ctct1", "ctct2"), roles=("sender",)),
    Provider("klaviyo", "Klaviyo",
             spf=("klaviyo",),
             selectors=("kl", "kl2"), roles=("sender",)),
    Provider("intercom", "Intercom",
             spf=("intercom.io",),
             dkim_cname=("intercom.io",),
             selectors=("intercom", "ic"), roles=("sender",)),
    Provider("freshworks", "Freshdesk / Freshworks",
             spf=("freshdesk.com", "freshemail.io"),
             selectors=("fd", "fd2", "freshdesk"), roles=("sender",)),
    Provider("atlassian", "Atlassian",
             spf=("atlassian.net", "atlassian.com"),
             verification=("atlassian-domain-verification=",),
             dkim_cname=("atlassian.net",),
             selectors=("s1", "s2"), roles=("sender",)),
    Provider("marketo", "Marketo",
             spf=("mktomail.com",),
             dkim_cname=("mktomail.com", "marketo"),
             selectors=("m1", "m2", "m3"), roles=("sender",)),
    Provider("cvent", "Cvent",
             spf=("cvent",),
             dkim_cname=("eventscloud.com", "cvent"),
             selectors=("krs",), roles=("sender",)),
    Provider("smtp2go", "SMTP2GO",
             spf=("smtp2go.com",),
             dkim_cname=("smtp2go.net",),
             selectors=("s2020", "s2021", "s2022", "s2023", "s2024", "s2025"), roles=("sender",)),
    Provider("ionos", "IONOS",
             mx=("ionos.com", "ionos.de", "1and1.com", "kundenserver.de"),
             spf=("_spf.perfora.net", "_spf-us.ionos.com", "ionos"),
             rdap=("ionos", "1&1"),
             selectors=("s1-ionos", "s2-ionos")),
    Provider("godaddy", "GoDaddy Email",
             mx=("secureserver.net",),
             spf=("secureserver.net",),
             rdap=("godaddy",)),
    Provider("yandex", "Yandex Mail",
             mx=("yandex.net", "yandex.ru"),
             spf=("_spf.yandex.net",),
             verification=("yandex-verification:",),
             selectors=("mail",)),
)

BY_KEY = {p.key: p for p in PROVIDERS}


def _host_matches(host: str, suffix: str) -> bool:
    host = host.lower().rstrip(".")
    return host == suffix or host.endswith("." + suffix)


def _mx_matches(host: str, pattern: str) -> bool:
    if pattern.startswith("re:"):
        return re.match(pattern[3:], host.lower().rstrip(".")) is not None
    return _host_matches(host, pattern)


def from_mx_host(host: str) -> Provider | None:
    for p in PROVIDERS:
        if any(_mx_matches(host, s) for s in p.mx):
            return p
    return None


def from_spf_target(target: str) -> Provider | None:
    t = target.lower()
    for p in PROVIDERS:
        if any(s in t for s in p.spf):
            return p
    return None


def from_verification_txt(txt: str) -> Provider | None:
    t = txt.strip().lower()
    for p in PROVIDERS:
        if any(t.startswith(v) for v in p.verification):
            return p
    return None


def from_dkim_cname(target: str) -> Provider | None:
    t = target.lower()
    for p in PROVIDERS:
        if any(s in t for s in p.dkim_cname):
            return p
    return None


def from_network_owner(name: str) -> Provider | None:
    n = name.lower()
    for p in PROVIDERS:
        if any(s in n for s in p.rdap):
            return p
    return None


_TENANT = re.compile(r"_domainkey\.([a-z0-9-]+)\.(?:onmicrosoft\.(?:com|us)|[a-z0-9-]+\.dkim\.mail\.microsoft)$")


def cloud_tenant_from_cname(target: str) -> str:
    """Tenant name from a hosted-mailbox DKIM CNAME target, e.g.
    selector1-example-com._domainkey.<tenant>.onmicrosoft.com."""
    m = _TENANT.search(target.lower().rstrip("."))
    return m.group(1) if m else ""


def selectors_from_spf_target(target: str) -> list[tuple["Provider", str]]:
    """Selectors derivable from an SPF include target that embeds an account ID,
    e.g. 12345.spf08.hubspotemail.net -> hs1-12345, hs2-12345."""
    out = []
    t = target.lower().rstrip(".")
    for p in PROVIDERS:
        for pattern, templates in p.spf_selector_patterns:
            m = re.match(pattern, t)
            if m:
                out += [(p, tpl.format(*m.groups())) for tpl in templates]
    return out
