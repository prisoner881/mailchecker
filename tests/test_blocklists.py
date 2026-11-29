from helpers import make_ctx, run, status_of

from mailchecker.checks import blocklists
from mailchecker.checks.blocklists import ZONES, Zone, classify

ZEN = next(z for z in ZONES if z.key == "spamhaus_zen")


def test_classify_listing_refusal_and_allow_codes():
    assert classify(ZEN, []) == "clean"
    assert classify(ZEN, ["127.0.0.2"]) == "listed"
    assert classify(ZEN, ["127.255.255.254"]) == "refused"
    karma = next(z for z in ZONES if z.key == "hostkarma")
    assert classify(karma, ["127.0.0.1", "127.0.1.1"]) == "clean"  # allow-listed
    assert classify(karma, ["127.0.0.2"]) == "listed"


def test_keyed_zone_replaces_free_zone():
    ctx = make_ctx({}, blocklists=True, spamhaus_dqs_key="KEY")
    keys = {z.key for z in blocklists.active_zones(ctx)}
    assert "spamhaus_zen_dqs" in keys and "spamhaus_zen" not in keys
    assert blocklists.query_name(ctx, next(z for z in ZONES if z.key == "spamhaus_zen_dqs"), "192.0.2.1") \
        == "1.2.0.192.KEY.zen.dq.spamhaus.net"


def test_listing_found_and_dead_zone_skipped(monkeypatch):
    zones = (
        Zone("good", "Good list", "bl.good.test", "ip"),
        Zone("dead", "Dead list", "bl.dead.test", "ip"),
        Zone("dom", "Domain list", "dbl.good.test", "domain", test="test.good.test"),
    )
    monkeypatch.setattr(blocklists, "ZONES", zones)
    zone = {
        "2.0.0.127.bl.good.test": {"A": ["127.0.0.2"]},  # health test entry
        "1.1.1.1.bl.good.test": {"A": ["127.0.0.2"], "TXT": ["listed for spam"]},
        "test.good.test.dbl.good.test": {"A": ["127.0.1.2"]},
    }
    ctx = make_ctx(zone, blocklists=True)
    ctx.check("mx").data["ips"] = ["1.1.1.1", "8.8.8.8"]
    c = run(blocklists.run(ctx))
    assert status_of(c, "listed_good") == "FAIL"
    assert [l["target"] for l in c.data["listings"]] == ["1.1.1.1"]
    assert "Dead list" in c.data["zones_unavailable"]
    assert c.data["zones_used"] == ["Good list", "Domain list"]


def test_sender_score_and_ipv6_only_zone(monkeypatch):
    zones = (
        Zone("score", "Score (reputation)", "score.test", "ip", score=True, refused=("127.255.255.255",), test=""),
        Zone("v6", "V6 list", "v6.test", "ip", ipv6=True, ipv4=False, test=""),
    )
    monkeypatch.setattr(blocklists, "ZONES", zones)
    zone = {"1.1.1.1.score.test": {"A": ["127.0.4.42"]}, "8.8.8.8.score.test": {"A": ["127.0.4.95"]}}
    ctx = make_ctx(zone, blocklists=True)
    ctx.check("mx").data["ips"] = ["1.1.1.1", "8.8.8.8"]
    ctx.check("spf").data["own_ips"] = ["1.1.1.1"]  # the MX address also sends
    c = run(blocklists.run(ctx))
    scores = {s["ip"]: s["score"] for s in c.data["reputation_scores"]}
    assert scores == {"1.1.1.1": 42, "8.8.8.8": 95}
    assert status_of(c, "score_score") == "WARN"
    assert c.data["listings"] == []
    assert not any(n.startswith("1.1.1.1.v6") for n, _ in ctx.dns.backend.asked)


def test_zone_refusing_health_probe_is_unusable(monkeypatch):
    zones = (Zone("ref", "Refuser", "ref.test", "ip", refused=("127.255.255.255",), test=""),)
    monkeypatch.setattr(blocklists, "ZONES", zones)
    ctx = make_ctx({"1.0.0.127.ref.test": {"A": ["127.255.255.255"]}}, blocklists=True)
    c = run(blocklists.run(ctx))
    assert "Refuser" in c.data["zones_unavailable"]


def test_ipv4_mapped_reversal_has_no_dots_inside_labels():
    from mailchecker.dns import reverse_ip

    labels = reverse_ip("::ffff:7f00:2").split(".")
    assert len(labels) == 32 and all(len(x) == 1 for x in labels)


def test_third_party_relay_listing_is_labelled_and_downgraded(monkeypatch):
    zones = (Zone("major", "Major list", "bl.major.test", "ip", test=""),
             Zone("minor", "Minor list", "bl.minor.test", "ip", severity="WARN", test=""))
    monkeypatch.setattr(blocklists, "ZONES", zones)
    zone = {"1.1.1.1.bl.major.test": {"A": ["127.0.0.2"]}, "1.1.1.1.bl.minor.test": {"A": ["127.0.0.2"]}}
    ctx = make_ctx(zone, blocklists=True)
    ctx.check("spf").data["relay_ips"] = [{"ip": "1.1.1.1", "host": "relay.provider.test"}]
    c = run(blocklists.run(ctx))
    assert status_of(c, "relay_listed_major") == "WARN"
    assert status_of(c, "relay_listed_minor") == "INFO"
    f = next(f for f in c.findings if f.id == "blocklists.relay_listed_major")
    assert "Third-party relay 1.1.1.1 (relay.provider.test" in f.message and "only the provider" in f.detail
    assert c.data["listings"][0]["relay_host"] == "relay.provider.test"


def test_score_zone_answering_the_health_probe_stays_usable(monkeypatch):
    zones = (Zone("score", "Score (reputation)", "score.test", "ip", score=True, refused=("127.255.255.255",),
                  test=""),)
    monkeypatch.setattr(blocklists, "ZONES", zones)
    zone = {"1.0.0.127.score.test": {"A": ["127.0.4.0"]}, "1.1.1.1.score.test": {"A": ["127.0.4.88"]}}
    ctx = make_ctx(zone, blocklists=True)
    ctx.check("mx").data["ips"] = ["1.1.1.1"]
    c = run(blocklists.run(ctx))
    assert c.data["zones_unavailable"] == {}
    assert c.data["reputation_scores"][0]["score"] == 88


def test_failed_lookups_are_retried_without_the_cache(monkeypatch):
    from helpers import FakeBackend

    from mailchecker.dns import SERVFAIL, Answer

    class Flaky(FakeBackend):
        calls = 0

        async def resolve(self, name, rdtype):
            if name.startswith("1.1.1.1.bl.slow.test"):
                Flaky.calls += 1
                if Flaky.calls <= 5:  # outlasts the DNS layer's own retries; ours recovers
                    return Answer(name, rdtype, SERVFAIL)
            return await super().resolve(name, rdtype)

    zones = (Zone("slow", "Slow list", "bl.slow.test", "ip", test=""),)
    monkeypatch.setattr(blocklists, "ZONES", zones)
    monkeypatch.setattr(blocklists, "RETRY_DELAYS", (0, 0))
    ctx = make_ctx({"1.1.1.1.bl.slow.test": {"A": ["127.0.0.2"]}}, blocklists=True)
    ctx.run.dns.backend = ctx.run.dnsbl_dns.backend = Flaky({"1.1.1.1.bl.slow.test": {"A": ["127.0.0.2"]}})
    ctx.check("mx").data["ips"] = ["1.1.1.1"]
    c = run(blocklists.run(ctx))
    assert status_of(c, "listed_slow") == "FAIL"
    assert status_of(c, "lookup_errors") is None


def test_low_score_on_inbound_only_mx_is_info(monkeypatch):
    zones = (Zone("score", "Score (reputation)", "score.test", "ip", score=True, refused=("127.255.255.255",),
                  test=""),)
    monkeypatch.setattr(blocklists, "ZONES", zones)
    ctx = make_ctx({"1.1.1.1.score.test": {"A": ["127.0.4.53"]}, "2.2.2.2.score.test": {"A": ["127.0.4.40"]}},
                   blocklists=True)
    ctx.check("mx").data["ips"] = ["1.1.1.1"]
    ctx.check("spf").data.update(own_ips=[], relay_ips=[{"ip": "2.2.2.2", "host": "relay.provider.test"}])
    c = run(blocklists.run(ctx))
    by_ip = {f.message.split()[2].rstrip(":"): f for f in c.findings if f.id == "blocklists.score_score"}
    assert by_ip["1.1.1.1"].status.value == "INFO" and "inbound-only" in by_ip["1.1.1.1"].message
    assert by_ip["2.2.2.2"].status.value == "WARN"  # a relay that sends the domain's mail
    assert {s["ip"]: s["sends_mail"] for s in c.data["reputation_scores"]} == {"1.1.1.1": False, "2.2.2.2": True}


def test_network_wide_list_hits_collapse_into_one_finding(monkeypatch):
    zones = (Zone("uceprotect3", "UCEPROTECT Level 3 (ASN)", "l3.test", "ip", severity="INFO", aggregate=True,
                  test=""),)
    monkeypatch.setattr(blocklists, "ZONES", zones)
    ips = ["1.1.1.1", "1.1.1.2", "1.1.1.3"]
    ctx = make_ctx({f"{'.'.join(reversed(ip.split('.')))}.l3.test": {"A": ["127.0.0.2"]} for ip in ips},
                   blocklists=True)
    ctx.check("mx").data["ips"] = ips
    c = run(blocklists.run(ctx))
    hits = [f for f in c.findings if f.id == "blocklists.listed_uceprotect3"]
    assert len(hits) == 1 and hits[0].message.startswith("3 address(es)") and "whole networks" in hits[0].message
    assert len(c.data["listings"]) == 3  # the data still has every listing


def test_listing_of_inbound_only_mx_is_downgraded(monkeypatch):
    zones = (Zone("major", "Major list", "bl.major.test", "ip", test=""),)
    monkeypatch.setattr(blocklists, "ZONES", zones)
    ctx = make_ctx({"1.1.1.1.bl.major.test": {"A": ["127.0.0.2"]}, "2.2.2.2.bl.major.test": {"A": ["127.0.0.2"]}},
                   blocklists=True)
    ctx.check("mx").data.update(ips=["1.1.1.1", "2.2.2.2"], inbound_providers=["Proofpoint"])
    ctx.check("spf").data["own_ips"] = ["2.2.2.2"]  # this MX address also sends
    c = run(blocklists.run(ctx))
    msgs = sorted((f.status.value, f.message) for f in c.findings if f.id == "blocklists.listed_major")
    assert msgs[0][0] == "FAIL" and "2.2.2.2" in msgs[0][1]
    assert msgs[1][0] == "WARN" and "Inbound-only MX address 1.1.1.1" in msgs[1][1]


def test_listings_on_one_list_are_grouped(monkeypatch):
    zones = (Zone("major", "Major list", "bl.major.test", "ip", test=""),)
    monkeypatch.setattr(blocklists, "ZONES", zones)
    ips = ["1.1.1.1", "1.1.1.2", "1.1.1.3"]
    ctx = make_ctx({f"{'.'.join(reversed(ip.split('.')))}.bl.major.test": {"A": ["127.0.0.2"]} for ip in ips},
                   blocklists=True)
    ctx.check("spf").data.update(own_ips=ips, relay_ips=[])
    c = run(blocklists.run(ctx))
    hits = [f for f in c.findings if f.id == "blocklists.listed_major"]
    assert len(hits) == 1 and hits[0].status.value == "FAIL"
    assert hits[0].message.startswith("3 SPF addresses are listed on Major list: 1.1.1.1, 1.1.1.2, 1.1.1.3")
    assert len(c.data["listings"]) == 3
