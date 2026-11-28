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
