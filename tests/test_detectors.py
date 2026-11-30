import pytest
from conftest import C2, DGA_HOST, HUMAN, IMPLANT, TUNNEL_HOST

from phonehome import beacon, dns, hunt, read
from phonehome.dga import NGramModel, score


def test_reads_all_three_formats(logs):
    conn, dns_events, proxy = (read(logs[k]) for k in ("conn", "dns", "proxy"))
    assert len(conn) == 360 and conn[0].bytes is not None
    assert len(dns_events) == 570 and dns_events[0].query and dns_events[0].rcode
    assert len(proxy) == 20 and proxy[0].ts > 1.7e9  # ISO timestamps parsed
    assert [e.ts for e in conn] == sorted(e.ts for e in conn)


def test_beacon_found_and_human_ignored(logs):
    found = {(b.src, b.dst): b for b in beacon.find(read(logs["conn"]))}
    implant = found[(IMPLANT, C2)]
    assert implant.score >= 0.85
    assert 58 <= implant.interval <= 62 and implant.connections == 300
    assert found[(HUMAN, "198.51.100.7")].score < 0.6


def test_nxdomain_burst(logs):
    bursts = dns.nxdomain_bursts(read(logs["dns"]))
    assert [b.src for b in bursts] == [DGA_HOST]
    assert bursts[0].failed_domains == 150


def test_tunnel(logs):
    found = dns.tunnels(read(logs["dns"]))
    assert [t.domain for t in found] == ["data-sync.net"]
    assert found[0].sources == (TUNNEL_HOST,) and found[0].odd_qtype_share == 1.0


@pytest.mark.parametrize("name", ["qxzv7kp2mwr9tj4h.com", "a1b2c3d4e5f6g7.biz", "nvjqmxtzrwpk.com"])
def test_dga_names_score_high(name):
    assert score(name).score >= 0.7


@pytest.mark.parametrize(
    "name", ["stackoverflow.com", "washingtonpost.com", "googleusercontent.com", "doubleclick.net"]
)
def test_real_names_score_low(name):
    assert score(name).score < 0.7


def test_short_names_and_ips_are_not_scored():
    assert score("bit.ly") is None and score("203.0.113.9") is None


def test_hunt_ranks_everything_and_ignores_benign(logs):
    events = sorted(read(logs["conn"]) + read(logs["dns"]), key=lambda e: e.ts)
    findings = hunt(events)
    kinds = {f.kind for f in findings}
    assert kinds == {"beacon", "dga", "nxdomain", "tunnel"}
    subjects = " ".join(f.subject for f in findings)
    assert HUMAN not in subjects and "stackoverflow" not in subjects
    dga_findings = [f for f in findings if f.kind == "dga"]
    assert [f.subject for f in dga_findings] == [DGA_HOST]  # grouped per host
    assert dga_findings[0].evidence["domains"] == 150
    assert findings == sorted(findings, key=lambda f: -f.score)


def test_model_roundtrip(tmp_path):
    model = NGramModel().train(["wikipedia", "stackoverflow", "cloudflare"] * 50)
    model.save(tmp_path / "m.json")
    loaded = NGramModel.load(tmp_path / "m.json")
    assert loaded.logprob("wikipedia") == pytest.approx(model.logprob("wikipedia"))
    assert loaded.logprob("wikipedia") > loaded.logprob("qxzvkpmwrtjh")


def test_model_rejects_other_files(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text('{"format": "something-else"}')
    with pytest.raises(ValueError):
        NGramModel.load(bad)


def test_bursty_sessions_are_not_beacons(logs):
    """Regular within a session but with day-long pauses between sessions: not a beacon."""
    assert all(b.score < 0.7 for b in beacon.find(read(logs["proxy"])))


def test_beacon_with_jitter_still_found():
    import random

    from phonehome.events import Event

    rng = random.Random(3)
    t, events = 0.0, []
    for _ in range(100):
        t += 300 * (1 + rng.uniform(-0.15, 0.15))  # random ±15% jitter, a common implant setting
        events.append(Event(ts=t, src="10.0.0.9", dst="198.51.100.99", bytes=400))
    assert beacon.find(events)[0].score >= 0.7
