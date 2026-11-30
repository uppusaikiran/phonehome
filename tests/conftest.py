"""A synthetic day of network traffic written in three log formats. All hosts are made up
(RFC 1918 / RFC 5737 addresses, .example-style names); nothing here is real telemetry."""

from __future__ import annotations

import json
import random
import string
from pathlib import Path

import pytest

START = 1_700_000_000.0
IMPLANT, HUMAN, DGA_HOST, TUNNEL_HOST = "10.0.0.23", "10.0.0.5", "10.0.0.66", "10.0.0.41"
C2 = "203.0.113.50"


def _rand_label(rng: random.Random, n: int) -> str:
    return "".join(rng.choice(string.ascii_lowercase + string.digits) for _ in range(n))


@pytest.fixture
def logs(tmp_path: Path) -> dict[str, Path]:
    rng = random.Random(42)

    # conn.log (Zeek TSV): an implant beaconing every 60s ±2s with ~512 bytes, and a human
    # who visits the same site at irregular times with varied sizes.
    conn = ["#separator \\x09", "#fields\tts\tuid\tid.orig_h\tid.resp_h\torig_bytes\tresp_bytes"]
    t = START
    for i in range(300):
        t += 60 + rng.uniform(-2, 2)
        conn.append(
            f"{t:.3f}\tC{i}\t{IMPLANT}\t{C2}\t{rng.randint(300, 304)}\t{rng.randint(208, 212)}"
        )
    t = START
    for i in range(60):
        t += rng.expovariate(1 / 400)
        conn.append(
            f"{t:.3f}\tH{i}\t{HUMAN}\t198.51.100.7\t{rng.randint(200, 90000)}\t"
            f"{rng.randint(1000, 900000)}"
        )
    conn_path = tmp_path / "conn.log"
    conn_path.write_text("\n".join(conn) + "\n")

    # dns.log (Zeek JSON lines): normal lookups, a DGA host failing on random names, and a tunnel.
    dns = []
    benign = ["wikipedia.org", "stackoverflow.com", "cloudflare.com", "nytimes.com", "github.com"]
    t = START
    for _ in range(200):
        t += rng.expovariate(1 / 37)  # people look things up at irregular times
        dns.append(
            {
                "ts": t,
                "id.orig_h": HUMAN,
                "query": rng.choice(benign),
                "qtype_name": "A",
                "rcode_name": "NOERROR",
            }
        )
    for i in range(150):
        dns.append(
            {
                "ts": START + 5000 + i,
                "id.orig_h": DGA_HOST,
                "query": f"{_rand_label(rng, 14)}.com",
                "qtype_name": "A",
                "rcode_name": "NXDOMAIN",
            }
        )
    for i in range(220):
        dns.append(
            {
                "ts": START + 9000 + i * 3,
                "id.orig_h": TUNNEL_HOST,
                "query": f"{_rand_label(rng, 48)}.data-sync.net",
                "qtype_name": "TXT",
                "rcode_name": "NOERROR",
            }
        )
    dns_path = tmp_path / "dns.log"
    dns_path.write_text("\n".join(json.dumps(d) for d in dns) + "\n")

    # proxy.csv: generic CSV with ISO timestamps.
    proxy = ["timestamp,src_ip,host,bytes"]
    for i in range(20):
        proxy.append(f"2026-01-0{1 + i % 9}T10:{i:02d}:00Z,{HUMAN},news.example.com,{1000 + i}")
    proxy_path = tmp_path / "proxy.csv"
    proxy_path.write_text("\n".join(proxy) + "\n")

    return {"conn": conn_path, "dns": dns_path, "proxy": proxy_path}
