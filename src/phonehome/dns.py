"""DNS behaviours: NXDOMAIN bursts (DGA malware hunting for its live server) and tunneling
(data smuggled out inside long, random, never-repeating subdomains)."""

from __future__ import annotations

import statistics
from collections import defaultdict
from dataclasses import dataclass

from phonehome.domains import entropy, registrable, split
from phonehome.events import Event

TUNNEL_QTYPES = {"TXT", "NULL", "ANY", "CNAME", "MX"}


@dataclass(frozen=True)
class NXBurst:
    src: str
    score: float
    failed_domains: int
    lookups: int
    failure_ratio: float
    examples: tuple[str, ...]


@dataclass(frozen=True)
class Tunnel:
    domain: str
    score: float
    queries: int
    unique_subdomains: int
    mean_length: float
    mean_entropy: float
    odd_qtype_share: float
    sources: tuple[str, ...]


def nxdomain_bursts(events: list[Event], min_failed: int = 20) -> list[NXBurst]:
    lookups: dict[str, int] = defaultdict(int)
    failed: dict[str, set[str]] = defaultdict(set)
    for e in events:
        if e.query is None:
            continue
        lookups[e.src] += 1
        if e.rcode == "NXDOMAIN":
            failed[e.src].add(registrable(e.query))
    out = []
    for src, names in failed.items():
        ratio = len(names) / lookups[src]
        if len(names) < min_failed or ratio < 0.25:
            continue
        score = round(0.5 * min(1.0, len(names) / 100) + 0.5 * min(1.0, ratio / 0.6), 3)
        out.append(
            NXBurst(src, score, len(names), lookups[src], round(ratio, 3), tuple(sorted(names)[:5]))
        )
    return sorted(out, key=lambda b: -b.score)


def tunnels(events: list[Event], min_unique: int = 50) -> list[Tunnel]:
    by_domain: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        if e.query:
            by_domain[registrable(e.query)].append(e)
    out = []
    for domain, evs in by_domain.items():
        subs = [split(e.query)[0] for e in evs if e.query]
        unique = {s for s in subs if s}
        if len(unique) < min_unique:
            continue
        labels = [s.replace(".", "") for s in unique]
        mean_len = statistics.mean(len(s) for s in labels)
        mean_ent = statistics.mean(entropy(s) for s in labels)
        odd = sum(1 for e in evs if e.qtype in TUNNEL_QTYPES) / len(evs)
        score = (
            0.3 * min(1.0, len(unique) / 500)
            + 0.3 * min(1.0, max(0.0, mean_len - 12) / 30)
            + 0.25 * min(1.0, max(0.0, mean_ent - 3.0) / 1.5)
            + 0.15 * odd
        )
        if score < 0.4:
            continue
        out.append(
            Tunnel(
                domain,
                round(score, 3),
                len(evs),
                len(unique),
                round(mean_len, 1),
                round(mean_ent, 2),
                round(odd, 3),
                tuple(sorted({e.src for e in evs})),
            )
        )
    return sorted(out, key=lambda t: -t.score)
