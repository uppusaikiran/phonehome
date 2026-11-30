"""Beaconing: software checking in on a timer. Humans are irregular; implants tick like clocks.

Scoring follows the approach popularised by RITA: for the gaps between connections (and the
connection sizes) measure skew (Bowley) and spread (median absolute deviation). A beacon has
symmetric, tight gaps and near-constant sizes, repeated many times.
"""

from __future__ import annotations

import statistics
from collections import defaultdict
from dataclasses import dataclass
from itertools import pairwise

from phonehome.events import Event

MIN_CONNECTIONS = 12


@dataclass(frozen=True)
class Beacon:
    src: str
    dst: str
    score: float
    connections: int
    interval: float  # median seconds between check-ins
    jitter: float  # median absolute deviation of the interval, seconds
    duration: float  # seconds from first to last
    size: float | None  # median bytes per connection
    size_jitter: float | None


def find(events: list[Event], min_connections: int = MIN_CONNECTIONS) -> list[Beacon]:
    groups: dict[tuple[str, str], list[Event]] = defaultdict(list)
    for e in events:
        groups[(e.src, e.dst)].append(e)
    beacons = [b for key, evs in groups.items() if (b := _score(key, evs, min_connections))]
    return sorted(beacons, key=lambda b: -b.score)


def _score(key: tuple[str, str], evs: list[Event], minimum: int) -> Beacon | None:
    times = _dedupe(sorted(e.ts for e in evs))
    if len(times) < minimum:
        return None
    gaps = [b - a for a, b in pairwise(times)]
    interval = statistics.median(gaps)
    if interval <= 0:
        return None
    jitter = _mad(gaps)
    # Consistency dominates: many connections alone (a busy human) must not look like a beacon.
    # MAD ignores a minority of long pauses, so also require most gaps to sit near the median:
    # bursty traffic (regular within a session, hours between sessions) fails this check.
    near = sum(1 for g in gaps if abs(g - interval) <= 0.2 * interval) / len(gaps)
    consistency = min(max(0.0, 1 - jitter / interval), near)
    timing = 0.6 * consistency + 0.25 * _symmetry(gaps) + 0.15 * min(1.0, len(gaps) / 48)

    sizes = [e.bytes for e in evs if e.bytes is not None]
    size = size_jitter = None
    if len(sizes) >= minimum:
        size = statistics.median(sizes)
        size_jitter = _mad(sizes)
        spread = max(0.0, 1 - size_jitter / size) if size else 1.0
        sizing = (_symmetry(sizes) + spread) / 2
        total = 0.7 * timing + 0.3 * sizing
    else:
        total = timing
    return Beacon(
        src=key[0],
        dst=key[1],
        score=round(total, 3),
        connections=len(times),
        interval=round(interval, 2),
        jitter=round(jitter, 2),
        duration=round(times[-1] - times[0], 1),
        size=size,
        size_jitter=size_jitter,
    )


def _dedupe(times: list[float], window: float = 1.0) -> list[float]:
    """Collapse bursts (several sockets for one check-in) into one event."""
    out: list[float] = []
    for t in times:
        if not out or t - out[-1] >= window:
            out.append(t)
    return out


def _mad(values: list[float]) -> float:
    m = statistics.median(values)
    return statistics.median(abs(v - m) for v in values)


def _symmetry(values: list[float]) -> float:
    """1 - |Bowley skewness|: 1.0 for perfectly symmetric distributions."""
    q1, q2, q3 = statistics.quantiles(values, n=4) if len(values) >= 4 else (0, 0, 0)
    if q3 == q1:
        return 1.0
    return max(0.0, 1 - abs((q3 + q1 - 2 * q2) / (q3 - q1)))
