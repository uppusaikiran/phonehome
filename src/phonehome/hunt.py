"""Run every detector over a set of events and return one ranked list of findings."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import asdict, dataclass, field
from typing import Any

from phonehome import beacon, dga, dns
from phonehome.events import Event

KINDS = ("beacon", "dga", "nxdomain", "tunnel")


@dataclass(frozen=True)
class Finding:
    kind: str
    subject: str
    score: float
    summary: str
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def hunt(
    events: list[Event],
    kinds: tuple[str, ...] = KINDS,
    min_score: float = 0.7,
    model: dga.NGramModel | None = None,
) -> list[Finding]:
    found: list[Finding] = []
    if "beacon" in kinds:
        for b in beacon.find(events):
            size = f", ~{b.size:.0f} bytes each" if b.size is not None else ""
            found.append(
                Finding(
                    "beacon",
                    f"{b.src} → {b.dst}",
                    b.score,
                    f"every {_human(b.interval)} ±{_human(b.jitter)}, {b.connections} times over "
                    f"{_human(b.duration)}{size}",
                    asdict(b),
                )
            )
    if "dga" in kinds:
        found += _dga_findings(events, model, min_score)
    if "nxdomain" in kinds:
        for n in dns.nxdomain_bursts(events):
            found.append(
                Finding(
                    "nxdomain",
                    n.src,
                    n.score,
                    f"{n.failed_domains} different domains failed to resolve "
                    f"({n.failure_ratio:.0%} of its lookups)",
                    asdict(n),
                )
            )
    if "tunnel" in kinds:
        for t in dns.tunnels(events):
            found.append(
                Finding(
                    "tunnel",
                    f"*.{t.domain}",
                    t.score,
                    f"{t.unique_subdomains} unique subdomains, avg {t.mean_length:.0f} chars, "
                    f"entropy {t.mean_entropy}",
                    asdict(t),
                )
            )
    return sorted((f for f in found if f.score >= min_score), key=lambda f: -f.score)


def _dga_findings(
    events: list[Event], model: dga.NGramModel | None, min_score: float
) -> list[Finding]:
    """One finding per host that looked up generated names (an infected host typically tries
    hundreds), so a DGA outbreak doesn't bury every other finding."""
    scores: dict[str, dga.DGAScore | None] = {}
    by_src: dict[str, list[dga.DGAScore]] = defaultdict(list)
    for e in events:
        if not e.query:
            continue
        if e.query not in scores:
            scores[e.query] = dga.score(e.query, model)
        s = scores[e.query]
        if s is not None and s.score >= min_score and s not in by_src[e.src]:
            by_src[e.src].append(s)
    out = []
    for src, hits in by_src.items():
        hits.sort(key=lambda s: -s.score)
        examples = [h.domain for h in hits[:5]]
        reasons = sorted({r for h in hits for r in h.reasons})
        if len(hits) == 1:
            summary = f"looked up {examples[0]}, which looks machine-generated"
        else:
            summary = (
                f"looked up {len(hits)} machine-generated domains, e.g. {', '.join(examples[:3])}"
            )
        out.append(
            Finding(
                "dga",
                src,
                round(min(1.0, hits[0].score + 0.02 * (len(hits) - 1)), 3),
                summary,
                {"domains": len(hits), "examples": examples, "reasons": reasons},
            )
        )
    return out


def _human(seconds: float) -> str:
    if seconds < 120:
        return f"{seconds:g}s"
    if seconds < 7200:
        return f"{seconds / 60:.0f}m"
    return f"{seconds / 3600:.1f}h"
