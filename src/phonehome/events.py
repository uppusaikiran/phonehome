"""Read network logs into one event shape. Supports Zeek TSV, Zeek/any JSON lines, and CSV."""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path


@dataclass(frozen=True)
class Event:
    ts: float  # epoch seconds
    src: str
    dst: str  # destination IP or host name
    bytes: int | None = None
    query: str | None = None  # DNS query name, if this is a DNS event
    rcode: str | None = None  # DNS response code, e.g. NOERROR / NXDOMAIN
    qtype: str | None = None  # DNS record type, e.g. A / TXT


_ALIASES = {
    "ts": ("ts", "timestamp", "time", "@timestamp", "date"),
    "src": ("id.orig_h", "src", "src_ip", "source", "client", "client_ip", "orig_h"),
    "dst": ("id.resp_h", "dst", "dst_ip", "destination", "server", "resp_h", "host"),
    "query": ("query", "qname", "domain", "dns_query", "hostname"),
    "rcode": ("rcode_name", "rcode", "response_code", "status"),
    "qtype": ("qtype_name", "qtype", "type", "record_type"),
}
_BYTES = (("orig_bytes", "resp_bytes"), ("bytes",), ("sent_bytes", "received_bytes"), ("size",))


def read(path: str | Path) -> list[Event]:
    """Detect the format from the first line and return events sorted by time."""
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    first = next((line for line in text.splitlines() if line.strip()), "")
    if first.startswith("#separator") or first.startswith("#fields"):
        rows = _zeek_tsv(text)
    elif first.lstrip().startswith("{"):
        rows = (json.loads(line) for line in text.splitlines() if line.strip().startswith("{"))
    else:
        rows = csv.DictReader(io.StringIO(text))
    events = [e for e in (_to_event(r) for r in rows) if e is not None]
    return sorted(events, key=lambda e: e.ts)


def _zeek_tsv(text: str) -> Iterator[dict[str, str]]:
    fields: list[str] = []
    for line in text.splitlines():
        if line.startswith("#fields"):
            fields = line.split("\t")[1:]
        elif line and not line.startswith("#") and fields:
            yield dict(zip(fields, line.split("\t"), strict=False))


def _pick(row: dict, names: tuple[str, ...]) -> str | None:
    for name in names:
        value = row.get(name)
        if value not in (None, "", "-", "(empty)"):
            return str(value)
    return None


def _to_event(row: dict) -> Event | None:
    ts = _timestamp(_pick(row, _ALIASES["ts"]))
    src = _pick(row, _ALIASES["src"])
    query = _pick(row, _ALIASES["query"])
    dst = query or _pick(row, _ALIASES["dst"])
    if ts is None or not src or not dst:
        return None
    total = None
    for group in _BYTES:
        values = [_int(row.get(k)) for k in group]
        if any(v is not None for v in values):
            total = sum(v or 0 for v in values)
            break
    return Event(
        ts=ts,
        src=src,
        dst=dst.lower().rstrip("."),
        bytes=total,
        query=query.lower().rstrip(".") if query else None,
        rcode=(_pick(row, _ALIASES["rcode"]) or "").upper() or None,
        qtype=(_pick(row, _ALIASES["qtype"]) or "").upper() or None,
    )


def _timestamp(value: str | None) -> float | None:
    if value is None:
        return None
    try:
        return float(value)
    except ValueError:
        pass
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _int(value: object) -> int | None:
    try:
        return int(float(value))  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None
