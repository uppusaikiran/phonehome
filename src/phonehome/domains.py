"""Domain helpers: split names with the Public Suffix List (offline) and measure randomness."""

from __future__ import annotations

import ipaddress
import math
from collections import Counter
from functools import lru_cache

import tldextract

_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


@lru_cache(maxsize=65536)
def split(name: str) -> tuple[str, str, str]:
    """(subdomain, label, suffix) — e.g. ("a.b", "example", "co.uk")."""
    ext = _EXTRACT(name)
    return ext.subdomain, ext.domain, ext.suffix


def registrable(name: str) -> str:
    _, label, suffix = split(name)
    return f"{label}.{suffix}" if suffix else label


def is_ip(name: str) -> bool:
    try:
        ipaddress.ip_address(name)
    except ValueError:
        return False
    return True


def entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    return -sum((c / len(text)) * math.log2(c / len(text)) for c in counts.values())
