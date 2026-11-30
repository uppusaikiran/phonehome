"""DGA detection with a character n-gram language model (the core idea of v1, minus the pickle).

A model learns how often each 3-letter sequence appears in benign names. Machine-generated
labels such as `qxzv7kp2mwr9tj4h` are full of sequences real names almost never use, so their
average log-probability is low. Models are plain JSON: safe to share and diff.
"""

from __future__ import annotations

import json
import math
import re
from collections import Counter
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from phonehome.domains import entropy, is_ip, split
from phonehome.wordlist import WORDS

FORMAT = "phonehome-ngram-v1"
_CLEAN = re.compile(r"[^a-z0-9]")


@dataclass
class NGramModel:
    n: int = 3
    counts: Counter[str] = field(default_factory=Counter)
    context: Counter[str] = field(default_factory=Counter)
    alphabet: int = 38  # a-z, 0-9, two padding symbols

    def train(self, names: list[str]) -> NGramModel:
        for name in names:
            padded = self._pad(name)
            for i in range(len(padded) - self.n + 1):
                gram = padded[i : i + self.n]
                self.counts[gram] += 1
                self.context[gram[:-1]] += 1
        return self

    def logprob(self, label: str) -> float:
        """Average log2-probability per character transition (higher = more natural)."""
        padded = self._pad(label)
        grams = [padded[i : i + self.n] for i in range(len(padded) - self.n + 1)]
        if not grams:
            return 0.0
        total = sum(
            math.log2((self.counts[g] + 0.1) / (self.context[g[:-1]] + 0.1 * self.alphabet))
            for g in grams
        )
        return total / len(grams)

    def _pad(self, text: str) -> str:
        return "^" * (self.n - 1) + _CLEAN.sub("", text.lower()) + "$"

    def save(self, path: str | Path) -> None:
        data = {"format": FORMAT, "n": self.n, "counts": dict(self.counts)}
        Path(path).write_text(json.dumps(data, separators=(",", ":")))

    @classmethod
    def load(cls, path: str | Path) -> NGramModel:
        data = json.loads(Path(path).read_text())
        if data.get("format") != FORMAT:
            raise ValueError(f"{path} is not a {FORMAT} model")
        model = cls(n=int(data["n"]))
        for gram, count in data["counts"].items():
            model.counts[gram] = count
            model.context[gram[:-1]] += count
        return model


@lru_cache(maxsize=1)
def default_model() -> NGramModel:
    return NGramModel().train(WORDS)


@dataclass(frozen=True)
class DGAScore:
    domain: str
    label: str
    score: float  # 0..1
    reasons: tuple[str, ...]


def score(domain: str, model: NGramModel | None = None) -> DGAScore | None:
    """Score the registrable label of `domain`. None when there is nothing meaningful to score."""
    domain = domain.lower().rstrip(".")
    if is_ip(domain):
        return None
    _, label, _ = split(domain)
    label = label.replace("-", "")
    if len(label) < 7 or label.startswith("xn"):
        return None
    model = model or default_model()
    lp = model.logprob(label)
    digits = sum(c.isdigit() for c in label) / len(label)
    vowels = sum(c in "aeiou" for c in label) / len(label)
    run = max((len(m) for m in re.findall(r"[bcdfghjklmnpqrstvwxz]+", label)), default=0)
    ent = entropy(label)

    # Each component maps to 0..1; the language model carries the most weight.
    components = {
        "unlikely letter sequences": _clip((-lp - 3.0) / 2.0),
        "high character entropy": _clip((ent - 3.0) / 1.0),
        "digits mixed into letters": _clip(digits * 3) if 0 < digits < 1 else 0.0,
        "long consonant runs": _clip((run - 3) / 3),
        "few vowels": _clip((0.3 - vowels) / 0.2),
    }
    weights = {
        "unlikely letter sequences": 0.45,
        "high character entropy": 0.2,
        "digits mixed into letters": 0.15,
        "long consonant runs": 0.1,
        "few vowels": 0.1,
    }
    raw = sum(components[k] * weights[k] for k in components)
    length_factor = _clip((len(label) - 6) / 6)  # short labels are ambiguous
    raw *= 0.5 + 0.5 * length_factor
    # Calibrated on popular benign domains (raw ≤ ~0.45) vs generated labels (raw ≥ ~0.55),
    # so the default hunt threshold of 0.7 falls in the gap between them.
    value = round(_clip((raw - 0.25) / 0.4), 3)
    reasons = tuple(k for k, v in components.items() if v >= 0.5)
    return DGAScore(domain, label, value, reasons)


def _clip(x: float) -> float:
    return max(0.0, min(1.0, x))
