"""phonehome CLI: hunt · dga · train-dga."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from phonehome import __version__
from phonehome.dga import NGramModel, score
from phonehome.events import read
from phonehome.hunt import KINDS, hunt

_LABEL = {"beacon": "BEACON", "dga": "DGA", "nxdomain": "NXDOMAIN", "tunnel": "TUNNEL"}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="phonehome", description="Catch malware calling home.")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    h = sub.add_parser("hunt", help="hunt for C2 behaviour in network logs")
    h.add_argument("logs", nargs="+", type=Path, help="Zeek TSV, JSON lines or CSV logs")
    h.add_argument("--only", default=",".join(KINDS), help=f"detectors to run ({','.join(KINDS)})")
    h.add_argument("--min-score", type=float, default=0.7, help="hide findings below this (0-1)")
    h.add_argument("-m", "--model", type=Path, help="DGA model from `phonehome train-dga`")
    h.add_argument("--json", action="store_true")
    h.add_argument("--fail-on-findings", action="store_true", help="exit 1 if anything is found")

    d = sub.add_parser("dga", help="score domain names directly")
    d.add_argument("domains", nargs="+")
    d.add_argument("-m", "--model", type=Path)
    d.add_argument("--json", action="store_true")

    t = sub.add_parser("train-dga", help="train a DGA model on known-benign domains")
    t.add_argument("benign", type=Path, help="text file: one benign domain per line")
    t.add_argument("-o", "--output", type=Path, default=Path("phonehome-dga.json"))
    t.add_argument("-n", type=int, default=3, help="n-gram size (default 3)")
    return p


def _model(path: Path | None) -> NGramModel | None:
    return NGramModel.load(path) if path else None


def cmd_hunt(args: argparse.Namespace) -> int:
    kinds = tuple(k.strip() for k in args.only.split(",") if k.strip())
    unknown = set(kinds) - set(KINDS)
    if unknown:
        print(f"phonehome: unknown detector(s): {', '.join(sorted(unknown))}", file=sys.stderr)
        return 2
    events = [e for log in args.logs for e in read(log)]
    events.sort(key=lambda e: e.ts)
    findings = hunt(events, kinds, args.min_score, _model(args.model))
    if args.json:
        print(
            json.dumps(
                {"events": len(events), "findings": [f.to_dict() for f in findings]},
                indent=2,
                default=str,
            )
        )
    else:
        for f in findings:
            print(f"{_LABEL[f.kind]:<9} {f.score:.2f}  {f.subject}\n          {f.summary}")
        print(f"\n{len(findings)} findings in {len(events):,} events")
    return 1 if args.fail_on_findings and findings else 0


def cmd_dga(args: argparse.Namespace) -> int:
    model = _model(args.model)
    results = [score(d, model) for d in args.domains]
    if args.json:
        print(
            json.dumps(
                [
                    {
                        "domain": d,
                        "score": r.score if r else None,
                        "reasons": list(r.reasons) if r else [],
                    }
                    for d, r in zip(args.domains, results, strict=True)
                ],
                indent=2,
            )
        )
        return 0
    for d, r in zip(args.domains, results, strict=True):
        if r is None:
            print(f"   -   {d}  (too short or not a name to score)")
        else:
            flagged = r.score >= 0.7
            why = f"  ({', '.join(r.reasons)})" if flagged and r.reasons else ""
            print(f"{'DGA?' if flagged else 'ok  '} {r.score:.2f}  {d}{why}")
    return 0


def cmd_train(args: argparse.Namespace) -> int:
    from phonehome.domains import split

    names = []
    for raw in args.benign.read_text(encoding="utf-8", errors="replace").splitlines():
        domain = raw.strip().split(",")[-1]  # accepts "rank,domain" lists too
        if domain and not domain.startswith("#"):
            names.append(split(domain.lower())[1])
    if len(names) < 100:
        print("phonehome: need at least 100 benign domains to train", file=sys.stderr)
        return 2
    model = NGramModel(n=args.n).train(names)
    model.save(args.output)
    print(
        json.dumps(
            {"model": str(args.output), "domains": len(names), "ngrams": len(model.counts)},
            indent=2,
        )
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return {"hunt": cmd_hunt, "dga": cmd_dga, "train-dga": cmd_train}[args.command](args)
