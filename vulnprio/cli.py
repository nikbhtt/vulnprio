"""Command line: vulnprio rank SCAN [SCAN ...] --assets assets.csv --kev kev.json --out DIR"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import date
from pathlib import Path

from . import __version__
from .context import Inventory, ThreatIntel, load_epss, load_kev
from .engine import DEFAULT_SLA, run
from .ingest import InputError, read_scan
from .report import summary_markdown, write_csv, write_tickets


def _sla(text: str) -> dict[str, int]:
    out = {}
    for part in filter(None, (p.strip() for p in text.split(","))):
        key, _, days = part.partition("=")
        key = key.strip().upper()
        if key not in DEFAULT_SLA or not days.strip().isdigit():
            raise argparse.ArgumentTypeError(f"bad SLA entry '{part}', expected e.g. P1=7,P2=30")
        out[key] = int(days)
    return out


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="vulnprio", description=__doc__)
    p.add_argument("--version", action="version", version=f"vulnprio {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("rank", help="merge scans, rank findings and write reports")
    r.add_argument("scans", nargs="+", help="Nessus CSV, Trivy JSON or generic CSV files")
    r.add_argument("--assets", help="asset inventory CSV (asset,criticality,exposure,owner,addresses)")
    r.add_argument("--kev", help="CISA KEV catalog JSON")
    r.add_argument("--epss", help="FIRST EPSS scores CSV")
    r.add_argument("--state", help="state file from the previous run; updated in place")
    r.add_argument("--as-of", type=date.fromisoformat, default=date.today(), help="run date (YYYY-MM-DD)")
    r.add_argument("--sla", type=_sla, default={}, help="SLA days per priority, e.g. P1=7,P2=30,P3=90,P4=180")
    r.add_argument("--out", default="out", help="output folder (default: out)")
    r.add_argument("--fail-on", choices=["P1", "P2", "overdue", "none"], default="none",
                   help="exit 1 when any open finding is at this priority or above, or any is overdue")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        findings, hosts = [], set()
        for path in args.scans:
            scan = read_scan(path)
            findings += scan.findings
            hosts |= scan.hosts
        inventory = Inventory.from_csv(args.assets) if args.assets else Inventory.empty()
        intel = ThreatIntel(load_kev(args.kev) if args.kev else {},
                            load_epss(args.epss) if args.epss else {})
        previous = None
        if args.state and Path(args.state).exists():
            previous = json.loads(Path(args.state).read_text(encoding="utf-8"))
    except (InputError, OSError, json.JSONDecodeError, KeyError) as exc:
        print(f"vulnprio: {exc}", file=sys.stderr)
        return 2

    result = run(findings, inventory, intel, args.as_of, previous, args.sla, hosts)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    write_csv(result, out / "ranked.csv")
    write_tickets(result, out / "tickets.json")
    (out / "summary.md").write_text(summary_markdown(result, args.as_of.isoformat()), encoding="utf-8")
    if args.state:
        Path(args.state).parent.mkdir(parents=True, exist_ok=True)
        Path(args.state).write_text(json.dumps(result.state, indent=2) + "\n", encoding="utf-8")

    counts = {p: sum(1 for r in result.ranked if r.priority == p) for p in ("P1", "P2", "P3", "P4")}
    overdue = sum(1 for r in result.ranked if r.overdue)
    print(f"{result.raw_count} findings -> {len(result.ranked)} unique | "
          + " ".join(f"{k}:{v}" for k, v in counts.items())
          + f" | overdue:{overdue} | fixed:{len(result.fixed)} | reports in {out}/")
    gate = {"P1": counts["P1"] > 0, "P2": counts["P1"] + counts["P2"] > 0,
            "overdue": overdue > 0, "none": False}[args.fail_on]
    return 1 if gate else 0
