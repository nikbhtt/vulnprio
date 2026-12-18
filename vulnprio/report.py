"""Write the ranked worklist (CSV), per-owner tickets (JSON) and a Markdown summary."""
from __future__ import annotations

import csv
import json
from collections import Counter
from pathlib import Path

from .engine import RunResult

PRIORITIES = ("P1", "P2", "P3", "P4")
CSV_FIELDS = ["rank", "priority", "score", "asset", "owner", "cves", "title", "cvss", "severity",
              "kev", "epss", "exposure", "criticality", "status", "first_seen", "due", "age_days",
              "overdue", "port", "package", "fix", "scanners", "reasons", "sources"]


def _fix(r) -> str:
    if r.package and r.fixed:
        return f"upgrade {r.package} to {r.fixed}"
    return r.solution


def rows(result: RunResult) -> list[dict]:
    out = []
    for i, r in enumerate(result.ranked, start=1):
        out.append({
            "rank": i, "priority": r.priority, "score": r.score, "asset": r.asset, "owner": r.owner,
            "cves": " ".join(r.cves), "title": r.title,
            "cvss": "" if r.cvss is None else f"{r.cvss:.1f}", "severity": r.severity,
            "kev": "yes" if r.kev else "", "epss": "" if r.epss is None else f"{r.epss:.3f}",
            "exposure": r.exposure, "criticality": r.criticality, "status": r.status,
            "first_seen": r.first_seen, "due": r.due, "age_days": r.age_days,
            "overdue": "yes" if r.overdue else "", "port": r.port, "package": r.package,
            "fix": _fix(r), "scanners": " ".join(r.scanners), "reasons": "; ".join(r.reasons),
            "sources": " ".join(r.sources),
        })
    return out


def write_csv(result: RunResult, path: Path) -> None:
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=CSV_FIELDS)
        w.writeheader()
        w.writerows(rows(result))


def write_tickets(result: RunResult, path: Path) -> None:
    """One ticket per owner, listing their findings in priority order."""
    by_owner: dict[str, list[dict]] = {}
    for row in rows(result):
        by_owner.setdefault(row["owner"], []).append(
            {k: row[k] for k in ("priority", "asset", "cves", "title", "due", "overdue", "fix")})
    tickets = [{"owner": owner, "open": len(items),
                "overdue": sum(1 for i in items if i["overdue"]),
                "summary": f"{len(items)} vulnerabilities to fix, "
                           f"{sum(1 for i in items if i['priority'] == 'P1')} of them P1",
                "items": items} for owner, items in sorted(by_owner.items())]
    path.write_text(json.dumps(tickets, indent=2) + "\n", encoding="utf-8")


def _md_cell(text) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def summary_markdown(result: RunResult, as_of: str, top: int = 10) -> str:
    ranked = result.ranked
    counts = Counter(r.priority for r in ranked)
    overdue = [r for r in ranked if r.overdue]
    lines = [f"# Vulnerability priorities, {as_of}", ""]
    lines.append(f"{result.raw_count} scanner findings merged into {len(ranked)} unique vulnerabilities.")
    lines.append("")
    lines.append("| Priority | Open | Overdue | New this run |")
    lines.append("| --- | ---: | ---: | ---: |")
    for p in PRIORITIES:
        lines.append(f"| {p} | {counts.get(p, 0)} | {sum(1 for r in overdue if r.priority == p)} | "
                     f"{sum(1 for r in ranked if r.priority == p and r.status in ('new', 'reopened'))} |")
    kev = sum(1 for r in ranked if r.kev)
    lines += ["", f"- Known exploited (CISA KEV): {kev}",
              f"- Overdue against SLA: {len(overdue)}",
              f"- Fixed since the last run: {len(result.fixed)}"
              + (f" ({sum(1 for f in result.fixed if f.get('within_sla'))} within SLA)" if result.fixed else "")]
    if result.not_rescanned:
        lines.append(f"- Open but not re-scanned this run (still counted as open): {len(result.not_rescanned)}")
    if result.unknown_hosts:
        lines.append(f"- Hosts missing from the asset inventory: {', '.join(result.unknown_hosts)}")
    lines += ["", f"## Top {min(top, len(ranked))}", "",
              "| # | Priority | Score | Asset | CVE | Title | Due | Why |",
              "| ---: | --- | ---: | --- | --- | --- | --- | --- |"]
    for i, r in enumerate(ranked[:top], start=1):
        due = r.due + (" (overdue)" if r.overdue else "")
        lines.append(f"| {i} | {r.priority} | {r.score} | {_md_cell(r.asset)} | {' '.join(r.cves) or '-'} | "
                     f"{_md_cell(r.title)} | {due} | {_md_cell('; '.join(r.reasons))} |")
    owners = Counter(r.owner for r in ranked)
    lines += ["", "## By owner", "", "| Owner | Open | P1 | Overdue |", "| --- | ---: | ---: | ---: |"]
    for owner, n in sorted(owners.items(), key=lambda kv: (-kv[1], kv[0])):
        mine = [r for r in ranked if r.owner == owner]
        lines.append(f"| {_md_cell(owner)} | {n} | {sum(1 for r in mine if r.priority == 'P1')} | "
                     f"{sum(1 for r in mine if r.overdue)} |")
    if result.fixed:
        lines += ["", "## Fixed since the last run", ""]
        for f in result.fixed:
            lines.append(f"- {f['asset']}: {f['title']} ({f['priority']}, due {f['due']}, confirmed fixed "
                         f"{f['resolved']}, {'within SLA' if f.get('within_sla') else 'after the due date'})")
    if result.not_rescanned:
        lines += ["", "## Open but not re-scanned", "",
                  "These assets were missing from this run's scans, so their findings stay open until a scan "
                  "shows them fixed.", ""]
        for f in result.not_rescanned:
            lines.append(f"- {f['asset']}: {f['title']} ({f['priority']}, due {f['due']})")
    lines += ["", "Score (0-100): CVSS x5, +20 if in CISA KEV (+5 if used by ransomware), +10 x EPSS, "
              "+8 if internet-facing, +7 / 5 / 2 / 0 for critical / high / medium / low assets.", ""]
    return "\n".join(lines)
