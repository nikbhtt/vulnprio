"""Merge duplicate findings, score them, assign priorities and track SLAs across runs."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, timedelta

from .context import Inventory, ThreatIntel
from .model import SEVERITIES, Finding, Ranked

DEFAULT_SLA = {"P1": 7, "P2": 30, "P3": 90, "P4": 180}
SEVERITY_BASE = {"critical": 9.5, "high": 7.5, "medium": 5.0, "low": 2.0, "info": 0.0}
CRIT_POINTS = {"critical": 7, "high": 5, "medium": 2, "low": 0}


def tokens(f: Finding) -> set[str]:
    """Identity tokens: the same CVE on the same asset is the same problem, whichever scanner saw it."""
    if f.cves:
        return {f"{f.asset}|{cve}" for cve in f.cves}
    return {f"{f.asset}|{f.scanner}:{f.check_id}|{f.package or f.port or '-'}"}


def merge(findings: list[Finding]) -> list[list[Finding]]:
    """Group findings that share any identity token (union-find), keeping input order."""
    parent = list(range(len(findings)))

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    owner: dict[str, int] = {}
    for i, f in enumerate(findings):
        for t in tokens(f):
            if t in owner:
                parent[find(i)] = find(owner[t])
            else:
                owner[t] = i
    groups: dict[int, list[Finding]] = {}
    for i, f in enumerate(findings):
        groups.setdefault(find(i), []).append(f)
    return list(groups.values())


def _combine(group: list[Finding], inventory: Inventory, intel: ThreatIntel) -> Ranked:
    asset = inventory.resolve(group[0].host)
    cves = tuple(sorted({c for f in group for c in f.cves}))
    scored = [f for f in group if f.cvss is not None]
    best = max(scored, key=lambda f: f.cvss) if scored else min(group, key=lambda f: SEVERITIES.index(f.severity))
    with_fix = next((f for f in group if f.fixed), None)
    epss_values = [intel.epss[c] for c in cves if c in intel.epss]
    return Ranked(
        key="", asset=asset.name, title=best.title, cves=cves, cvss=best.cvss,
        severity=best.severity,
        scanners=tuple(sorted({f.scanner for f in group})),
        sources=tuple(f.source for f in group),
        port=next((f.port for f in group if f.port), ""),
        package=next((f.package for f in group if f.package), ""),
        fixed=with_fix.fixed if with_fix else "",
        solution=next((f.solution for f in group if f.solution), ""),
        owner=asset.owner, criticality=asset.criticality if asset.known else "unknown",
        exposure=asset.exposure if asset.known else "unknown",
        kev=any(c in intel.kev for c in cves),
        epss=max(epss_values) if epss_values else None,
    )


def score(r: Ranked, intel: ThreatIntel) -> None:
    """0-100 risk score plus a priority from explicit, explainable rules.

    Points: CVSS x5 (up to 50), CISA KEV 20 (+5 if used by ransomware), EPSS x10 (up to 10),
    internet-facing 8, asset criticality up to 7. Every factor that adds points is listed in reasons.
    """
    base = r.cvss if r.cvss is not None else SEVERITY_BASE[r.severity]
    s = base * 5
    reasons = [f"CVSS {r.cvss:.1f}" if r.cvss is not None else f"{r.severity} severity (no CVSS)"]
    if r.kev:
        s += 20
        reasons.append("in CISA KEV: exploited in the wild")
        if any(intel.kev.get(c) for c in r.cves):
            s += 5
            reasons.append("used in ransomware campaigns")
    if r.epss is not None:
        s += 10 * r.epss
        if r.epss >= 0.1:
            reasons.append(f"EPSS {r.epss:.0%} chance of exploitation in 30 days")
    if r.exposure == "internet":
        s += 8
        reasons.append("internet-facing asset")
    if r.criticality in CRIT_POINTS:
        s += CRIT_POINTS[r.criticality]
        if r.criticality in ("critical", "high"):
            reasons.append(f"{r.criticality}-criticality asset")
    else:
        s += CRIT_POINTS["medium"]
        reasons.append("host not in asset inventory (treated as medium)")
    r.score = round(min(s, 100.0), 1)

    cvss = r.cvss if r.cvss is not None else SEVERITY_BASE[r.severity]
    internet = r.exposure == "internet"
    important = r.criticality in ("critical", "high")
    if (r.kev and (internet or important)) or (cvss >= 9.0 and internet):
        r.priority = "P1"
    elif r.kev or cvss >= 9.0 or (cvss >= 7.0 and internet) or r.score >= 75:
        r.priority = "P2"
    elif cvss >= 7.0 or r.score >= 45 or (cvss >= 4.0 and internet):
        r.priority = "P3"
    else:
        r.priority = "P4"
    r.reasons = reasons


@dataclass
class RunResult:
    ranked: list[Ranked]
    fixed: list[dict] = field(default_factory=list)          # resolved since the last run
    not_rescanned: list[dict] = field(default_factory=list)  # open before, asset missing from this run
    raw_count: int = 0
    unknown_hosts: list[str] = field(default_factory=list)
    state: dict = field(default_factory=dict)


def _d(text: str) -> date:
    return date.fromisoformat(text)


def run(findings: list[Finding], inventory: Inventory, intel: ThreatIntel, as_of: date,
        previous: dict | None = None, sla: dict[str, int] | None = None,
        scanned_hosts: set[str] | None = None) -> RunResult:
    """Rank this run's findings and reconcile them with the previous run's state.

    scanned_hosts lists every host the scans covered. A finding that was open last time is only
    marked fixed when its asset was scanned again; otherwise it stays open as "not re-scanned".
    """
    sla = {**DEFAULT_SLA, **(sla or {})}
    previous = previous or {"findings": {}}
    for f in findings:
        f.asset = inventory.resolve(f.host).name
    groups = merge(findings)
    ranked, token_sets = [], []
    for group in groups:
        r = _combine(group, inventory, intel)
        score(r, intel)
        toks = set().union(*(tokens(f) for f in group))
        r.key = sorted(toks)[0]
        ranked.append(r)
        token_sets.append(toks)

    prev = previous.get("findings", {})
    by_token: dict[str, str] = {}
    for k, entry in prev.items():
        for t in entry.get("tokens", []):
            by_token[t] = k

    matched: set[str] = set()
    state: dict[str, dict] = {}
    for r, toks in zip(ranked, token_sets):
        hits = {by_token[t] for t in toks if t in by_token}
        matched |= hits
        open_hits = [prev[h] for h in hits if not prev[h].get("resolved")]
        if open_hits:
            r.first_seen = min(e["first_seen"] for e in open_hits)
            r.status = "open"
        elif hits:
            r.first_seen = as_of.isoformat()
            r.status = "reopened"
            r.reasons.append("reopened: it was fixed before and came back")
        else:
            r.first_seen = as_of.isoformat()
            r.status = "new"
        due = _d(r.first_seen) + timedelta(days=sla[r.priority])
        r.due = due.isoformat()
        r.age_days = (as_of - _d(r.first_seen)).days
        r.overdue = as_of > due
        state[r.key] = {"tokens": sorted(toks), "asset": r.asset, "title": r.title,
                        "first_seen": r.first_seen, "priority": r.priority, "due": r.due,
                        "resolved": None}

    scanned_assets = {f.asset for f in findings} | {inventory.resolve(h).name for h in (scanned_hosts or ())}
    result = RunResult(ranked=ranked, raw_count=len(findings))
    for k, entry in prev.items():
        if k in matched or k in state:
            continue
        if entry.get("resolved"):
            state[k] = entry                                  # keep history for reopen detection
            continue
        if entry.get("asset") not in scanned_assets:
            result.not_rescanned.append({"key": k, **entry})
            state[k] = entry                                  # still open: no evidence it was fixed
            continue
        resolved = {**entry, "resolved": as_of.isoformat()}
        resolved["within_sla"] = as_of <= _d(entry["due"])
        result.fixed.append({"key": k, **resolved})
        state[k] = resolved

    ranked.sort(key=lambda r: ({"P1": 0, "P2": 1, "P3": 2, "P4": 3}[r.priority], -r.score, r.asset, r.key))
    result.unknown_hosts = sorted({r.asset for r in ranked if r.criticality == "unknown"})
    result.state = {"version": 1, "as_of": as_of.isoformat(), "findings": state}
    return result
