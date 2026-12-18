from __future__ import annotations

from dataclasses import dataclass, field

SEVERITIES = ("critical", "high", "medium", "low", "info")


def severity_from_cvss(score: float | None) -> str:
    """CVSS v3 qualitative rating."""
    if score is None:
        return "info"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "info"


@dataclass
class Finding:
    """One vulnerability on one asset, after normalisation."""

    host: str                      # as reported by the scanner (IP, hostname or image)
    title: str
    scanner: str
    cves: tuple[str, ...] = ()
    check_id: str = ""             # scanner plugin / rule id, used when there is no CVE
    cvss: float | None = None
    severity: str = "info"
    port: str = ""
    package: str = ""
    installed: str = ""
    fixed: str = ""
    solution: str = ""
    source: str = ""               # file:line or file:index, for traceability
    asset: str = ""                # canonical asset name, filled in by the asset resolver


@dataclass
class Ranked:
    """A merged finding with its risk score, priority and SLA state."""

    key: str
    asset: str
    title: str
    cves: tuple[str, ...]
    cvss: float | None
    severity: str
    scanners: tuple[str, ...]
    sources: tuple[str, ...]
    port: str
    package: str
    fixed: str
    solution: str
    owner: str
    criticality: str
    exposure: str
    kev: bool
    epss: float | None
    score: float = 0.0
    priority: str = "P4"
    reasons: list[str] = field(default_factory=list)
    first_seen: str = ""
    due: str = ""
    age_days: int = 0
    overdue: bool = False
    status: str = "open"           # open | new | reopened
