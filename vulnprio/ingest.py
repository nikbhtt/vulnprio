"""Read scanner exports into normalised Finding objects.

Supported inputs:
- Nessus / Tenable CSV export (one row per plugin, host, port and CVE);
- Trivy JSON (``trivy image --format json`` or ``trivy fs``);
- a generic CSV with the columns host, title and at least one of cve / check_id,
  for any other scanner whose export can be reshaped into that layout.
"""
from __future__ import annotations

import csv
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from .model import Finding, severity_from_cvss

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
NESSUS_COLS = {"plugin id", "host", "name"}
GENERIC_COLS = {"host", "title"}
RISK_WORDS = {"critical": "critical", "high": "high", "medium": "medium", "low": "low",
              "none": "info", "info": "info", "informational": "info", "unknown": "info",
              "negligible": "low", "moderate": "medium", "important": "high"}


class InputError(ValueError):
    """A scan file could not be read or has an unknown layout."""


@dataclass
class Scan:
    findings: list[Finding]
    hosts: set[str] = field(default_factory=set)   # every host the scan covered, even clean ones


def _float(value) -> float | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    try:
        score = float(text)
    except ValueError:
        return None
    return score if 0.0 <= score <= 10.0 else None


def _cves(text) -> tuple[str, ...]:
    return tuple(sorted({c.upper() for c in CVE_RE.findall(str(text or ""))}))


def _severity(word: str, cvss: float | None) -> str:
    if cvss is not None:
        return severity_from_cvss(cvss)
    return RISK_WORDS.get(str(word or "").strip().lower(), "info")


def _norm_header(row: dict) -> dict:
    return {str(k).strip().lower(): (v or "").strip() for k, v in row.items() if k is not None}


def read_nessus_csv(path: Path) -> Scan:
    """Nessus repeats a row for every CVE of a plugin; rows are merged per plugin/host/port."""
    merged: dict[tuple, Finding] = {}
    hosts: set[str] = set()
    with path.open(newline="", encoding="utf-8-sig") as fh:
        for line_no, raw in enumerate(csv.DictReader(fh), start=2):
            row = _norm_header(raw)
            risk = row.get("risk", "")
            if row.get("host"):
                hosts.add(row["host"])
            if risk.lower() in ("none", "info", ""):
                continue  # informational plugins are inventory, not vulnerabilities
            cvss = _float(row.get("cvss v3.0 base score")) or _float(row.get("cvss v3 base score"))
            if cvss is None:
                cvss = _float(row.get("cvss v2.0 base score"))
            port = row.get("port", "")
            if port in ("0", ""):
                port = ""
            elif row.get("protocol"):
                port = f"{port}/{row['protocol'].lower()}"
            ident = (row.get("plugin id", ""), row.get("host", ""), port)
            cves = _cves(row.get("cve", ""))
            if ident in merged:
                f = merged[ident]
                f.cves = tuple(sorted(set(f.cves) | set(cves)))
                if cvss is not None and (f.cvss is None or cvss > f.cvss):
                    f.cvss, f.severity = cvss, _severity(risk, cvss)
                continue
            merged[ident] = Finding(
                host=row.get("host", ""), title=row.get("name", ""), scanner="nessus",
                cves=cves, check_id=row.get("plugin id", ""), cvss=cvss,
                severity=_severity(risk, cvss), port=port, solution=row.get("solution", ""),
                source=f"{path.name}:{line_no}",
            )
    return Scan(list(merged.values()), hosts)


def read_generic_csv(path: Path) -> Scan:
    out = []
    with path.open(newline="", encoding="utf-8-sig") as fh:
        for line_no, raw in enumerate(csv.DictReader(fh), start=2):
            row = _norm_header(raw)
            cves = _cves(row.get("cve", ""))
            if not cves and not row.get("check_id"):
                raise InputError(f"{path.name}:{line_no}: needs a cve or check_id value")
            cvss = _float(row.get("cvss"))
            out.append(Finding(
                host=row["host"], title=row["title"], scanner=row.get("scanner") or path.stem,
                cves=cves, check_id=row.get("check_id", ""), cvss=cvss,
                severity=_severity(row.get("severity", ""), cvss), port=row.get("port", ""),
                package=row.get("package", ""), installed=row.get("installed", ""),
                fixed=row.get("fixed", ""), solution=row.get("solution", ""),
                source=f"{path.name}:{line_no}",
            ))
    return Scan(out, {f.host for f in out})


def _trivy_cvss(vuln: dict) -> float | None:
    scores = vuln.get("CVSS") or {}
    for vendor in ("nvd", "ghsa", "redhat"):
        score = _float((scores.get(vendor) or {}).get("V3Score"))
        if score is not None:
            return score
    for data in scores.values():
        score = _float((data or {}).get("V3Score"))
        if score is not None:
            return score
    return None


def read_trivy_json(path: Path) -> Scan:
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise InputError(f"{path.name}: not valid JSON ({exc.msg})") from exc
    artifact = doc.get("ArtifactName") or path.stem
    out = []
    for r_idx, result in enumerate(doc.get("Results") or []):
        for v_idx, vuln in enumerate(result.get("Vulnerabilities") or []):
            vid = vuln.get("VulnerabilityID", "")
            cvss = _trivy_cvss(vuln)
            out.append(Finding(
                host=artifact, title=vuln.get("Title") or vid, scanner="trivy",
                cves=_cves(vid), check_id=vid, cvss=cvss,
                severity=_severity(vuln.get("Severity", ""), cvss),
                package=vuln.get("PkgName", ""), installed=vuln.get("InstalledVersion", ""),
                fixed=vuln.get("FixedVersion", ""),
                solution=f"Upgrade {vuln.get('PkgName')} to {vuln['FixedVersion']}" if vuln.get("FixedVersion") else "",
                source=f"{path.name}:Results[{r_idx}].Vulnerabilities[{v_idx}]",
            ))
    return Scan(out, {artifact})


def read_scan(path: str | Path) -> Scan:
    """Detect the format from the file content and parse it."""
    path = Path(path)
    if not path.is_file():
        raise InputError(f"{path}: file not found")
    if path.suffix.lower() == ".json":
        return read_trivy_json(path)
    with path.open(newline="", encoding="utf-8-sig") as fh:
        header = {h.strip().lower() for h in (next(csv.reader(fh), []) or [])}
    if NESSUS_COLS <= header:
        return read_nessus_csv(path)
    if GENERIC_COLS <= header:
        return read_generic_csv(path)
    raise InputError(f"{path.name}: unknown layout. Expected a Nessus CSV, Trivy JSON, "
                     f"or a CSV with host, title and cve/check_id columns")
