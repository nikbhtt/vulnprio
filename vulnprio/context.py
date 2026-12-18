"""Asset inventory, CISA KEV catalog and EPSS scores: the context that turns CVSS into risk."""
from __future__ import annotations

import csv
import io
import json
from dataclasses import dataclass
from pathlib import Path

from .ingest import InputError

CRITICALITY = ("critical", "high", "medium", "low")
EXPOSURE = ("internet", "internal")


@dataclass(frozen=True)
class Asset:
    name: str
    criticality: str = "medium"
    exposure: str = "internal"
    owner: str = "unassigned"
    known: bool = True


class Inventory:
    """Maps scanner host values (IPs, hostnames, image names) to inventory assets."""

    def __init__(self, assets: list[Asset], aliases: dict[str, str]):
        self.assets = {a.name: a for a in assets}
        self.aliases = aliases

    @classmethod
    def empty(cls) -> "Inventory":
        return cls([], {})

    @classmethod
    def from_csv(cls, path: str | Path) -> "Inventory":
        path = Path(path)
        assets, aliases = [], {}
        with path.open(newline="", encoding="utf-8-sig") as fh:
            for line_no, raw in enumerate(csv.DictReader(fh), start=2):
                row = {str(k).strip().lower(): (v or "").strip() for k, v in raw.items() if k}
                name = row.get("asset", "")
                if not name:
                    raise InputError(f"{path.name}:{line_no}: asset name is empty")
                crit = row.get("criticality", "medium").lower() or "medium"
                expo = row.get("exposure", "internal").lower() or "internal"
                if crit not in CRITICALITY:
                    raise InputError(f"{path.name}:{line_no}: criticality must be one of {', '.join(CRITICALITY)}")
                if expo not in EXPOSURE:
                    raise InputError(f"{path.name}:{line_no}: exposure must be internet or internal")
                assets.append(Asset(name, crit, expo, row.get("owner") or "unassigned"))
                for alias in [name, *row.get("addresses", "").replace(",", ";").split(";")]:
                    alias = alias.strip().lower()
                    if not alias:
                        continue
                    if alias in aliases and aliases[alias] != name:
                        raise InputError(f"{path.name}:{line_no}: address {alias} already belongs to {aliases[alias]}")
                    aliases[alias] = name
        return cls(assets, aliases)

    def resolve(self, host: str) -> Asset:
        name = self.aliases.get(host.strip().lower())
        if name is None and ":" in host:          # image:tag -> image
            name = self.aliases.get(host.rsplit(":", 1)[0].strip().lower())
        if name is None:
            return Asset(host, known=False)
        return self.assets[name]


@dataclass
class ThreatIntel:
    kev: dict[str, bool]          # CVE -> known ransomware use
    epss: dict[str, float]        # CVE -> probability of exploitation in the next 30 days

    @classmethod
    def empty(cls) -> "ThreatIntel":
        return cls({}, {})


def load_kev(path: str | Path) -> dict[str, bool]:
    """CISA Known Exploited Vulnerabilities catalog (the official JSON feed layout)."""
    path = Path(path)
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise InputError(f"{path.name}: cannot read KEV catalog ({exc})") from exc
    vulns = doc.get("vulnerabilities")
    if not isinstance(vulns, list):
        raise InputError(f"{path.name}: expected a 'vulnerabilities' list (CISA KEV JSON format)")
    return {v["cveID"].upper(): str(v.get("knownRansomwareCampaignUse", "")).lower() == "known"
            for v in vulns if v.get("cveID")}


def load_epss(path: str | Path) -> dict[str, float]:
    """FIRST EPSS CSV (cve,epss,percentile), including its leading '#model_version' comment line."""
    path = Path(path)
    text = path.read_text(encoding="utf-8-sig")
    lines = [ln for ln in text.splitlines() if ln.strip() and not ln.startswith("#")]
    out = {}
    for row in csv.DictReader(io.StringIO("\n".join(lines))):
        try:
            score = float(row["epss"])
        except (KeyError, TypeError, ValueError):
            continue
        if 0.0 <= score <= 1.0:
            out[row["cve"].strip().upper()] = score
    return out
