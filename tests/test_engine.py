from datetime import date

from vulnprio.context import Asset, Inventory, ThreatIntel
from vulnprio.engine import run
from vulnprio.model import Finding

INV = Inventory([Asset("web", "critical", "internet", "web-team"),
                 Asset("db", "high", "internal", "dba"),
                 Asset("dev", "low", "internal", "dev")],
                {"web": "web", "10.0.0.1": "web", "db": "db", "dev": "dev"})


def f(host, cve, cvss, scanner="nessus", **kw):
    return Finding(host=host, title=f"{cve} on {host}", scanner=scanner, cves=(cve,) if cve else (),
                   cvss=cvss, check_id=kw.pop("check_id", "1"), **kw)


def test_same_cve_from_two_scanners_is_merged():
    res = run([f("10.0.0.1", "CVE-2021-1", 7.5), f("web", "CVE-2021-1", 8.1, scanner="trivy")],
              INV, ThreatIntel.empty(), date(2026, 12, 1))
    assert len(res.ranked) == 1
    r = res.ranked[0]
    assert r.scanners == ("nessus", "trivy") and r.cvss == 8.1 and res.raw_count == 2


def test_kev_and_exposure_beat_raw_cvss():
    intel = ThreatIntel({"CVE-2021-2": False}, {})
    res = run([f("dev", "CVE-2021-9", 9.1), f("web", "CVE-2021-2", 7.5)], INV, intel, date(2026, 12, 1))
    first = res.ranked[0]
    assert first.asset == "web" and first.priority == "P1"     # KEV on an internet-facing asset
    assert "in CISA KEV: exploited in the wild" in first.reasons
    assert next(r for r in res.ranked if r.asset == "dev").priority == "P2"


def test_priority_rules():
    intel = ThreatIntel({"CVE-1": False}, {})
    res = run([f("db", "CVE-1", 5.0),                         # KEV + high-criticality -> P1
               f("web", "CVE-2", 9.8),                        # critical CVSS on internet -> P1
               f("db", "CVE-3", 7.2),                         # high CVSS internal -> P3
               f("dev", "CVE-4", 3.1)],                       # low everything -> P4
              INV, intel, date(2026, 12, 1))
    got = {r.cves[0]: r.priority for r in res.ranked}
    assert got == {"CVE-1": "P1", "CVE-2": "P1", "CVE-3": "P3", "CVE-4": "P4"}


def test_sla_tracking_overdue_fixed_and_reopened():
    d1, d2, d3 = date(2026, 12, 1), date(2026, 12, 15), date(2026, 12, 29)
    first = run([f("web", "CVE-A", 9.8), f("web", "CVE-B", 7.5)], INV, ThreatIntel.empty(), d1)
    second = run([f("web", "CVE-A", 9.8)], INV, ThreatIntel.empty(), d2, first.state, scanned_hosts={"web"})
    a = second.ranked[0]
    assert a.first_seen == "2026-12-01" and a.due == "2026-12-08" and a.overdue and a.age_days == 14
    assert [x["title"] for x in second.fixed] == ["CVE-B on web"]
    third = run([f("web", "CVE-A", 9.8), f("web", "CVE-B", 7.5)], INV, ThreatIntel.empty(), d3,
                second.state, scanned_hosts={"web"})
    b = next(r for r in third.ranked if r.cves == ("CVE-B",))
    assert b.status == "reopened" and b.first_seen == "2026-12-29"


def test_asset_missing_from_scan_is_not_marked_fixed():
    first = run([f("db", "CVE-C", 8.0)], INV, ThreatIntel.empty(), date(2026, 12, 1))
    second = run([], INV, ThreatIntel.empty(), date(2026, 12, 8), first.state, scanned_hosts={"web"})
    assert second.fixed == [] and len(second.not_rescanned) == 1
    third = run([], INV, ThreatIntel.empty(), date(2026, 12, 9), second.state, scanned_hosts={"db"})
    assert len(third.fixed) == 1                               # a clean re-scan closes it


def test_custom_sla_and_unknown_host():
    res = run([f("10.9.9.9", "CVE-D", 9.9)], INV, ThreatIntel.empty(), date(2026, 12, 1), sla={"P2": 10})
    r = res.ranked[0]
    assert r.priority == "P2" and r.due == "2026-12-11"
    assert res.unknown_hosts == ["10.9.9.9"]
