import json

import pytest

from vulnprio.ingest import InputError, read_scan


def test_nessus_merges_cve_rows_and_skips_info(examples):
    scan = read_scan(examples / "scans" / "nessus-2026-12-01.csv")
    log4j = [f for f in scan.findings if f.check_id == "156014"]
    assert len(log4j) == 1                                    # two CSV rows, one finding
    assert log4j[0].cves == ("CVE-2021-44228", "CVE-2021-45046")
    assert log4j[0].cvss == 10.0 and log4j[0].port == "8443/tcp"
    assert not any(f.title == "Nessus Scan Information" for f in scan.findings)
    assert "10.0.9.40" in scan.hosts                          # info rows still record coverage


def test_trivy_reads_packages_fixes_and_cvss(examples):
    scan = read_scan(examples / "scans" / "trivy-payments-api-2026-12-01.json")
    spring = next(f for f in scan.findings if f.cves == ("CVE-2022-22965",))
    assert spring.package == "org.springframework:spring-beans"
    assert spring.fixed == "5.3.18" and spring.cvss == 9.8 and spring.severity == "critical"
    assert scan.hosts == {"registry.example.in/payments-api:1.8.2"}


def test_trivy_without_cvss_falls_back_to_vendor_severity(tmp_path):
    doc = {"ArtifactName": "img:1", "Results": [{"Vulnerabilities": [
        {"VulnerabilityID": "CVE-2024-0001", "PkgName": "x", "Severity": "HIGH"}]}]}
    p = tmp_path / "t.json"
    p.write_text(json.dumps(doc))
    f = read_scan(p).findings[0]
    assert f.cvss is None and f.severity == "high"


def test_generic_csv_and_validation(tmp_path):
    ok = tmp_path / "other.csv"
    ok.write_text("host,title,check_id,cvss\nweb1,Weak cipher,R-12,5.3\n")
    f = read_scan(ok).findings[0]
    assert f.scanner == "other" and f.severity == "medium"
    bad = tmp_path / "bad.csv"
    bad.write_text("host,title\nweb1,Something\n")
    with pytest.raises(InputError, match="cve or check_id"):
        read_scan(bad)


def test_unknown_layout_is_rejected(tmp_path):
    p = tmp_path / "x.csv"
    p.write_text("a,b\n1,2\n")
    with pytest.raises(InputError, match="unknown layout"):
        read_scan(p)


def test_out_of_range_cvss_is_ignored(tmp_path):
    p = tmp_path / "o.csv"
    p.write_text("host,title,cve,cvss,severity\nh,T,CVE-2020-1234,42,low\n")
    f = read_scan(p).findings[0]
    assert f.cvss is None and f.severity == "low"
