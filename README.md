# vulnprio

Turn a pile of vulnerability scanner exports into one ranked worklist that says what to fix first, who owns it, when it is due, and whether last month's fixes actually happened.

## The problem

A typical small security team runs Nessus on servers, Trivy on container images and maybe a cloud scanner too. Every week that produces hundreds of rows:

- the same CVE on the same machine appears once per scanner;
- Nessus repeats a row for every CVE of a plugin;
- everything above CVSS 7 is "high", so the list has no real order.

The questions that matter are different. Is this being exploited in the wild? Is the machine on the internet? Does it run payments or a printer? Who owns it, and is the fix overdue?

## What vulnprio does

- **Reads** Nessus CSV, Trivy JSON and a generic CSV layout for any other scanner.
- **Merges** duplicates: the same CVE on the same asset is one problem, whichever scanner saw it, and IPs, hostnames and image tags resolve to one asset through your inventory.
- **Scores** each finding from 0 to 100 using:
  - CVSS;
  - the CISA Known Exploited Vulnerabilities catalog, including known ransomware use;
  - EPSS exploit probability;
  - internet exposure;
  - asset criticality.
- **Assigns** a priority from P1 to P4 with explicit rules, and lists every reason that added points.
- **Tracks SLAs** across runs through a small state file:
  - first-seen date, due date and overdue flag;
  - findings fixed since the last run, and whether they were fixed within the SLA;
  - findings that came back after a fix (reopened);
  - findings on assets that simply were not scanned this time, which are not counted as fixed.
- **Writes**:
  - `ranked.csv`, the full worklist with sources;
  - `tickets.json`, one ticket per owner;
  - `summary.md`, for the weekly update.
- **Gates CI** with `--fail-on P1|P2|overdue`.

It has no runtime dependencies and makes no network calls. You pass it the KEV and EPSS files, so the same input always gives the same output.

## Quick start

```bash
pip install git+https://github.com/nikbhtt/vulnprio

A="--assets examples/assets.csv --kev examples/kev-excerpt.json --epss examples/epss-demo.csv --state out/state.json"
vulnprio rank examples/scans/nessus-2026-12-01.csv examples/scans/cloudscan-2026-12-01.csv \
              examples/scans/trivy-payments-api-2026-12-01.json $A --as-of 2026-12-01 --out out/week1
vulnprio rank examples/scans/nessus-2026-12-15.csv examples/scans/trivy-payments-api-2026-12-15.json \
              $A --as-of 2026-12-15 --out out/week2 --fail-on overdue
```

For real use, download the current KEV catalog (`known_exploited_vulnerabilities.json`) from cisa.gov and the daily EPSS CSV from first.org.

## The bundled example

The example covers a synthetic company with 5 inventoried assets plus one unknown host, scanned twice, two weeks apart.

**Week 1:** 14 scanner findings merge into 13 unique vulnerabilities, and 6 of them are P1.
- The Apache path traversal reported by both Nessus and the cloud scanner becomes one item.
- A Jenkins KEV bug on an internal build server is P2, not P1, because the server is neither internet-facing nor high-criticality.

**Week 2:**
- 4 findings are confirmed fixed, and only 1 of them within its SLA.
- Log4j on the HR portal and on the payments API is still open and overdue, so `--fail-on overdue` exits 1.
- The printer was not scanned, so its SNMP finding stays open instead of silently disappearing.
- An OpenSSL issue on the shop is new.

The scanner rows, hosts and EPSS values are synthetic. The CVE IDs are real public CVEs, and the KEV file is a five-entry excerpt in the official CISA JSON layout.

## Inputs

| File | Format |
| --- | --- |
| Nessus | CSV export with `Plugin ID, CVE, CVSS v3.0 Base Score, Risk, Host, Protocol, Port, Name, Solution`. Rows with risk `None` are inventory and are skipped, but still count as "this host was scanned". |
| Trivy | `trivy image --format json` output. Package, installed and fixed versions are kept, so the fix reads "upgrade X to Y". |
| Generic CSV | `host, title` and `cve` or `check_id`, plus optional `cvss, severity, port, package, installed, fixed, solution, scanner`. |
| Assets | `asset, criticality (critical/high/medium/low), exposure (internet/internal), owner, addresses` with addresses separated by `;`. |
| KEV | CISA KEV JSON (`vulnerabilities[].cveID`, `knownRansomwareCampaignUse`). |
| EPSS | FIRST EPSS CSV (`cve, epss, percentile`, with or without the `#model_version` line). |

## Scoring and priorities

The score adds up to 100:

| Factor | Points |
| --- | --- |
| CVSS | x5, so up to 50 |
| In CISA KEV | 20, plus 5 more if KEV lists known ransomware use |
| EPSS probability | x10 |
| Internet-facing asset | 8 |
| Asset criticality | 7, 5, 2 or 0 for critical, high, medium or low |

Priorities come from rules a reviewer can check. The first rule that matches wins:

| Priority | Rule | Default SLA |
| --- | --- | --- |
| P1 | In KEV and (internet-facing or critical/high asset), or CVSS 9+ on an internet-facing asset | 7 days |
| P2 | Any other KEV finding, CVSS 9+, CVSS 7+ on an internet-facing asset, or score 75+ | 30 days |
| P3 | CVSS 7+, score 45+, or CVSS 4+ on an internet-facing asset | 90 days |
| P4 | Everything else | 180 days |

Change the SLAs with `--sla P1=3,P2=14`.

## Design choices

- **Rules over a black-box model.** Auditors and asset owners ask why something is P1. Every finding carries the list of reasons that raised its score.
- **No evidence means no fix.** A finding is only marked fixed when its asset appears in this run's scans without it. Clean hosts count as scanned too: Nessus info rows and Trivy artifact names record coverage.
- **Duplicates merge on asset plus CVE.** Findings without a CVE fall back to scanner, check and port or package, so two different TLS warnings on one host stay separate.
- **Offline and deterministic.** You pass KEV and EPSS as files, the run date is a flag, and tests never touch the network.
- **Defensive use only.** vulnprio reads scan results you already own. It does not scan, probe or exploit anything.

## Development

```bash
pip install -e ".[dev]"
pytest -q
```

19 tests cover:
- the parsers (Nessus row merging, Trivy CVSS fallback, generic validation);
- inventory and threat-intel loading;
- merging across scanners;
- the priority rules;
- SLA tracking (overdue, fixed, reopened, not re-scanned);
- the full two-week CLI run.

## License

MIT
