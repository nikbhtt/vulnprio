import csv
import json

from vulnprio.cli import main


def _args(examples, out, state, as_of, *scans):
    return ["rank", *[str(examples / "scans" / s) for s in scans],
            "--assets", str(examples / "assets.csv"), "--kev", str(examples / "kev-excerpt.json"),
            "--epss", str(examples / "epss-demo.csv"), "--state", str(state),
            "--as-of", as_of, "--out", str(out)]


def test_two_week_example_end_to_end(examples, tmp_path, capsys):
    state = tmp_path / "state.json"
    rc = main(_args(examples, tmp_path / "w1", state, "2026-12-01", "nessus-2026-12-01.csv",
                    "cloudscan-2026-12-01.csv", "trivy-payments-api-2026-12-01.json"))
    assert rc == 0
    assert "14 findings -> 13 unique" in capsys.readouterr().out
    rows = list(csv.DictReader((tmp_path / "w1" / "ranked.csv").open()))
    apache = next(r for r in rows if r["cves"] == "CVE-2021-41773")
    assert apache["scanners"] == "cloud-scanner nessus" and apache["priority"] == "P1"

    args = _args(examples, tmp_path / "w2", state, "2026-12-15", "nessus-2026-12-15.csv",
                 "trivy-payments-api-2026-12-15.json") + ["--fail-on", "overdue"]
    assert main(args) == 1                                     # Log4j is still open past its 7-day SLA
    summary = (tmp_path / "w2" / "summary.md").read_text()
    assert "Fixed since the last run: 4 (1 within SLA)" in summary
    assert "printer-01" in summary                             # not re-scanned, so still open
    tickets = json.loads((tmp_path / "w2" / "tickets.json").read_text())
    payments = next(t for t in tickets if t["owner"] == "payments-team")
    assert payments["overdue"] == 2 and payments["items"][0]["fix"].startswith("upgrade")


def test_bad_inputs_exit_2(tmp_path, capsys):
    assert main(["rank", str(tmp_path / "missing.csv")]) == 2
    assert "file not found" in capsys.readouterr().err


def test_bad_sla_option_is_rejected(tmp_path, capsys):
    try:
        main(["rank", "x.csv", "--sla", "P9=3"])
    except SystemExit as exc:
        assert exc.code == 2
    assert "bad SLA entry" in capsys.readouterr().err
