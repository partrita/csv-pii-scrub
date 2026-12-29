import json

import pytest

from csv_pii_scrub.files import ScanReport, scan_paths, scrub_path
from csv_pii_scrub.report import (
    infer_report_format,
    render_rules,
    render_rules_json,
    render_rules_text,
    render_scan,
    render_scan_json,
    render_scan_markdown,
    render_scan_text,
    render_scrub,
    render_scrub_json,
    render_scrub_markdown,
    render_scrub_text,
    rules_to_dict,
    scan_to_dict,
    scrub_to_dict,
)
from csv_pii_scrub.rules import RULES


@pytest.fixture
def files(tmp_path):
    users = tmp_path / "users.csv"
    users.write_text(
        "id,email,phone\n1,a@b.com,010-1111-2222\n2,clean,n/a\n",
        encoding="utf-8",
    )
    events = tmp_path / "events.jsonl"
    events.write_text('{"event": "ping", "ip": "203.0.113.9"}\n', encoding="utf-8")
    clean = tmp_path / "clean.csv"
    clean.write_text("id,name\n1,Alice\n", encoding="utf-8")
    return users, events, clean


def test_scan_to_dict_and_json(files):
    users, events, _ = files
    report = scan_paths([str(users), str(events)])
    payload = json.loads(render_scan_json(report, "0.1.0"))
    assert payload == scan_to_dict(report, "0.1.0")
    assert payload["tool"] == "csv-pii-scrub"
    assert payload["version"] == "0.1.0"
    assert payload["totals"] == {
        "files": 2,
        "records": 3,
        "values_scanned": 8,
        "findings": 3,
    }
    assert payload["files"][0]["kind"] == "csv" and payload["files"][0]["findings"] == 2
    assert payload["files"][1]["kind"] == "jsonl" and payload["files"][1]["findings"] == 1
    assert payload["by_rule"] == {"email": 1, "phone": 1, "ipv4": 1}
    first = payload["findings"][0]
    assert set(first) == {"file", "line", "location", "rule", "severity", "preview"}
    assert first["preview"] == "a***@b***.com"


def test_scan_text_report(files):
    users, events, _ = files
    text = render_scan_text(scan_paths([str(users), str(events)]), "0.1.0")
    assert text.startswith("csv-pii-scrub 0.1.0 — PII scan report\n")
    assert "Files scanned : 2\n" in text
    assert "Records       : 3\n" in text
    assert "Values scanned: 8\n" in text
    assert "Findings      : 3\n" in text
    assert "Per file" in text and "Findings by rule" in text
    assert "Findings (previews are masked — raw values are never printed)" in text
    assert "a***@b***.com" in text
    assert "203.0.***.***" in text
    # raw values never appear
    for raw in ("a@b.com", "010-1111-2222", "203.0.113.9"):
        assert raw not in text
    assert render_scan_text(scan_paths([str(users), str(events)]), "0.1.0") == text


def test_scan_text_report_no_findings(files):
    _, _, clean = files
    text = render_scan_text(scan_paths([str(clean)]), "0.1.0")
    assert "Findings      : 0\n" in text
    assert "No PII-like values detected." in text
    assert "Findings by rule" not in text


def test_scan_markdown_report(files):
    users, events, clean = files
    md = render_scan_markdown(scan_paths([str(users), str(events)]), "0.1.0")
    assert md.startswith("# csv-pii-scrub scan report\n")
    assert "**3 findings** across **2 files** (3 records, 8 values scanned)" in md
    assert "| File | Kind | Records | Values | Findings |" in md
    assert "| `email` | medium | 1 |" in md
    assert "| `ipv4` | low | 1 |" in md
    assert "| Masked preview |" in md
    assert "`a***@b***.com`" in md
    assert "<sub>Previews are masked — raw values are never included in this report.</sub>" in md
    for raw in ("a@b.com", "010-1111-2222", "203.0.113.9"):
        assert raw not in md

    clean_md = render_scan_markdown(scan_paths([str(clean)]), "0.1.0")
    assert "No PII-like values detected." in clean_md
    assert "## Findings by rule" not in clean_md


def test_scan_dispatch_and_bad_format(files):
    users, _, _ = files
    report = scan_paths([str(users)])
    assert render_scan(report, "0.1.0", "text") == render_scan_text(report, "0.1.0")
    assert render_scan(report, "0.1.0", "json") == render_scan_json(report, "0.1.0")
    assert render_scan(report, "0.1.0", "markdown") == render_scan_markdown(report, "0.1.0")
    with pytest.raises(ValueError):
        render_scan(report, "0.1.0", "yaml")


def test_scrub_reports_for_each_mode(files, tmp_path):
    users, _, _ = files
    mask = scrub_path(str(users), str(tmp_path / "mask.csv"), mode="mask")
    text = render_scrub_text(mask, "0.1.0")
    assert text.startswith("csv-pii-scrub 0.1.0 — scrub report\n")
    assert "(csv, 2 records, 6 values)" in text
    assert "Mode         : mask\n" in text
    assert "Salt         : n/a\n" in text
    assert "Findings     : 2 replaced\n" in text
    assert "a***@b***.com" in text
    for raw in ("a@b.com", "010-1111-2222"):
        assert raw not in text

    hashed = scrub_path(str(users), str(tmp_path / "hash.csv"), mode="hash", salt="demo-salt")
    hash_text = render_scrub_text(hashed, "0.1.0")
    assert "Mode         : hash\n" in hash_text
    assert "Salt         : provided (not shown)\n" in hash_text
    assert "demo-salt" not in hash_text  # the salt value itself is never printed

    no_salt = scrub_path(str(users), str(tmp_path / "nosalt.csv"), mode="hash")
    assert "Salt         : not provided (empty key — use --salt for real pseudonymization)\n" in render_scrub_text(
        no_salt, "0.1.0"
    )

    redacted = scrub_path(str(users), str(tmp_path / "redact.csv"), mode="redact")
    assert "[REDACTED:email]" in (tmp_path / "redact.csv").read_text(encoding="utf-8")
    assert "Mode         : redact\n" in render_scrub_text(redacted, "0.1.0")

    md = render_scrub_markdown(mask, "0.1.0")
    assert md.startswith("# csv-pii-scrub scrub report\n")
    assert "**2 findings replaced**" in md
    assert "| Salt | n/a |" in md
    assert "| `email` | medium | 1 |" in md
    assert "a***@b***.com" in md

    payload = json.loads(render_scrub_json(hashed, "0.1.0"))
    assert payload == scrub_to_dict(hashed, "0.1.0")
    assert payload["mode"] == "hash" and payload["salt_provided"] is True
    assert payload["records"] == 2 and payload["values_scanned"] == 6
    assert payload["findings_replaced"] == 2
    assert payload["by_rule"] == {"email": 1, "phone": 1}
    assert {f["rule"] for f in payload["findings"]} == {"email", "phone"}


def test_scrub_reports_with_zero_findings(files, tmp_path):
    _, _, clean = files
    result = scrub_path(str(clean), str(tmp_path / "clean-out.csv"), mode="mask")
    text = render_scrub_text(result, "0.1.0")
    assert "Findings     : 0 replaced" in text
    assert "No PII-like values replaced — the output is an unchanged copy." in text
    assert "Findings by rule" not in text
    md = render_scrub_markdown(result, "0.1.0")
    assert "No PII-like values replaced — the output is an unchanged copy." in md
    payload = json.loads(render_scrub_json(result, "0.1.0"))
    assert payload["findings_replaced"] == 0 and payload["findings"] == [] and payload["by_rule"] == {}


def test_scrub_dispatch_and_bad_format(files, tmp_path):
    users, _, _ = files
    result = scrub_path(str(users), str(tmp_path / "o.csv"))
    assert render_scrub(result, "0.1.0", "text") == render_scrub_text(result, "0.1.0")
    assert render_scrub(result, "0.1.0", "json") == render_scrub_json(result, "0.1.0")
    assert render_scrub(result, "0.1.0", "markdown") == render_scrub_markdown(result, "0.1.0")
    with pytest.raises(ValueError):
        render_scrub(result, "0.1.0", "html")


@pytest.mark.parametrize(
    ("filename", "expected"),
    [
        ("report.json", "json"),
        ("REPORT.JSON", "json"),
        ("report.md", "markdown"),
        ("report.markdown", "markdown"),
        ("report.txt", "text"),
        ("report", "text"),
    ],
)
def test_infer_report_format(filename, expected):
    assert infer_report_format(filename) == expected


def test_render_empty_scan_report():
    text = render_scan_text(ScanReport(), "0.1.0")
    assert "Files scanned : 0" in text
    assert "No PII-like values detected." in text
    assert scan_to_dict(ScanReport(), "0.1.0")["totals"]["findings"] == 0


def test_rules_outputs():
    text = render_rules_text("0.1.0")
    assert text.startswith("csv-pii-scrub 0.1.0 — built-in rules\n")
    for rule in RULES:
        assert f"[{rule.name}] severity: {rule.severity}" in text
        assert rule.masked_example in text
    assert "Modes" in text and "redact - \"[REDACTED:<rule>]\"" in text

    payload = json.loads(render_rules_json("0.1.0"))
    assert payload == rules_to_dict("0.1.0")
    assert [r["name"] for r in payload["rules"]] == [r.name for r in RULES]
    api_key = next(r for r in payload["rules"] if r["name"] == "api_key")
    assert api_key["validator"] == "generic_secret"
    assert api_key["severity"] == "high"

    assert render_rules("0.1.0", "text") == text
    assert render_rules("0.1.0", "json") == render_rules_json("0.1.0")
    with pytest.raises(ValueError):
        render_rules("0.1.0", "markdown")
