import csv
import json
import os
import subprocess
import sys
from pathlib import Path

from csv_pii_scrub.detect import detect
from csv_pii_scrub.files import scan_paths, scrub_path
from csv_pii_scrub.mask import hash_value
from csv_pii_scrub.rules import RULES

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"
OUTPUTS = (
    "scan.txt",
    "scan.md",
    "scan.json",
    "scrubbed_users.csv",
    "scrubbed_events.jsonl",
    "scrub_report_users.txt",
    "scrub_report_events.txt",
    "rules.txt",
)


def _run_demo(tmp_path: Path) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["CSV_PII_SCRUB_DEMO_OUT"] = str(tmp_path)
    env["CSV_PII_SCRUB_BIN"] = f"{sys.executable} -m csv_pii_scrub"
    env["PYTHON"] = sys.executable
    return subprocess.run(
        ["bash", str(EXAMPLES / "run_demo.sh")],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def _raw_sample_values() -> set[str]:
    """Every raw value the scanner detects in the two sample files."""
    raws: set[str] = set()
    with (EXAMPLES / "sample_users.csv").open(encoding="utf-8", newline="") as fh:
        reader = csv.reader(fh)
        next(reader)
        for row in reader:
            for cell in row:
                for item in detect(cell):
                    raws.add(item.value)

    def walk(value):
        if isinstance(value, str):
            for item in detect(value):
                raws.add(item.value)
        elif isinstance(value, dict):
            for item in value.values():
                walk(item)
        elif isinstance(value, list):
            for item in value:
                walk(item)

    for line in (EXAMPLES / "sample_events.jsonl").read_text(encoding="utf-8").splitlines():
        if line.strip():
            walk(json.loads(line))
    return raws


def test_run_demo_reproduces_committed_examples(tmp_path):
    result = _run_demo(tmp_path)
    assert result.returncode == 0, result.stderr
    assert "examples regenerated" in result.stdout
    for name in OUTPUTS:
        fresh = (tmp_path / name).read_text(encoding="utf-8")
        committed = (EXAMPLES / name).read_text(encoding="utf-8")
        assert fresh == committed, f"{name} is stale — rerun examples/run_demo.sh"


def test_committed_outputs_contain_no_raw_pii():
    raws = _raw_sample_values()
    assert len(raws) >= 30  # the samples really do carry plenty of raw PII
    for name in OUTPUTS:
        text = (EXAMPLES / name).read_text(encoding="utf-8")
        for raw in raws:
            assert raw not in text, f"{name} leaks raw value {raw!r}"


def test_committed_outputs_do_not_leak_machine_paths():
    for name in OUTPUTS:
        text = (EXAMPLES / name).read_text(encoding="utf-8")
        assert "/tmp" not in text, f"{name} leaks a temp path"
        assert str(ROOT) not in text, f"{name} leaks the repository path"


def test_committed_scan_json():
    payload = json.loads((EXAMPLES / "scan.json").read_text(encoding="utf-8"))
    assert payload["tool"] == "csv-pii-scrub"
    assert payload["version"] == "0.1.0"
    assert payload["totals"] == {"files": 2, "records": 14, "values_scanned": 102, "findings": 51}
    assert payload["files"] == [
        {
            "path": "examples/sample_users.csv",
            "kind": "csv",
            "records": 8,
            "values_scanned": 64,
            "findings": 31,
        },
        {
            "path": "examples/sample_events.jsonl",
            "kind": "jsonl",
            "records": 6,
            "values_scanned": 38,
            "findings": 20,
        },
    ]
    assert payload["by_rule"] == {
        "email": 11,
        "phone": 11,
        "kr_rrn": 6,
        "card": 5,
        "ipv4": 10,
        "api_key": 8,
    }
    findings = payload["findings"]
    assert len(findings) == 51
    assert findings[0] == {
        "file": "examples/sample_users.csv",
        "line": 2,
        "location": "email",
        "rule": "email",
        "severity": "medium",
        "preview": "m***@e***.com",
    }
    # the near-miss row (line 5) and the clean row (line 8) have no findings at all
    assert [f for f in findings if f["file"] == "examples/sample_users.csv" and f["line"] == 5] == []
    assert [f for f in findings if f["file"] == "examples/sample_users.csv" and f["line"] == 8] == []
    # nested JSONL paths are reported
    detail_rules = [
        f for f in findings if f["file"] == "examples/sample_events.jsonl" and f["location"] == "details[0].text"
    ]
    assert [f["rule"] for f in detail_rules] == ["api_key", "api_key", "api_key"]
    assert all(f["preview"] for f in findings)


def test_committed_scan_text_and_markdown():
    text = (EXAMPLES / "scan.txt").read_text(encoding="utf-8")
    assert "Files scanned : 2" in text
    assert "Records       : 14" in text
    assert "Values scanned: 102" in text
    assert "Findings      : 51" in text
    assert "Findings (previews are masked — raw values are never printed)" in text
    assert "examples/sample_events.jsonl" in text

    md = (EXAMPLES / "scan.md").read_text(encoding="utf-8")
    assert md.startswith("# csv-pii-scrub scan report")
    assert "**51 findings** across **2 files** (14 records, 102 values scanned)" in md
    assert "| `examples/sample_users.csv` | csv | 8 | 64 | 31 |" in md
    assert "| `examples/sample_events.jsonl` | jsonl | 6 | 38 | 20 |" in md


def test_committed_scrubbed_users_csv():
    path = EXAMPLES / "scrubbed_users.csv"
    raw_text = path.read_text(encoding="utf-8")
    assert '"Choi, Daeun"' in raw_text  # comma in a value stays quoted
    assert '"note: ""legacy"" import, recheck"' in raw_text  # embedded quotes stay doubled
    assert '"legacy row: Luhn-invalid card, invalid RRN month and a non-IP on purpose"' in raw_text

    with path.open(encoding="utf-8", newline="") as fh:
        rows = list(csv.reader(fh))
    assert rows[0] == ["user_id", "name", "email", "phone", "resident_id", "card", "last_ip", "notes"]
    assert rows[1] == [
        "1",
        "Kim Minsu",
        "m***@e***.com",
        "***-****-5678",
        "******-*******",
        "****-****-****-0366",
        "203.0.***.***",
        "prefers email contact",
    ]
    # row 4 (invalid Luhn card, invalid RRN month, non-IP) is left untouched
    assert rows[4][5] == "4111-1111-1111-1112"
    assert rows[4][4] == "991332-1234567"
    assert rows[4][6] == "256.1.1.1"
    # PII inside free-text notes is masked in place
    assert rows[5][7] == "Call ***-****-5678 or write j***@e***.net about the refund"
    assert rows[6][7] == "rotate api_key=sk-***abcd and AKI***MPLE"
    # row 7 (clean) and row 8 (quoted name + notes)
    assert rows[7][7] == "order ORD-20261230-0001 paid 1,250,000 KRW on 2026-12-30"
    assert rows[8][1] == "Choi, Daeun"
    assert rows[8][7] == 'note: "legacy" import, recheck'
    assert len(rows) == 9


def test_committed_scrubbed_events_jsonl():
    path = EXAMPLES / "scrubbed_events.jsonl"
    lines = path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 6
    records = [json.loads(line) for line in lines]

    first = records[0]
    assert first["event"] == "login"
    assert first["user"]["id"] == 1
    assert first["user"]["email"] == hash_value("email", "minsu.kim@example.com", "demo-salt")
    assert first["user"]["email"] == "email_0f130c1c467ff321"
    assert first["user"]["phone"] == "phone_b130e80ec41a0225"
    assert first["ip"] == "ipv4_0f80563154d8c1cc"
    assert first["at"] == "2026-12-30T08:15:00Z"

    third = records[2]
    profile = third["user"]["profile"]
    assert profile["resident_id"] == hash_value("kr_rrn", "850512-2345678", "demo-salt")
    assert profile["card"].startswith("card_")
    assert profile["phones"][0].startswith("phone_") and profile["phones"][1].startswith("phone_")
    assert set(profile["phones"]) != {"010-9876-5432", "031-123-4567"}

    # nested list item text: three secrets replaced in place, the prose around them is kept
    text4 = records[3]["details"][0]["text"]
    assert text4.startswith("rotate api_key_") and text4.count("api_key_") == 3
    assert text4 == "rotate api_key_f9e2cde15a651176, api_key_14c4f2432d915ccf and api_key_14eefbfa1245e2b0"
    assert records[3]["details"][1] == {"field": "score", "value": 42}
    assert records[3]["actor"]["email"] is None

    # the clean healthcheck record is byte-for-byte the original line
    original_last = (EXAMPLES / "sample_events.jsonl").read_text(encoding="utf-8").splitlines()[5]
    assert lines[5] == original_last
    assert records[5]["latency_ms"] == 12 and records[5]["id"] == "ORD-20261230-0001"


def test_scrubbed_outputs_rescan_clean(tmp_path):
    report = scan_paths([str(EXAMPLES / "scrubbed_users.csv"), str(EXAMPLES / "scrubbed_events.jsonl")])
    assert report.total_findings == 0
    assert report.total_records == 14

    # scrubbing the samples again with the same salt reproduces the committed outputs byte-for-byte
    users_out = tmp_path / "u.csv"
    events_out = tmp_path / "e.jsonl"
    scrub_path(str(EXAMPLES / "sample_users.csv"), str(users_out), mode="mask")
    scrub_path(str(EXAMPLES / "sample_events.jsonl"), str(events_out), mode="hash", salt="demo-salt")
    assert users_out.read_bytes() == (EXAMPLES / "scrubbed_users.csv").read_bytes()
    assert events_out.read_bytes() == (EXAMPLES / "scrubbed_events.jsonl").read_bytes()

    # a different salt produces different tokens
    other = tmp_path / "other.jsonl"
    scrub_path(str(EXAMPLES / "sample_events.jsonl"), str(other), mode="hash", salt="other-salt")
    assert other.read_bytes() != (EXAMPLES / "scrubbed_events.jsonl").read_bytes()


def test_committed_scrub_reports_and_rules():
    users = (EXAMPLES / "scrub_report_users.txt").read_text(encoding="utf-8")
    assert "Input        : examples/sample_users.csv (csv, 8 records, 64 values)" in users
    assert "Output       : examples/scrubbed_users.csv" in users
    assert "Mode         : mask" in users
    assert "Salt         : n/a" in users
    assert "Findings     : 31 replaced" in users

    events = (EXAMPLES / "scrub_report_events.txt").read_text(encoding="utf-8")
    assert "Input        : examples/sample_events.jsonl (jsonl, 6 records, 38 values)" in events
    assert "Mode         : hash" in events
    assert "Salt         : provided (not shown)" in events
    assert "Findings     : 20 replaced" in events
    assert "demo-salt" not in events  # the salt value is never printed

    rules = (EXAMPLES / "rules.txt").read_text(encoding="utf-8")
    for rule in RULES:
        assert f"[{rule.name}] severity: {rule.severity}" in rules
        assert rule.masked_example in rules
