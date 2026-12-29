import json
import subprocess
import sys

import pytest

from csv_pii_scrub import __version__
from csv_pii_scrub.cli import main


@pytest.fixture
def sample_csv(tmp_path):
    path = tmp_path / "users.csv"
    path.write_text("id,email,phone\n1,a@b.com,010-1111-2222\n2,clean,n/a\n", encoding="utf-8")
    return path


@pytest.fixture
def clean_csv(tmp_path):
    path = tmp_path / "clean.csv"
    path.write_text("id,name\n1,Alice\n", encoding="utf-8")
    return path


def test_version_command(capsys):
    assert main(["version"]) == 0
    assert capsys.readouterr().out == f"csv-pii-scrub {__version__}\n"


def test_dash_dash_version_flag(capsys):
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_rules_text_and_json(capsys):
    assert main(["rules"]) == 0
    out = capsys.readouterr().out
    assert "built-in rules" in out and "[api_key]" in out

    assert main(["rules", "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert len(payload["rules"]) == 6
    assert payload["rules"][0]["name"] == "email"


def test_rules_bad_format():
    with pytest.raises(SystemExit) as excinfo:
        main(["rules", "--format", "markdown"])
    assert excinfo.value.code == 2


def test_scan_text_json_markdown(sample_csv, capsys):
    assert main(["scan", str(sample_csv)]) == 0
    text = capsys.readouterr().out
    assert "PII scan report" in text
    assert "a***@b***.com" in text
    assert "a@b.com" not in text

    assert main(["scan", str(sample_csv), "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["totals"]["findings"] == 2

    assert main(["scan", str(sample_csv), "--format", "markdown"]) == 0
    assert capsys.readouterr().out.startswith("# csv-pii-scrub scan report")


def test_scan_output_file(sample_csv, tmp_path, capsys):
    out_file = tmp_path / "report.json"
    assert main(["scan", str(sample_csv), "--format", "json", "--output", str(out_file)]) == 0
    captured = capsys.readouterr()
    assert captured.out == ""
    assert f"wrote {out_file}" in captured.err
    assert json.loads(out_file.read_text(encoding="utf-8"))["totals"]["findings"] == 2


def test_scan_fail_on_findings(sample_csv, clean_csv, tmp_path, capsys):
    assert main(["scan", str(sample_csv), "--fail-on-findings"]) == 1
    captured = capsys.readouterr()
    assert "a***@b***.com" in captured.out  # the report is still printed
    assert "2 PII-like finding(s) detected (--fail-on-findings)" in captured.err

    assert main(["scan", str(clean_csv), "--fail-on-findings"]) == 0
    captured = capsys.readouterr()
    assert "No PII-like values detected." in captured.out
    assert captured.err == ""

    out_file = tmp_path / "report.txt"
    assert main(["scan", str(sample_csv), "--fail-on-findings", "--output", str(out_file)]) == 1
    assert "a***@b***.com" in out_file.read_text(encoding="utf-8")


def test_scan_errors_exit_2(tmp_path, capsys):
    assert main(["scan", str(tmp_path / "missing.csv")]) == 2
    assert "file not found" in capsys.readouterr().err

    notes = tmp_path / "notes.txt"
    notes.write_text("hello", encoding="utf-8")
    assert main(["scan", str(notes)]) == 2
    assert "unsupported file type" in capsys.readouterr().err

    bad_jsonl = tmp_path / "bad.jsonl"
    bad_jsonl.write_text('{"ok": true}\n{nope\n', encoding="utf-8")
    assert main(["scan", str(bad_jsonl)]) == 2
    assert "invalid JSON" in capsys.readouterr().err

    empty = tmp_path / "empty.csv"
    empty.write_text("", encoding="utf-8")
    assert main(["scan", str(empty)]) == 2
    assert "no header row" in capsys.readouterr().err

    users = tmp_path / "users.csv"
    users.write_text("id\n1\n", encoding="utf-8")
    assert main(["scan", str(users), "--output", str(tmp_path)]) == 2
    assert "cannot write" in capsys.readouterr().err


@pytest.mark.parametrize(
    "argv",
    [
        ["scan"],
        ["scan", "a.csv", "--format", "yaml"],
        ["scrub"],
        ["scrub", "a.csv"],
        ["scrub", "a.csv", "-o", "b.csv", "--mode", "scramble"],
        ["scrub", "a.csv", "-o", "b.csv", "--report-format", "html"],
        ["rules", "--format", "yaml"],
        [],
    ],
)
def test_bad_options_exit_2_via_argparse(argv):
    with pytest.raises(SystemExit) as excinfo:
        main(argv)
    assert excinfo.value.code == 2


def test_scrub_mask_to_stdout_report(sample_csv, tmp_path, capsys):
    out = tmp_path / "out.csv"
    assert main(["scrub", str(sample_csv), "-o", str(out)]) == 0
    captured = capsys.readouterr()
    assert captured.out.startswith("csv-pii-scrub 0.1.0 — scrub report")
    assert "Mode         : mask" in captured.out
    assert "a***@b***.com" in captured.out
    assert captured.err == ""
    assert "a***@b***.com" in out.read_text(encoding="utf-8")


def test_scrub_report_file_and_format_inference(sample_csv, tmp_path, capsys):
    out = tmp_path / "out.csv"
    report = tmp_path / "report.json"
    assert main(["scrub", str(sample_csv), "-o", str(out), "--report", str(report)]) == 0
    captured = capsys.readouterr()
    assert captured.out == ""
    assert f"wrote {report}" in captured.err
    payload = json.loads(report.read_text(encoding="utf-8"))
    assert payload["findings_replaced"] == 2

    md_report = tmp_path / "report.md"
    assert main(["scrub", str(sample_csv), "-o", str(out), "--report", str(md_report), "--mode", "redact"]) == 0
    assert md_report.read_text(encoding="utf-8").startswith("# csv-pii-scrub scrub report")

    override = tmp_path / "report.txt"
    assert main(["scrub", str(sample_csv), "-o", str(out), "--report", str(override), "--report-format", "json"]) == 0
    assert json.loads(override.read_text(encoding="utf-8"))["tool"] == "csv-pii-scrub"


def test_scrub_hash_warns_without_salt(sample_csv, tmp_path, capsys):
    out = tmp_path / "out.csv"
    assert main(["scrub", str(sample_csv), "-o", str(out), "--mode", "hash"]) == 0
    captured = capsys.readouterr()
    assert "warning: --mode hash without --salt" in captured.err
    assert "not provided (empty key" in captured.out

    assert main(["scrub", str(sample_csv), "-o", str(out), "--mode", "hash", "--salt", "pepper"]) == 0
    captured = capsys.readouterr()
    assert "warning" not in captured.err
    assert "provided (not shown)" in captured.out
    assert "pepper" not in captured.out


def test_scrub_errors_exit_2(sample_csv, tmp_path, capsys):
    assert main(["scrub", str(tmp_path / "missing.csv"), "-o", str(tmp_path / "o.csv")]) == 2
    assert "file not found" in capsys.readouterr().err

    notes = tmp_path / "notes.txt"
    notes.write_text("x", encoding="utf-8")
    assert main(["scrub", str(notes), "-o", str(tmp_path / "o.csv")]) == 2
    assert "unsupported file type" in capsys.readouterr().err

    assert main(["scrub", str(sample_csv), "-o", str(sample_csv)]) == 2
    assert "must differ" in capsys.readouterr().err

    assert main(["scrub", str(sample_csv), "-o", str(tmp_path), "--report", str(tmp_path)]) == 2
    assert "cannot write" in capsys.readouterr().err


def test_python_module_entrypoint_version():
    result = subprocess.run(
        [sys.executable, "-m", "csv_pii_scrub", "version"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0
    assert result.stdout == "csv-pii-scrub 0.1.0\n"
