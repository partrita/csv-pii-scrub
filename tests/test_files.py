import csv
import json

import pytest

from csv_pii_scrub.files import (
    ScrubError,
    count_by_rule,
    scan_csv,
    scan_jsonl,
    scan_paths,
    scrub_csv,
    scrub_jsonl,
    scrub_path,
    split_kind,
)


def _write(path, text, encoding="utf-8"):
    path.write_text(text, encoding=encoding, newline="")
    return str(path)


# --------------------------------------------------------------------------- CSV scan


def test_scan_csv_records_lines_locations_and_previews(tmp_path):
    path = _write(
        tmp_path / "users.csv",
        "id,email,phone,notes\n"
        "1,a@b.com,010-1111-2222,clean\n"
        "2,,,call 031-123-4567 please\n"
        "3,clean,n/a,no pii here\n",
    )
    info = scan_csv(path, ",")
    assert info.kind == "csv"
    assert info.path == path
    assert info.records == 3
    assert info.values_scanned == 12
    assert [(f.line, f.location, f.rule, f.preview) for f in info.findings] == [
        (2, "email", "email", "a***@b***.com"),
        (2, "phone", "phone", "***-****-2222"),
        (3, "notes", "phone", "***-***-4567"),
    ]
    assert all(f.file == path for f in info.findings)
    assert all(f.severity in {"high", "medium", "low"} for f in info.findings)


def test_scan_csv_strips_bom_from_header(tmp_path):
    raw = "\ufeffid,email\n1,a@b.com\n".encode("utf-8")
    path = tmp_path / "bom.csv"
    path.write_bytes(raw)
    info = scan_csv(str(path), ",")
    assert info.findings[0].location == "email"
    assert info.records == 1


def test_scan_tsv_uses_tab_delimiter(tmp_path):
    path = _write(tmp_path / "users.tsv", "id\temail\n1\ta@b.com\n")
    report = scan_paths([path])
    assert report.files[0].kind == "tsv"
    assert report.files[0].findings[0].location == "email"


def test_scan_csv_skips_blank_lines_but_keeps_physical_line_numbers(tmp_path):
    path = _write(tmp_path / "users.csv", "id,email\n1,a@b.com\n\n2,c@d.org\n")
    info = scan_csv(path, ",")
    assert info.records == 2
    assert [f.line for f in info.findings] == [2, 4]


def test_scan_csv_empty_file_and_header_only(tmp_path):
    empty = _write(tmp_path / "empty.csv", "")
    with pytest.raises(ScrubError, match="no header row"):
        scan_csv(empty, ",")

    header_only = _write(tmp_path / "header.csv", "id,email,phone\n")
    info = scan_csv(header_only, ",")
    assert info.records == 0 and info.values_scanned == 0 and info.findings == []


def test_scan_csv_unnamed_and_ragged_columns(tmp_path):
    path = _write(tmp_path / "ragged.csv", ",email,\n1,a@b.com,x,extra 010-1111-2222\n")
    info = scan_csv(path, ",")
    locations = [f.location for f in info.findings]
    assert locations == ["email", "col4"]
    assert info.values_scanned == 4


def test_scan_csv_multiline_quoted_field(tmp_path):
    path = _write(
        tmp_path / "quoted.csv",
        'id,notes\n1,"line one\nmail a@b.com\nline three"\n2,clean\n',
    )
    info = scan_csv(path, ",")
    assert info.records == 2
    assert info.findings[0].location == "notes"
    assert info.findings[0].rule == "email"
    assert info.findings[0].line == 4  # physical line where the record ended
    assert [f.line for f in info.findings] == [4]


def test_scan_csv_detects_invalid_utf8(tmp_path):
    path = tmp_path / "bad.csv"
    path.write_bytes(b"id,email\n1,\xff\xfe@bad.com\n")
    with pytest.raises(ScrubError, match="UTF-8"):
        scan_csv(str(path), ",")


# --------------------------------------------------------------------------- JSONL scan


def test_scan_jsonl_nested_paths(tmp_path):
    lines = [
        {"event": "login", "user": {"contact": {"email": "a@b.com"}}, "ip": "203.0.113.9"},
        {"event": "note", "items": [{"text": "call 010-1111-2222"}], "count": 3, "ok": True, "none": None},
        "root@example.com",
        {"event": "clean", "at": "2026-12-30T08:15:00Z"},
    ]
    path = _write(tmp_path / "events.jsonl", "\n".join(json.dumps(x) for x in lines) + "\n\n")
    info = scan_jsonl(path)
    assert info.kind == "jsonl"
    assert info.records == 4
    assert [(f.line, f.location, f.rule) for f in info.findings] == [
        (1, "user.contact.email", "email"),
        (1, "ip", "ipv4"),
        (2, "items[0].text", "phone"),
        (3, "$", "email"),
    ]
    # every string leaf is counted (event names, emails, IP, notes); numbers/bools/null are not
    assert info.values_scanned == 8


def test_scan_jsonl_invalid_line_reports_line_number(tmp_path):
    path = _write(tmp_path / "events.jsonl", '{"ok": true}\n{"broken": \n')
    with pytest.raises(ScrubError, match=r"events\.jsonl:2: invalid JSON"):
        scan_jsonl(path)


def test_scan_jsonl_empty_file(tmp_path):
    path = _write(tmp_path / "empty.jsonl", "")
    info = scan_jsonl(path)
    assert info.records == 0 and info.values_scanned == 0 and info.findings == []


def test_scan_paths_totals_and_rule_order(tmp_path):
    users = _write(tmp_path / "users.csv", "id,email,phone\n1,a@b.com,010-1111-2222\n2,c@d.org,900101-1234567\n")
    events = _write(tmp_path / "events.jsonl", '{"ip": "10.0.0.1", "mail": "e@f.com"}\n')
    report = scan_paths([users, events])
    assert [f.path for f in report.files] == [users, events]
    assert report.total_records == 3
    assert report.total_findings == 6
    assert report.total_values == 8
    assert report.by_rule() == {"email": 3, "phone": 1, "kr_rrn": 1, "ipv4": 1}
    assert list(report.by_rule()) == ["email", "phone", "kr_rrn", "ipv4"]
    assert len(report.all_findings()) == 6


# --------------------------------------------------------------------------- input errors


def test_split_kind_and_errors(tmp_path):
    assert split_kind("a.CSV") == ("csv", ",")
    assert split_kind("a.tsv") == ("tsv", "\t")
    assert split_kind("a.jsonl") == ("jsonl", None)
    assert split_kind("a.ndjson") == ("jsonl", None)
    with pytest.raises(ScrubError, match="unsupported file type"):
        split_kind("notes.txt")
    with pytest.raises(ScrubError, match="unsupported file type \\(none\\)"):
        split_kind("README")


def test_scan_missing_and_directory(tmp_path):
    with pytest.raises(ScrubError, match="file not found"):
        scan_paths([str(tmp_path / "missing.csv")])
    with pytest.raises(ScrubError, match="is a directory"):
        scan_paths([str(tmp_path)])


# --------------------------------------------------------------------------- CSV scrub


def test_scrub_csv_mask_round_trip_and_quoting(tmp_path):
    source = _write(
        tmp_path / "in.csv",
        'id,name,email,notes\n'
        '1,"Choi, Daeun",daeun@example.com,"say ""hi"", call 010-1111-2222"\n'
        "2,Clean,,no pii here\n",
    )
    dest = tmp_path / "out.csv"
    result = scrub_csv(source, str(dest), delimiter=",", mode="mask")

    assert result.records == 2
    assert result.values_scanned == 8
    assert len(result.findings) == 2
    assert result.input == source and result.output == str(dest)
    assert result.mode == "mask" and result.salt_provided is False

    text = dest.read_text(encoding="utf-8")
    assert '"Choi, Daeun"' in text  # value with a comma stays quoted
    assert '"say ""hi"", call ***-****-2222"' in text  # embedded quotes stay doubled
    assert "daeun@example.com" not in text and "010-1111-2222" not in text

    with dest.open(encoding="utf-8", newline="") as fh:
        rows = list(csv.reader(fh))
    assert rows[0] == ["id", "name", "email", "notes"]
    assert rows[1] == ["1", "Choi, Daeun", "d***@e***.com", "say \"hi\", call ***-****-2222"]
    assert rows[2] == ["2", "Clean", "", "no pii here"]


def test_scrub_csv_output_rescans_clean(tmp_path):
    source = _write(
        tmp_path / "in.csv",
        "id,email,phone,rrn,card,ip,notes\n"
        "1,a@b.com,010-1111-2222,900101-1234567,4532-0151-1283-0366,203.0.113.9,"
        '"key api_key=ABcdEf1234567890XyZ"\n',
    )
    dest = tmp_path / "out.csv"
    scrub_csv(source, str(dest), delimiter=",", mode="mask")
    rescan = scan_csv(str(dest), ",")
    assert rescan.findings == []
    assert rescan.records == 1


def test_scrub_csv_hash_is_deterministic_and_salted(tmp_path):
    source = _write(tmp_path / "in.csv", "id,email,phone\n1,a@b.com,010-1111-2222\n")
    out1, out2, out3 = tmp_path / "o1.csv", tmp_path / "o2.csv", tmp_path / "o3.csv"
    r1 = scrub_csv(source, str(out1), delimiter=",", mode="hash", salt="s1")
    scrub_csv(source, str(out2), delimiter=",", mode="hash", salt="s1")
    scrub_csv(source, str(out3), delimiter=",", mode="hash", salt="s2")
    assert out1.read_bytes() == out2.read_bytes()
    assert out1.read_bytes() != out3.read_bytes()
    assert r1.salt_provided is True
    text = out1.read_text(encoding="utf-8")
    assert "a@b.com" not in text and "010-1111-2222" not in text
    assert "email_" in text and "phone_" in text
    assert scan_csv(str(out1), ",").findings == []


def test_scrub_csv_redact(tmp_path):
    source = _write(tmp_path / "in.csv", "id,email,notes\n1,a@b.com,call 010-1111-2222\n")
    dest = tmp_path / "out.csv"
    scrub_csv(source, str(dest), delimiter=",", mode="redact")
    text = dest.read_text(encoding="utf-8")
    assert "[REDACTED:email]" in text
    assert "[REDACTED:phone]" in text
    assert "a@b.com" not in text


def test_scrub_csv_preserves_crlf_and_header(tmp_path):
    source = tmp_path / "in.csv"
    source.write_bytes(b",email,\r\n1,a@b.com,\r\n")
    dest = tmp_path / "out.csv"
    scrub_csv(str(source), str(dest), delimiter=",")
    data = dest.read_bytes()
    assert data.startswith(b",email,\r\n")
    assert data.count(b"\r\n") == data.count(b"\n") == 2
    assert b"a***@b***.com" in data


def test_scrub_csv_tsv_preserves_tabs(tmp_path):
    source = _write(tmp_path / "in.tsv", "id\temail\n1\ta@b.com\n")
    dest = tmp_path / "out.tsv"
    scrub_csv(source, str(dest), delimiter="\t")
    assert dest.read_text(encoding="utf-8") == "id\temail\n1\ta***@b***.com\n"


def test_scrub_csv_findings_match_scan(tmp_path):
    source = _write(tmp_path / "in.csv", "id,email,phone\n1,a@b.com,010-1111-2222\n2,c@d.org,\n")
    scanned = scan_csv(source, ",")
    result = scrub_csv(source, str(tmp_path / "out.csv"), delimiter=",")
    assert [(f.line, f.location, f.rule, f.preview) for f in result.findings] == [
        (f.line, f.location, f.rule, f.preview) for f in scanned.findings
    ]
    assert result.records == scanned.records
    assert result.values_scanned == scanned.values_scanned


def test_scrub_csv_same_path_and_unwritable_output(tmp_path):
    source = _write(tmp_path / "in.csv", "id,email\n1,a@b.com\n")
    with pytest.raises(ScrubError, match="must differ"):
        scrub_csv(source, source, delimiter=",")
    with pytest.raises(ScrubError, match="cannot write"):
        scrub_csv(source, str(tmp_path / "no-such-dir" / "out.csv"), delimiter=",")


def test_scrub_csv_empty_input(tmp_path):
    source = _write(tmp_path / "empty.csv", "")
    with pytest.raises(ScrubError, match="no header row"):
        scrub_csv(source, str(tmp_path / "out.csv"), delimiter=",")


# --------------------------------------------------------------------------- JSONL scrub


def test_scrub_jsonl_hash_scrubs_nested_strings_only(tmp_path):
    record = {
        "event": "update",
        "user": {
            "id": 3,
            "email": "a@b.com",
            "profile": {"rrn": "900101-1234567", "cards": ["4532-0151-1283-0366"]},
        },
        "count": 3,
        "ok": True,
        "none": None,
        "note": "한글 이름은 그대로, mail c@d.org",
    }
    source = _write(tmp_path / "in.jsonl", json.dumps(record, ensure_ascii=False) + "\n")
    dest = tmp_path / "out.jsonl"
    result = scrub_jsonl(source, str(dest), mode="hash", salt="s")

    assert result.kind == "jsonl"
    assert result.records == 1
    assert result.salt_provided is True
    assert len(result.findings) == 4
    assert [(f.location, f.rule) for f in result.findings] == [
        ("user.email", "email"),
        ("user.profile.rrn", "kr_rrn"),
        ("user.profile.cards[0]", "card"),
        ("note", "email"),
    ]
    out = json.loads(dest.read_text(encoding="utf-8").strip())
    assert list(out) == list(record)  # key order preserved
    assert out["event"] == "update"
    assert out["user"]["id"] == 3
    assert out["count"] == 3 and out["ok"] is True and out["none"] is None
    assert out["user"]["email"].startswith("email_")
    assert out["user"]["profile"]["rrn"].startswith("kr_rrn_")
    assert out["user"]["profile"]["cards"][0].startswith("card_")
    assert "한글 이름은 그대로, mail " in out["note"]
    assert "c@d.org" not in dest.read_text(encoding="utf-8")
    assert scan_jsonl(str(dest)).findings == []


def test_scrub_jsonl_keeps_clean_lines_verbatim(tmp_path):
    source = _write(
        tmp_path / "in.jsonl",
        '{ "a":  1,  "note": "clean" }\n'
        '{"email": "a@b.com"}\n'
        "\n",
    )
    dest = tmp_path / "out.jsonl"
    result = scrub_jsonl(source, str(dest), mode="mask")
    assert result.records == 2
    lines = dest.read_text(encoding="utf-8").splitlines()
    assert lines[0] == '{ "a":  1,  "note": "clean" }'  # untouched line keeps spacing
    assert lines[1] == '{"email": "a***@b***.com"}'
    assert len(lines) == 2  # blank line is not copied


def test_scrub_jsonl_generic_secret_in_json_string(tmp_path):
    source = _write(
        tmp_path / "in.jsonl",
        '{"config": "password=Abcdefghij123456", "meta": {"password": "opaque-value-no-key-context"}}\n',
    )
    dest = tmp_path / "out.jsonl"
    result = scrub_jsonl(source, str(dest), mode="mask")
    assert len(result.findings) == 1
    assert result.findings[0].location == "config"
    out = json.loads(dest.read_text(encoding="utf-8"))
    assert out["config"] == "password=Abc***3456"
    # only string values are scanned; a bare value is not guessed at from its JSON key
    assert out["meta"]["password"] == "opaque-value-no-key-context"


def test_scrub_jsonl_preserves_crlf(tmp_path):
    source = tmp_path / "in.jsonl"
    source.write_bytes(b'{"email": "a@b.com"}\r\n{"ok": true}\r\n')
    dest = tmp_path / "out.jsonl"
    scrub_jsonl(str(source), str(dest), mode="mask")
    data = dest.read_bytes()
    assert data == b'{"email": "a***@b***.com"}\r\n{"ok": true}\r\n'


def test_scrub_jsonl_invalid_and_same_path_errors(tmp_path):
    source = _write(tmp_path / "in.jsonl", '{"ok": true}\nnot json\n')
    with pytest.raises(ScrubError, match=r"in\.jsonl:2: invalid JSON"):
        scrub_jsonl(source, str(tmp_path / "out.jsonl"))
    good = _write(tmp_path / "good.jsonl", '{"ok": true}\n')
    with pytest.raises(ScrubError, match="must differ"):
        scrub_jsonl(good, good)
    with pytest.raises(ScrubError, match="cannot write"):
        scrub_jsonl(good, str(tmp_path / "missing-dir" / "out.jsonl"))


def test_scrub_path_dispatch(tmp_path):
    tsv = _write(tmp_path / "in.tsv", "id\temail\n1\ta@b.com\n")
    ndjson = _write(tmp_path / "in.ndjson", '{"email": "a@b.com"}\n')
    out_tsv, out_nd = tmp_path / "o.tsv", tmp_path / "o.ndjson"
    assert scrub_path(tsv, str(out_tsv)).kind == "tsv"
    assert scrub_path(ndjson, str(out_nd), mode="hash", salt="s").kind == "jsonl"
    assert "a***@b***.com" in out_tsv.read_text(encoding="utf-8")
    assert "email_" in out_nd.read_text(encoding="utf-8")


def test_count_by_rule_orders_by_catalog():
    class F:
        def __init__(self, rule):
            self.rule = rule

    findings = [F("ipv4"), F("email"), F("kr_rrn"), F("email")]
    assert count_by_rule(findings) == {"email": 2, "kr_rrn": 1, "ipv4": 1}


def test_streaming_many_rows(tmp_path):
    lines = ["id,email,phone,notes"]
    for i in range(2000):
        lines.append(f"{i},user{i}@example.com,010-{1000 + i % 9000:04d}-{2000 + i % 7000:04d},row {i}")
    source = _write(tmp_path / "big.csv", "\n".join(lines) + "\n")
    info = scan_csv(source, ",")
    assert info.records == 2000
    assert len(info.findings) == 4000
    dest = tmp_path / "big-out.csv"
    result = scrub_csv(source, str(dest), delimiter=",", mode="mask")
    assert result.records == 2000
    assert len(result.findings) == 4000
    assert scan_csv(str(dest), ",").findings == []
    assert len(dest.read_text(encoding="utf-8").splitlines()) == 2001
