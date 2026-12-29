"""Streaming CSV / TSV / JSONL scanning and scrubbing."""

from __future__ import annotations

import csv
import json
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .detect import Detected, detect, scrub_text
from .rules import rule_rank

#: Extension → CSV delimiter. Everything else with a supported extension is JSON Lines.
CSV_DELIMITERS = {".csv": ",", ".tsv": "\t"}
JSONL_EXTENSIONS = {".jsonl", ".ndjson"}
SUPPORTED = ".csv, .tsv, .jsonl, .ndjson"

# A single CSV cell can legitimately be long (notes, JSON blobs); raise the default 128 KiB cap.
csv.field_size_limit(10 * 1024 * 1024)


class ScrubError(RuntimeError):
    """Raised for unreadable, malformed or unsupported input/output files."""


@dataclass(frozen=True)
class Finding:
    """Report-safe finding: a masked preview only, never the raw value."""

    file: str
    line: int
    location: str
    rule: str
    severity: str
    preview: str


@dataclass
class FileScan:
    path: str
    kind: str  # "csv" | "tsv" | "jsonl"
    records: int = 0
    values_scanned: int = 0
    findings: list[Finding] = field(default_factory=list)


@dataclass
class ScanReport:
    files: list[FileScan] = field(default_factory=list)

    @property
    def total_records(self) -> int:
        return sum(f.records for f in self.files)

    @property
    def total_values(self) -> int:
        return sum(f.values_scanned for f in self.files)

    @property
    def total_findings(self) -> int:
        return sum(len(f.findings) for f in self.files)

    def all_findings(self) -> list[Finding]:
        return [finding for f in self.files for finding in f.findings]

    def by_rule(self) -> dict[str, int]:
        return count_by_rule(self.all_findings())


@dataclass
class ScrubResult:
    input: str
    output: str
    kind: str
    mode: str
    salt_provided: bool
    records: int = 0
    values_scanned: int = 0
    findings: list[Finding] = field(default_factory=list)

    def by_rule(self) -> dict[str, int]:
        return count_by_rule(self.findings)


def count_by_rule(findings: Sequence[Finding]) -> dict[str, int]:
    """Rule → count, in the rule catalog order (deterministic)."""
    counts: dict[str, int] = {}
    for finding in findings:
        counts[finding.rule] = counts.get(finding.rule, 0) + 1
    return {name: counts[name] for name in sorted(counts, key=rule_rank)}


def split_kind(display: str) -> tuple[str, str | None]:
    """Return ``(kind, delimiter)`` for a supported path, or raise :class:`ScrubError`."""
    suffix = Path(display).suffix.lower()
    if suffix in CSV_DELIMITERS:
        return ("tsv" if suffix == ".tsv" else "csv"), CSV_DELIMITERS[suffix]
    if suffix in JSONL_EXTENSIONS:
        return "jsonl", None
    raise ScrubError(f"{display}: unsupported file type {suffix or '(none)'} (supported: {SUPPORTED})")


def _check_input(path: Path, display: str) -> None:
    if not path.exists():
        raise ScrubError(f"{display}: file not found")
    if path.is_dir():
        raise ScrubError(f"{display}: is a directory, not a file")


def _open_read(path: Path, display: str):
    try:
        return path.open("r", encoding="utf-8-sig", newline="")
    except OSError as exc:
        raise ScrubError(f"cannot read {display}: {exc.strerror or exc}") from exc


def _open_write(path: Path, display: str):
    try:
        return path.open("w", encoding="utf-8", newline="")
    except OSError as exc:
        raise ScrubError(f"cannot write {display}: {exc.strerror or exc}") from exc


def _detect_newline(path: Path, display: str) -> str:
    try:
        with path.open("rb") as fh:
            head = fh.read(65536)
    except OSError as exc:
        raise ScrubError(f"cannot read {display}: {exc.strerror or exc}") from exc
    return "\r\n" if b"\r\n" in head else "\n"


def _column_name(header: list[str], index: int) -> str:
    if index < len(header) and header[index]:
        return header[index]
    return f"col{index + 1}"


def _finding(display: str, line: int, location: str, item: Detected) -> Finding:
    return Finding(
        file=display,
        line=line,
        location=location,
        rule=item.rule,
        severity=item.severity,
        preview=item.preview,
    )


def scan_csv(path_text: str, delimiter: str) -> FileScan:
    path = Path(path_text)
    _check_input(path, path_text)
    info = FileScan(path=path_text, kind="tsv" if delimiter == "\t" else "csv")
    reader = None
    try:
        with _open_read(path, path_text) as fh:
            reader = csv.reader(fh, delimiter=delimiter)
            header = next(reader, None)
            if header is None:
                raise ScrubError(f"{path_text}: empty CSV file (no header row)")
            names = [cell.strip() for cell in header]
            for row in reader:
                if not row:
                    continue  # blank line
                info.records += 1
                line = reader.line_num
                for index, cell in enumerate(row):
                    info.values_scanned += 1
                    location = _column_name(names, index)
                    for item in detect(cell):
                        info.findings.append(_finding(path_text, line, location, item))
    except UnicodeDecodeError as exc:
        raise ScrubError(f"{path_text}: not valid UTF-8: {exc}") from exc
    except csv.Error as exc:
        line_no = reader.line_num if reader is not None else 0
        raise ScrubError(f"{path_text}: invalid CSV near line {line_no}: {exc}") from exc
    return info


def _iter_strings(value: Any, path: str, out: list[tuple[str, str]]) -> None:
    if isinstance(value, str):
        out.append((path or "$", value))
    elif isinstance(value, dict):
        for key, item in value.items():
            _iter_strings(item, f"{path}.{key}" if path else str(key), out)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            _iter_strings(item, f"{path}[{index}]", out)


def scan_jsonl(path_text: str) -> FileScan:
    path = Path(path_text)
    _check_input(path, path_text)
    info = FileScan(path=path_text, kind="jsonl")
    with _open_read(path, path_text) as fh:
        try:
            for line_no, raw in enumerate(fh, start=1):
                stripped = raw.strip()
                if not stripped:
                    continue
                try:
                    obj = json.loads(stripped)
                except json.JSONDecodeError as exc:
                    raise ScrubError(
                        f"{path_text}:{line_no}: invalid JSON: {exc.msg} (column {exc.colno})"
                    ) from exc
                info.records += 1
                strings: list[tuple[str, str]] = []
                _iter_strings(obj, "", strings)
                for location, text in strings:
                    info.values_scanned += 1
                    for item in detect(text):
                        info.findings.append(_finding(path_text, line_no, location, item))
        except UnicodeDecodeError as exc:
            raise ScrubError(f"{path_text}: not valid UTF-8: {exc}") from exc
    return info


def scan_paths(displays: Sequence[str]) -> ScanReport:
    report = ScanReport()
    for display in displays:
        _check_input(Path(display), display)
        kind, delimiter = split_kind(display)
        if kind == "jsonl":
            report.files.append(scan_jsonl(display))
        else:
            assert delimiter is not None
            report.files.append(scan_csv(display, delimiter))
    return report


def _scrub_node(
    value: Any,
    path: str,
    mode: str,
    salt: str,
    found: list[tuple[str, Detected]],
    counter: list[int],
) -> Any:
    if isinstance(value, str):
        counter[0] += 1
        scrubbed, detections = scrub_text(value, mode=mode, salt=salt)
        for item in detections:
            found.append((path or "$", item))
        return scrubbed
    if isinstance(value, dict):
        return {
            key: _scrub_node(item, f"{path}.{key}" if path else str(key), mode, salt, found, counter)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [
            _scrub_node(item, f"{path}[{index}]", mode, salt, found, counter)
            for index, item in enumerate(value)
        ]
    return value  # numbers, booleans, null stay untouched


def scrub_csv(source: str, destination: str, *, delimiter: str, mode: str = "mask", salt: str = "") -> ScrubResult:
    src_path, out_path = Path(source), Path(destination)
    _check_input(src_path, source)
    if out_path.exists() and out_path.resolve() == src_path.resolve():
        raise ScrubError("output path must differ from the input path")
    result = ScrubResult(
        input=source,
        output=destination,
        kind="tsv" if delimiter == "\t" else "csv",
        mode=mode,
        salt_provided=bool(salt),
    )
    newline = _detect_newline(src_path, source)
    try:
        with _open_read(src_path, source) as in_fh, _open_write(out_path, destination) as out_fh:
            reader = csv.reader(in_fh, delimiter=delimiter)
            writer = csv.writer(out_fh, delimiter=delimiter, lineterminator=newline, quoting=csv.QUOTE_MINIMAL)
            header = next(reader, None)
            if header is None:
                raise ScrubError(f"{source}: empty CSV file (no header row)")
            names = [cell.strip() for cell in header]
            writer.writerow(header)
            for row in reader:
                if not row:
                    continue
                result.records += 1
                line = reader.line_num
                out_row: list[str] = []
                for index, cell in enumerate(row):
                    result.values_scanned += 1
                    scrubbed, detections = scrub_text(cell, mode=mode, salt=salt)
                    out_row.append(scrubbed)
                    location = _column_name(names, index)
                    for item in detections:
                        result.findings.append(_finding(source, line, location, item))
                writer.writerow(out_row)
    except UnicodeDecodeError as exc:
        raise ScrubError(f"{source}: not valid UTF-8: {exc}") from exc
    except csv.Error as exc:
        raise ScrubError(f"{source}: invalid CSV: {exc}") from exc
    except OSError as exc:
        raise ScrubError(f"cannot write {destination}: {exc.strerror or exc}") from exc
    return result


def scrub_jsonl(source: str, destination: str, *, mode: str = "mask", salt: str = "") -> ScrubResult:
    src_path, out_path = Path(source), Path(destination)
    _check_input(src_path, source)
    if out_path.exists() and out_path.resolve() == src_path.resolve():
        raise ScrubError("output path must differ from the input path")
    result = ScrubResult(
        input=source,
        output=destination,
        kind="jsonl",
        mode=mode,
        salt_provided=bool(salt),
    )
    newline = _detect_newline(src_path, source)
    try:
        with _open_read(src_path, source) as in_fh, _open_write(out_path, destination) as out_fh:
            for line_no, raw in enumerate(in_fh, start=1):
                stripped = raw.rstrip("\r\n")
                if not stripped.strip():
                    continue
                try:
                    obj = json.loads(stripped)
                except json.JSONDecodeError as exc:
                    raise ScrubError(
                        f"{source}:{line_no}: invalid JSON: {exc.msg} (column {exc.colno})"
                    ) from exc
                result.records += 1
                line_findings: list[tuple[str, Detected]] = []
                counter = [0]
                new_obj = _scrub_node(obj, "", mode, salt, line_findings, counter)
                result.values_scanned += counter[0]
                for location, item in line_findings:
                    result.findings.append(_finding(source, line_no, location, item))
                if line_findings:
                    out_fh.write(json.dumps(new_obj, ensure_ascii=False) + newline)
                else:
                    out_fh.write(stripped + newline)  # unchanged line keeps its original formatting
    except UnicodeDecodeError as exc:
        raise ScrubError(f"{source}: not valid UTF-8: {exc}") from exc
    except OSError as exc:
        raise ScrubError(f"cannot write {destination}: {exc.strerror or exc}") from exc
    return result


def scrub_path(source: str, destination: str, *, mode: str = "mask", salt: str = "") -> ScrubResult:
    _check_input(Path(source), source)
    kind, delimiter = split_kind(source)
    if kind == "jsonl":
        return scrub_jsonl(source, destination, mode=mode, salt=salt)
    assert delimiter is not None
    return scrub_csv(source, destination, delimiter=delimiter, mode=mode, salt=salt)
