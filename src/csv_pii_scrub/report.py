"""Render scan / scrub reports and the rule catalog as text, JSON or Markdown.

Every renderer takes already-masked :class:`Finding` objects; raw PII values never enter this
module, so no report can leak them.
"""

from __future__ import annotations

import json

from .files import Finding, ScanReport, ScrubResult
from .rules import RULES, RULES_BY_NAME

TOOL_NAME = "csv-pii-scrub"
SCAN_FORMATS = ("text", "json", "markdown")
SCRUB_FORMATS = SCAN_FORMATS
RULES_FORMATS = ("text", "json")


def _table(headers: list[str], rows: list[list[str]], right: set[int]) -> list[str]:
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(cell))

    def fmt(cells: list[str]) -> str:
        parts = []
        for i, cell in enumerate(cells):
            parts.append(cell.rjust(widths[i]) if i in right else cell.ljust(widths[i]))
        return "  " + "  ".join(parts).rstrip()

    return [fmt(headers), *(fmt(row) for row in rows)]


def _md_escape(text: str) -> str:
    return text.replace("|", "\\|")


def _md_code(text: str) -> str:
    return f"`{_md_escape(text)}`"


def _rule_rows(counts: dict[str, int]) -> list[list[str]]:
    rows = []
    for name, count in counts.items():
        severity = RULES_BY_NAME[name].severity if name in RULES_BY_NAME else "?"
        rows.append([name, severity, str(count)])
    return rows


def _finding_dict(finding: Finding) -> dict:
    return {
        "file": finding.file,
        "line": finding.line,
        "location": finding.location,
        "rule": finding.rule,
        "severity": finding.severity,
        "preview": finding.preview,
    }


# --------------------------------------------------------------------------- scan


def scan_to_dict(report: ScanReport, version: str) -> dict:
    return {
        "tool": TOOL_NAME,
        "version": version,
        "files": [
            {
                "path": f.path,
                "kind": f.kind,
                "records": f.records,
                "values_scanned": f.values_scanned,
                "findings": len(f.findings),
            }
            for f in report.files
        ],
        "totals": {
            "files": len(report.files),
            "records": report.total_records,
            "values_scanned": report.total_values,
            "findings": report.total_findings,
        },
        "by_rule": report.by_rule(),
        "findings": [_finding_dict(finding) for finding in report.all_findings()],
    }


def render_scan_text(report: ScanReport, version: str) -> str:
    lines = [
        f"{TOOL_NAME} {version} — PII scan report",
        "",
        f"Files scanned : {len(report.files)}",
        f"Records       : {report.total_records}",
        f"Values scanned: {report.total_values}",
        f"Findings      : {report.total_findings}",
        "",
        "Per file",
    ]
    file_rows = [
        [f.path, f.kind, str(f.records), str(f.values_scanned), str(len(f.findings))] for f in report.files
    ]
    lines.extend(_table(["FILE", "KIND", "RECORDS", "VALUES", "FINDINGS"], file_rows, right={2, 3, 4}))
    lines.append("")

    if report.total_findings == 0:
        lines.append("No PII-like values detected.")
        lines.append("")
        return "\n".join(lines)

    lines.append("Findings by rule")
    lines.extend(_table(["RULE", "SEVERITY", "FINDINGS"], _rule_rows(report.by_rule()), right={2}))
    lines.append("")
    lines.append("Findings (previews are masked — raw values are never printed)")
    finding_rows = [
        [f.file, str(f.line), f.location, f.rule, f.preview] for f in report.all_findings()
    ]
    lines.extend(_table(["FILE", "LINE", "LOCATION", "RULE", "PREVIEW"], finding_rows, right={1}))
    lines.append("")
    return "\n".join(lines)


def render_scan_markdown(report: ScanReport, version: str) -> str:
    lines = [
        "# csv-pii-scrub scan report",
        "",
        f"`{TOOL_NAME}` {version} — **{report.total_findings} findings** across "
        f"**{len(report.files)} files** ({report.total_records} records, {report.total_values} values scanned)",
        "",
        "## Per file",
        "",
        "| File | Kind | Records | Values | Findings |",
        "|---|---|---:|---:|---:|",
    ]
    for f in report.files:
        lines.append(
            f"| {_md_code(f.path)} | {f.kind} | {f.records} | {f.values_scanned} | {len(f.findings)} |"
        )
    lines.append("")

    if report.total_findings == 0:
        lines.append("No PII-like values detected.")
        lines.append("")
        return "\n".join(lines)

    lines.extend(["## Findings by rule", "", "| Rule | Severity | Findings |", "|---|---|---:|"])
    for name, count in report.by_rule().items():
        severity = RULES_BY_NAME[name].severity if name in RULES_BY_NAME else "?"
        lines.append(f"| `{name}` | {severity} | {count} |")
    lines.append("")
    lines.extend(["## Findings", "", "| File | Line | Location | Rule | Masked preview |", "|---|---:|---|---|---|"])
    for finding in report.all_findings():
        lines.append(
            f"| {_md_code(finding.file)} | {finding.line} | {_md_code(finding.location)} | "
            f"`{finding.rule}` | {_md_code(finding.preview)} |"
        )
    lines.append("")
    lines.append("<sub>Previews are masked — raw values are never included in this report.</sub>")
    lines.append("")
    return "\n".join(lines)


def render_scan_json(report: ScanReport, version: str) -> str:
    return json.dumps(scan_to_dict(report, version), ensure_ascii=False, indent=2) + "\n"


def render_scan(report: ScanReport, version: str, fmt: str) -> str:
    if fmt == "text":
        return render_scan_text(report, version)
    if fmt == "json":
        return render_scan_json(report, version)
    if fmt == "markdown":
        return render_scan_markdown(report, version)
    raise ValueError(f"unsupported format: {fmt!r} (choose from {', '.join(SCAN_FORMATS)})")


# --------------------------------------------------------------------------- scrub


def _salt_line(result: ScrubResult) -> str:
    if result.mode != "hash":
        return "n/a"
    if result.salt_provided:
        return "provided (not shown)"
    return "not provided (empty key — use --salt for real pseudonymization)"


def scrub_to_dict(result: ScrubResult, version: str) -> dict:
    return {
        "tool": TOOL_NAME,
        "version": version,
        "input": result.input,
        "output": result.output,
        "kind": result.kind,
        "mode": result.mode,
        "salt_provided": result.salt_provided,
        "records": result.records,
        "values_scanned": result.values_scanned,
        "findings_replaced": len(result.findings),
        "by_rule": result.by_rule(),
        "findings": [_finding_dict(finding) for finding in result.findings],
    }


def render_scrub_text(result: ScrubResult, version: str) -> str:
    lines = [
        f"{TOOL_NAME} {version} — scrub report",
        "",
        f"Input        : {result.input} ({result.kind}, {result.records} records, {result.values_scanned} values)",
        f"Output       : {result.output}",
        f"Mode         : {result.mode}",
        f"Salt         : {_salt_line(result)}",
        f"Findings     : {len(result.findings)} replaced",
        "",
    ]
    if not result.findings:
        lines.append("No PII-like values replaced — the output is an unchanged copy.")
        lines.append("")
        return "\n".join(lines)

    lines.append("Findings by rule")
    lines.extend(_table(["RULE", "SEVERITY", "FINDINGS"], _rule_rows(result.by_rule()), right={2}))
    lines.append("")
    lines.append("Findings (previews are masked — raw values are never printed)")
    rows = [[str(f.line), f.location, f.rule, f.preview] for f in result.findings]
    lines.extend(_table(["LINE", "LOCATION", "RULE", "PREVIEW"], rows, right={0}))
    lines.append("")
    return "\n".join(lines)


def render_scrub_markdown(result: ScrubResult, version: str) -> str:
    lines = [
        "# csv-pii-scrub scrub report",
        "",
        f"`{TOOL_NAME}` {version} — **{len(result.findings)} findings replaced** in "
        f"`{result.output}` ({result.mode} mode)",
        "",
        "| Fact | Value |",
        "|---|---|",
        f"| Input | {_md_code(result.input)} ({result.kind}, {result.records} records, {result.values_scanned} values) |",
        f"| Output | {_md_code(result.output)} |",
        f"| Mode | `{result.mode}` |",
        f"| Salt | {_md_escape(_salt_line(result))} |",
        f"| Findings replaced | {len(result.findings)} |",
        "",
    ]
    if not result.findings:
        lines.append("No PII-like values replaced — the output is an unchanged copy.")
        lines.append("")
        return "\n".join(lines)

    lines.extend(["## Findings by rule", "", "| Rule | Severity | Findings |", "|---|---|---:|"])
    for name, count in result.by_rule().items():
        severity = RULES_BY_NAME[name].severity if name in RULES_BY_NAME else "?"
        lines.append(f"| `{name}` | {severity} | {count} |")
    lines.append("")
    lines.extend(["## Findings", "", "| Line | Location | Rule | Masked preview |", "|---:|---|---|---|"])
    for finding in result.findings:
        lines.append(
            f"| {finding.line} | {_md_code(finding.location)} | `{finding.rule}` | {_md_code(finding.preview)} |"
        )
    lines.append("")
    lines.append("<sub>Previews are masked — raw values are never included in this report.</sub>")
    lines.append("")
    return "\n".join(lines)


def render_scrub_json(result: ScrubResult, version: str) -> str:
    return json.dumps(scrub_to_dict(result, version), ensure_ascii=False, indent=2) + "\n"


def render_scrub(result: ScrubResult, version: str, fmt: str) -> str:
    if fmt == "text":
        return render_scrub_text(result, version)
    if fmt == "json":
        return render_scrub_json(result, version)
    if fmt == "markdown":
        return render_scrub_markdown(result, version)
    raise ValueError(f"unsupported format: {fmt!r} (choose from {', '.join(SCRUB_FORMATS)})")


def infer_report_format(filename: str) -> str:
    lowered = filename.lower()
    if lowered.endswith(".json"):
        return "json"
    if lowered.endswith((".md", ".markdown")):
        return "markdown"
    return "text"


# --------------------------------------------------------------------------- rules


def rules_to_dict(version: str) -> dict:
    return {
        "tool": TOOL_NAME,
        "version": version,
        "rules": [
            {
                "name": rule.name,
                "title": rule.title,
                "severity": rule.severity,
                "masked_example": rule.masked_example,
                "validator": rule.validator,
                "description": rule.description,
            }
            for rule in RULES
        ],
    }


def render_rules_text(version: str) -> str:
    lines = [f"{TOOL_NAME} {version} — built-in rules", ""]
    for rule in RULES:
        lines.append(f"[{rule.name}] severity: {rule.severity} — {rule.title}")
        lines.append(f"  Detects : {rule.description}")
        lines.append(f"  Masked  : {rule.masked_example}")
        lines.append("")
    lines.extend(
        [
            "Modes",
            "  mask   - rule-specific mask (see 'Masked' above)",
            '  hash   - "<rule>_<16 hex>": first 16 hex chars of HMAC-SHA256(key=--salt, msg=raw value)',
            '  redact - "[REDACTED:<rule>]"',
            "",
            "Reports never include raw matched values — only masked previews like the ones above.",
            "",
        ]
    )
    return "\n".join(lines)


def render_rules_json(version: str) -> str:
    return json.dumps(rules_to_dict(version), ensure_ascii=False, indent=2) + "\n"


def render_rules(version: str, fmt: str) -> str:
    if fmt == "text":
        return render_rules_text(version)
    if fmt == "json":
        return render_rules_json(version)
    raise ValueError(f"unsupported format: {fmt!r} (choose from {', '.join(RULES_FORMATS)})")
