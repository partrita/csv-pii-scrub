"""Command-line interface for csv-pii-scrub."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .files import ScrubError, scan_paths, scrub_path
from .mask import MODES
from .report import (
    RULES_FORMATS,
    SCAN_FORMATS,
    SCRUB_FORMATS,
    infer_report_format,
    render_rules,
    render_scan,
    render_scrub,
)

TOOL_NAME = "csv-pii-scrub"
EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2


class CliError(RuntimeError):
    """Usage-level error that should exit with code 2."""


def _emit(text: str, output: str | None) -> None:
    if output:
        try:
            Path(output).write_text(text, encoding="utf-8")
        except OSError as exc:
            raise CliError(f"cannot write {output}: {exc.strerror or exc}") from exc
        print(f"wrote {output}", file=sys.stderr)
    else:
        sys.stdout.write(text)


def _cmd_scan(args: argparse.Namespace) -> int:
    report = scan_paths(args.files)
    _emit(render_scan(report, __version__, args.format), args.output)
    if args.fail_on_findings and report.total_findings > 0:
        print(
            f"{TOOL_NAME}: {report.total_findings} PII-like finding(s) detected (--fail-on-findings)",
            file=sys.stderr,
        )
        return EXIT_FINDINGS
    return EXIT_OK


def _cmd_scrub(args: argparse.Namespace) -> int:
    salt = args.salt or ""
    if args.mode == "hash" and not salt:
        print(
            f"{TOOL_NAME}: warning: --mode hash without --salt uses an empty key; the hashes are "
            "deterministic and easy to brute-force for short values. Pass --salt SECRET.",
            file=sys.stderr,
        )
    result = scrub_path(args.input, args.output, mode=args.mode, salt=salt)
    report_format = args.report_format or (infer_report_format(args.report) if args.report else "text")
    rendered = render_scrub(result, __version__, report_format)
    if args.report:
        _emit(rendered, args.report)
    else:
        sys.stdout.write(rendered)
    return EXIT_OK


def _cmd_rules(args: argparse.Namespace) -> int:
    _emit(render_rules(__version__, args.format), None)
    return EXIT_OK


def _cmd_version(_args: argparse.Namespace) -> int:
    print(f"{TOOL_NAME} {__version__}")
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=TOOL_NAME,
        description=(
            "Detect and scrub PII (emails, Korean phone numbers, RRN, card numbers with Luhn check, "
            "IPv4, API keys) in CSV / TSV / JSONL files — offline, streaming, zero dependencies."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_parser = subparsers.add_parser("scan", help="scan files and report PII findings (masked previews)")
    scan_parser.add_argument("files", nargs="+", metavar="FILE", help="input .csv, .tsv, .jsonl or .ndjson files")
    scan_parser.add_argument(
        "--format",
        choices=SCAN_FORMATS,
        default="text",
        help="output format (default: text)",
    )
    scan_parser.add_argument(
        "--fail-on-findings",
        action="store_true",
        help="exit 1 when at least one finding is detected (CI gate)",
    )
    scan_parser.add_argument("--output", metavar="FILE", help="write the report to FILE instead of stdout")
    scan_parser.set_defaults(func=_cmd_scan)

    scrub_parser = subparsers.add_parser("scrub", help="write a scrubbed copy of a CSV/TSV or JSONL file")
    scrub_parser.add_argument("input", metavar="FILE", help="input .csv, .tsv, .jsonl or .ndjson file")
    scrub_parser.add_argument("-o", "--output", required=True, metavar="OUT", help="output file path (must differ from input)")
    scrub_parser.add_argument(
        "--mode",
        choices=MODES,
        default="mask",
        help="mask: rule-specific mask; hash: deterministic HMAC token; redact: [REDACTED:<rule>] (default: mask)",
    )
    scrub_parser.add_argument(
        "--salt",
        default=None,
        metavar="STR",
        help="secret key for --mode hash (same salt + value -> same token; different salt -> different token)",
    )
    scrub_parser.add_argument("--report", metavar="FILE", help="write the scrub report to FILE instead of stdout")
    scrub_parser.add_argument(
        "--report-format",
        choices=SCRUB_FORMATS,
        default=None,
        help="report format (default: inferred from --report extension, else text)",
    )
    scrub_parser.set_defaults(func=_cmd_scrub)

    rules_parser = subparsers.add_parser("rules", help="list the built-in detection rules")
    rules_parser.add_argument("--format", choices=RULES_FORMATS, default="text", help="output format (default: text)")
    rules_parser.set_defaults(func=_cmd_rules)

    version_parser = subparsers.add_parser("version", help="print the version and exit")
    version_parser.set_defaults(func=_cmd_version)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (ScrubError, CliError, ValueError) as exc:
        print(f"{TOOL_NAME}: error: {exc}", file=sys.stderr)
        return EXIT_ERROR
