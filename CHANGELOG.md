# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres to [Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-12-30

### Added

- `csv-pii-scrub scan <file...> [--format text|json|markdown] [--fail-on-findings] [--output FILE]`
  — streams `.csv`, `.tsv`, `.jsonl` and `.ndjson` files, detects PII-like values and reports them with
  file, line, location (CSV column name or JSON path), rule, severity and a **masked preview only**.
  `--fail-on-findings` turns any finding into exit code `1` (CI gate) while still emitting the report.
- `csv-pii-scrub scrub <file> -o <out> [--mode mask|hash|redact] [--salt STR] [--report FILE] [--report-format text|json|markdown]`
  — writes a scrubbed copy. `mask`: rule-specific mask; `hash`: `"<rule>_<16 hex>"` = first 16 hex chars
  of `HMAC-SHA256(key=--salt, msg=raw value)` (deterministic per salt; warning when no salt is given);
  `redact`: `[REDACTED:<rule>]`. Writes a scrub report to stdout, or to `--report FILE` with the format
  inferred from the extension (`.json` / `.md` / text) and overridable with `--report-format`.
  Refuses an output path equal to the input path.
- `csv-pii-scrub rules [--format text|json]` — lists the built-in rules with severity, masked example,
  validator and description.
- `csv-pii-scrub version`, `--version`, `python -m csv_pii_scrub`.
- Rules: `email` (medium), `phone` (medium — Korean mobile 010/011/016-019, landline/area codes 02,
  031-064, 070, `-`/`.`/space/no separator and `+82` international forms), `kr_rrn` (high — `YYMMDD` +
  hyphen/space + 7 digits with real calendar-date validation incl. leap years and gender digit 1-8),
  `card` (high — 13-19 digits contiguous or `4-4-4-4` / `4-6-5` grouped, first digit 2-9, not all
  identical, **Luhn checksum** valid), `ipv4` (low), `api_key` (high — AWS access key id, GitHub
  `ghp_` / `github_pat_`, OpenAI/Anthropic `sk-`, Slack `xox?-`, Google `AIza`, Stripe `sk_live_`, and
  generic 16+ char values assigned to `api_key`/`apikey`/`secret`/`token`/`password`/`passwd`/
  `access_key`/`auth_token` in both `key=value` and JSON `"key": "value"` forms; only the value is
  replaced, the key name stays).
- Detection engine: every pattern exposes a `value` named group; validators filter lookalikes before
  matching; overlapping candidates resolve deterministically (earliest start, then longest match, then
  higher-priority rule), so each span is reported once (`api_key=AKIA…` → one `api_key` finding).
  `Detected.value` is excluded from `repr`; report renderers receive only masked `Finding` objects so
  raw PII cannot reach a report.
- Masking: emails `m***@e***.com` (all domain labels except the TLD masked), phones/cards keep only the
  last 4 digits and their separators (`***-****-5678`, `****-****-****-0366`), RRN fully masked with
  separators kept, IPv4 keeps the first two octets (`203.0.***.***`), API keys show 3 leading + 4
  trailing characters (`AKI***MPLE`).
- CSV/TSV processing: streaming row by row via the `csv` module; UTF-8 BOM stripped, UTF-8 output;
  original line ending (`\n` / `\r\n`) preserved; header copied untouched; quoting preserved
  (`csv.QUOTE_MINIMAL`, embedded quotes doubled, commas/newlines/tabs handled); blank lines skipped;
  unnamed/extra columns reported as `colN`; physical line numbers via `reader.line_num`; cell size limit
  raised to 10 MiB; invalid UTF-8 and malformed CSV become clear exit-2 errors.
- JSONL processing: one JSON value per line parsed; nested objects/arrays walked recursively and only
  string leaves scanned/scrubbed with paths like `user.profile.phones[1]`, `details[0].text`, `$`;
  numbers, booleans, null and key names untouched; clean lines copied verbatim (original spacing),
  changed lines re-serialised with `ensure_ascii=False`; blank lines dropped; invalid JSON reported with
  line and column; CRLF preserved.
- Reports: text (summary + per-file table + by-rule table + findings table), Markdown (GitHub Step
  Summary-ready tables, pipe-escaped code spans), JSON (`tool`, `version`, `files[]`, `totals`,
  `by_rule` in rule-catalog order, `findings[]`; scrub JSON adds `input`, `output`, `kind`, `mode`,
  `salt_provided`, `findings_replaced` and never the salt value).
- Exit codes: `0` ok, `1` `--fail-on-findings` with findings, `2` error (missing file, directory,
  unsupported extension, malformed CSV/JSON, invalid UTF-8, unwritable output/report, same input and
  output path, invalid option).
- Demo assets under `examples/`: `sample_users.csv` (8 users: valid PII, a near-miss row with a
  Luhn-invalid card / month-33 RRN / `256.1.1.1` / `1234-5678`, PII inside free-text notes, API keys in
  notes, a clean row, and a quoted `Choi, Daeun` + escaped-quotes row), `sample_events.jsonl` (6 nested
  events with API keys in several formats and one clean record), `run_demo.sh` and the deterministic
  committed outputs `scan.txt`, `scan.md`, `scan.json`, `scrubbed_users.csv`, `scrubbed_events.jsonl`,
  `scrub_report_users.txt`, `scrub_report_events.txt`, `rules.txt`. The demo also verifies
  `--fail-on-findings` (exit 1), a clean file (exit 0), a clean round-trip re-scan of the scrubbed
  outputs, `redact` mode, that no raw sample value survives in any generated file, and error exit codes.
- Test suite (`pytest`, 247 tests) covering every rule and validator (Luhn, RRN dates/leap years,
  phone/email/card/IPv4/API-key positives and lookalike negatives), overlap resolution, masking and
  HMAC vectors, text scrubbing, CSV/TSV/JSONL scanning and scrubbing (quoting, CRLF, BOM, nested paths,
  multiline fields, invalid input), all report renderers, CLI exit codes and error paths, 2000-row
  streaming, and byte-for-byte reproduction of the committed demo outputs plus no-raw-PII assertions.
- CI workflow template in `ci/ci.yml` (Python 3.10-3.13, ruff, pytest, demo diff, CLI exit-code smoke
  test, build). Keep it out of `.github/workflows/` until a token with `workflows` scope can upload it.

[0.1.0]: https://github.com/partrita/csv-pii-scrub/releases/tag/v0.1.0
