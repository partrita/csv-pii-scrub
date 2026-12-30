# csv-pii-scrub

[![CI](https://github.com/partrita/csv-pii-scrub/actions/workflows/ci.yml/badge.svg)](https://github.com/partrita/csv-pii-scrub/actions/workflows/ci.yml)
[![GitHub release](https://img.shields.io/github/v/release/partrita/csv-pii-scrub?color=blue)](https://github.com/partrita/csv-pii-scrub/releases)
[![Rust 1.80+](https://img.shields.io/badge/rust-1.80%2B-orange.svg?logo=rust&logoColor=white)](Cargo.toml)
[![pure Rust](https://img.shields.io/badge/pure%20Rust-single%20binary-brightgreen.svg)](Cargo.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-yellow.svg)](LICENSE)

**You are about to share a CSV of customers, and somewhere in the notes column is a 주민등록번호.**

`csv-pii-scrub` **v0.2.0 — a pure Rust rewrite (single static binary)** — scans CSV / TSV / JSONL files **offline** for emails, Korean phone numbers (mobile 010/011/016–019 and landline/area codes 02, 031–064, 070, plus `+82` forms), Korean resident registration numbers (RRN), payment card numbers (**Luhn checksum verified**), IPv4 addresses and API keys — then writes a scrubbed copy in `mask`, deterministic `hash` (HMAC-SHA256 with `--salt`) or `redact` mode. Reports contain **only masked previews**: raw matched values never enter a report.

<sub>v0.2.0 is a pure Rust rewrite of the v0.1.0 Python CLI (the Python baseline is preserved at git tag `v0.1.0`).
The only dependency is the pure-Rust `regex` crate — no C compiler, no Python runtime, no libc (the release asset is a
~2.0 MB statically linked x86_64 Linux musl binary). Files are processed row by row; nothing is uploaded anywhere.</sub>

## What it detects

| Rule | Severity | Masked preview | Validation (to keep false positives down) |
|---|---|---|---|
| `email` | medium | `j***@e***.com` | `local@domain.tld`, `+tag` locals, subdomains; TLD ≥ 2 letters |
| `phone` | medium | `***-****-5678` | Korean mobile `010/011/016–019` and landline/area codes `02`, `031–064`, `070`; `-`, `.`, space or no separator; `+82` international forms |
| `kr_rrn` | high | `******-*******` | `YYMMDD` + hyphen/space + 7 digits; **real calendar date** (month 01–12, day valid for that month incl. leap years); first of the 7 digits `1–8` |
| `card` | high | `****-****-****-0366` | 13–19 digits (contiguous, `4-4-4-4` or `4-6-5` Amex grouping); first digit 2–9; not all identical; **Luhn checksum must pass** |
| `ipv4` | low | `203.0.***.***` | each octet 0–255 (`256.1.1.1` and `192.168.01.1` are not flagged) |
| `api_key` | high | `AKI***MPLE` | AWS access key id, GitHub token (`ghp_…`, `github_pat_…`), OpenAI/Anthropic `sk-…`, Slack `xox?-…`, Google `AIza…`, Stripe `sk_live_…`, or a 16+ char value assigned to `api_key` / `secret` / `token` / `password` (`api_key=…`, `"password": "…"`) |

Row 4 of `examples/sample_users.csv` is a deliberate near-miss row — a Luhn-invalid card, an RRN with month 33, a `256.1.1.1` and a `1234-5678` — and it produces **zero findings**.

## Install

**Prebuilt static binary (Linux x86_64, musl — no libc, no Python):** download the
`csv-pii-scrub-x86_64-unknown-linux-musl` asset from the
[v0.2.0 release](https://github.com/partrita/csv-pii-scrub/releases/tag/v0.2.0), `chmod +x` it and run it:

```bash
curl -LO https://github.com/partrita/csv-pii-scrub/releases/download/v0.2.0/csv-pii-scrub-x86_64-unknown-linux-musl
chmod +x csv-pii-scrub-x86_64-unknown-linux-musl
mv csv-pii-scrub-x86_64-unknown-linux-musl ~/.local/bin/csv-pii-scrub
csv-pii-scrub scan data/users.csv
```

**From source** (Rust 1.80+):

```bash
git clone https://github.com/partrita/csv-pii-scrub && cd csv-pii-scrub
cargo build --release            # target/release/csv-pii-scrub
# or a fully static musl build:
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
```

## Quick start

```bash
csv-pii-scrub scan <file...> [--format text|json|markdown] [--fail-on-findings] [--output FILE]
csv-pii-scrub scrub <file> -o <out> [--mode mask|hash|redact] [--salt STR] [--report FILE] [--report-format text|json|markdown]
csv-pii-scrub rules [--format text|json]
csv-pii-scrub version
```

```bash
# 1) Look before you share (report contains masked previews only)
csv-pii-scrub scan data/users.csv data/events.jsonl

# 2) Write a scrubbed copy + report
csv-pii-scrub scrub data/users.csv -o public/users.csv --mode mask --report pii-report.md

# 3) Pseudonymized copy for analytics: same value -> same token with the same salt
csv-pii-scrub scrub data/events.jsonl -o public/events.jsonl --mode hash --salt "$PII_SALT" --report pii-report.json

# 4) CI gate: exit 1 if anything is still detected
csv-pii-scrub scan public/users.csv --fail-on-findings
```

Input formats: `.csv` (comma), `.tsv` (tab), `.jsonl` / `.ndjson` (one JSON value per line).

### Scrub modes

| Mode | Example output for `minsu.kim@example.com` / `010-1234-5678` | Notes |
|---|---|---|
| `mask` (default) | `m***@e***.com` / `***-****-5678` | Rule-specific mask keeps the value recognisable; digits masked except the last 4; domain labels except the TLD masked; RRN fully masked |
| `hash` | `email_0f130c1c467ff321` / `phone_b130e80ec41a0225` | `"<rule>_<16 hex>"` = first 16 hex chars of `HMAC-SHA256(key=--salt, msg=raw value)`. Deterministic: same value + same salt → same token (so tables can still be joined / grouped). Different salt → different tokens |
| `redact` | `[REDACTED:email]` / `[REDACTED:phone]` | Replaces every detection with a fixed marker |

- **Always pass `--salt` with `--mode hash`.** Without it the key is empty and short values (phone numbers) are trivially brute-forced. The CLI prints a warning, and the salt itself is never written to any report (`Salt: provided (not shown)`).
- Reports show masked previews only. Even in `hash` mode the report preview is the masked form — the raw value and its hash token are never printed together.
- `scrub` writes its report to stdout by default; `--report FILE` writes it to a file instead (format inferred from the extension: `.json` → JSON, `.md`/`.markdown` → Markdown, anything else → text; override with `--report-format`).

### Exit codes

| Code | Meaning |
|---:|---|
| `0` | Success (no findings with `--fail-on-findings`, or the operation completed) |
| `1` | `--fail-on-findings` and at least one finding (the report is still printed/written before exiting) |
| `2` | Error: missing file, unsupported extension, malformed CSV/JSON, invalid UTF-8, unwritable `--output`/`--report`, bad option, output path equals input path |

### Formats, quoting and streaming

- **Streaming** — CSV rows and JSONL lines are processed one at a time; the whole file is never loaded into memory.
- **CSV quoting is preserved** by writing through the `csv` module: values that contain commas, quotes or newlines stay correctly quoted (quotes doubled), and tabs stay tabs for `.tsv`. The header row is copied untouched; the input's line ending (`\n` or `\r\n`) is kept; a UTF-8 BOM is accepted and stripped.
- **CSV locations** in findings are the header name (`email`) or `colN` for unnamed/extra columns; `LINE` is the physical line where the record ends (multi-line quoted fields count from their last line).
- **JSONL** — nested objects and arrays are walked recursively and only **string leaves** are scanned/scrubbed (location looks like `user.profile.phones[1]`, `details[0].text`, or `$` for a root string). Numbers, booleans, null and key names are untouched. A line with no findings is copied verbatim (original spacing kept); a changed line is re-serialised with `ensure_ascii=False`. A bare JSON value is not guessed at from its key name — only the string content is matched.
- **Overlaps** — at the same start position the longer match wins, then the higher-priority rule; each span is reported once. `api_key=AKIA…` is a single `api_key` finding whose replacement touches only the value, not the key name.

### In CI (GitHub Actions)

```yaml
- name: Install csv-pii-scrub (static musl binary)
  run: |
    curl -LO https://github.com/partrita/csv-pii-scrub/releases/download/v0.2.0/csv-pii-scrub-x86_64-unknown-linux-musl
    chmod +x csv-pii-scrub-x86_64-unknown-linux-musl
    mkdir -p ~/.local/bin && mv csv-pii-scrub-x86_64-unknown-linux-musl ~/.local/bin/csv-pii-scrub

- name: Gate on PII in incoming data
  run: |
    csv-pii-scrub scan data/users.csv \
      --format markdown --output pii-scan.md --fail-on-findings

- name: Publish the scrubbed dataset
  if: always()
  run: |
    csv-pii-scrub scrub data/users.csv \
      -o public/users.csv --mode hash --salt "${{ secrets.PII_SALT }}" --report pii-report.md
    csv-pii-scrub scan public/users.csv --fail-on-findings
    cat pii-scan.md pii-report.md >> "$GITHUB_STEP_SUMMARY"
```

The first step fails (exit 1) when PII is found; the second writes a pseudonymized copy and re-scans it — the `--fail-on-findings` round-trip must stay at 0 findings while the exit-0 `scan` before it is free to find anything.

### Enabling the bundled CI workflow

GitHub Actions workflows cannot be pushed with the Pickle GitHub App token (no `workflows` permission), so the workflow lives at [`ci/ci.yml`](ci/ci.yml). To enable it, either:

1. **GitHub web UI** — *Add file → Create new file*, path `.github/workflows/ci.yml`, paste the contents of `ci/ci.yml`, commit on `main`; or
2. **A token with `workflow` scope**:

```bash
mkdir -p .github/workflows
cp ci/ci.yml .github/workflows/ci.yml
git add .github/workflows/ci.yml
git commit -m "ci: enable GitHub Actions workflow"
git push
```

## Example output (from the bundled demo)

`examples/run_demo.sh` runs the CLI on the two bundled samples — `examples/sample_users.csv` (8 users: valid PII, a near-miss row, PII inside free-text notes, API keys, a fully clean row, and a quoted `Choi, Daeun` / escaped-quotes row) and `examples/sample_events.jsonl` (6 nested JSON events) — and regenerates every committed output byte-for-byte. CI verifies `git diff --exit-code -- examples/`.

```bash
bash examples/run_demo.sh
```

`csv-pii-scrub scan examples/sample_users.csv examples/sample_events.jsonl` (`examples/scan.txt`):

```text
csv-pii-scrub 0.2.0 — PII scan report

Files scanned : 2
Records       : 14
Values scanned: 102
Findings      : 51

Per file
  FILE                          KIND   RECORDS  VALUES  FINDINGS
  examples/sample_users.csv     csv          8      64        31
  examples/sample_events.jsonl  jsonl        6      38        20

Findings by rule
  RULE     SEVERITY  FINDINGS
  email    medium          11
  phone    medium          11
  kr_rrn   high             6
  card     high             5
  ipv4     low             10
  api_key  high             8

Findings (previews are masked — raw values are never printed)
  FILE                          LINE  LOCATION                  RULE     PREVIEW
  examples/sample_users.csv        2  email                     email    m***@e***.com
  examples/sample_users.csv        2  phone                     phone    ***-****-5678
  examples/sample_users.csv        2  resident_id               kr_rrn   ******-*******
  examples/sample_users.csv        2  card                      card     ****-****-****-0366
  examples/sample_users.csv        2  last_ip                   ipv4     203.0.***.***
  examples/sample_users.csv        3  email                     email    j***@e***.org
  examples/sample_users.csv        3  phone                     phone    +** **-****-5432
  examples/sample_users.csv        3  resident_id               kr_rrn   ******-*******
  examples/sample_users.csv        3  card                      card     **** **** **** 1111
  examples/sample_users.csv        3  last_ip                   ipv4     198.51.***.***
  examples/sample_users.csv        4  email                     email    h***@m***.e***.c***.kr
  examples/sample_users.csv        4  phone                     phone    **-***-0199
  examples/sample_users.csv        4  resident_id               kr_rrn   ******-*******
  examples/sample_users.csv        4  card                      card     ****-******-*0005
  examples/sample_users.csv        4  last_ip                   ipv4     10.20.***.***
  examples/sample_users.csv        6  email                     email    j***@e***.net
  examples/sample_users.csv        6  phone                     phone    ***-***-4567
  examples/sample_users.csv        6  last_ip                   ipv4     192.0.***.***
  examples/sample_users.csv        6  notes                     phone    ***-****-5678
  examples/sample_users.csv        6  notes                     email    j***@e***.net
  examples/sample_users.csv        7  email                     email    k***@e***.com
  examples/sample_users.csv        7  phone                     phone    *** **** 3333
  examples/sample_users.csv        7  resident_id               kr_rrn   ******-*******
  examples/sample_users.csv        7  last_ip                   ipv4     203.0.***.***
  examples/sample_users.csv        7  notes                     api_key  sk-***abcd
  examples/sample_users.csv        7  notes                     api_key  AKI***MPLE
  examples/sample_users.csv        9  email                     email    d***@e***.com
  examples/sample_users.csv        9  phone                     phone    ***-****-6666
  examples/sample_users.csv        9  resident_id               kr_rrn   ******-*******
  examples/sample_users.csv        9  card                      card     ************4444
  examples/sample_users.csv        9  last_ip                   ipv4     192.0.***.***
  examples/sample_events.jsonl     1  user.email                email    m***@e***.com
  examples/sample_events.jsonl     1  user.phone                phone    ***-****-5678
  examples/sample_events.jsonl     1  ip                        ipv4     203.0.***.***
  examples/sample_events.jsonl     2  user.email                email    j***@e***.org
  examples/sample_events.jsonl     2  meta.api_key              api_key  sk-***abcd
  examples/sample_events.jsonl     2  note                      phone    **-***-0199
  examples/sample_events.jsonl     2  ip                        ipv4     198.51.***.***
  examples/sample_events.jsonl     3  user.email                email    h***@m***.e***.c***.kr
  examples/sample_events.jsonl     3  user.profile.resident_id  kr_rrn   ******-*******
  examples/sample_events.jsonl     3  user.profile.card         card     ****-****-****-0366
  examples/sample_events.jsonl     3  user.profile.phones[0]    phone    ***-****-5432
  examples/sample_events.jsonl     3  user.profile.phones[1]    phone    ***-***-4567
  examples/sample_events.jsonl     3  ip                        ipv4     10.20.***.***
  examples/sample_events.jsonl     4  actor.ip                  ipv4     192.0.***.***
  examples/sample_events.jsonl     4  details[0].text           api_key  AKI***MPLE
  examples/sample_events.jsonl     4  details[0].text           api_key  ghp***wxyz
  examples/sample_events.jsonl     4  details[0].text           api_key  xox***UvWx
  examples/sample_events.jsonl     5  user.email                email    c***@e***.com
  examples/sample_events.jsonl     5  meta.google_api_key       api_key  AIz***stuv
  examples/sample_events.jsonl     5  meta.billing_key          api_key  sk_***7890
```

`csv-pii-scrub scrub examples/sample_users.csv -o examples/scrubbed_users.csv --mode mask --report examples/scrub_report_users.txt` (`examples/scrub_report_users.txt`):

```text
csv-pii-scrub 0.2.0 — scrub report

Input        : examples/sample_users.csv (csv, 8 records, 64 values)
Output       : examples/scrubbed_users.csv
Mode         : mask
Salt         : n/a
Findings     : 31 replaced

Findings by rule
  RULE     SEVERITY  FINDINGS
  email    medium           7
  phone    medium           7
  kr_rrn   high             5
  card     high             4
  ipv4     low              6
  api_key  high             2

Findings (previews are masked — raw values are never printed)
  LINE  LOCATION     RULE     PREVIEW
     2  email        email    m***@e***.com
     2  phone        phone    ***-****-5678
     2  resident_id  kr_rrn   ******-*******
     2  card         card     ****-****-****-0366
     2  last_ip      ipv4     203.0.***.***
     3  email        email    j***@e***.org
     3  phone        phone    +** **-****-5432
     3  resident_id  kr_rrn   ******-*******
     3  card         card     **** **** **** 1111
     3  last_ip      ipv4     198.51.***.***
     4  email        email    h***@m***.e***.c***.kr
     4  phone        phone    **-***-0199
     4  resident_id  kr_rrn   ******-*******
     4  card         card     ****-******-*0005
     4  last_ip      ipv4     10.20.***.***
     6  email        email    j***@e***.net
     6  phone        phone    ***-***-4567
     6  last_ip      ipv4     192.0.***.***
     6  notes        phone    ***-****-5678
     6  notes        email    j***@e***.net
     7  email        email    k***@e***.com
     7  phone        phone    *** **** 3333
     7  resident_id  kr_rrn   ******-*******
     7  last_ip      ipv4     203.0.***.***
     7  notes        api_key  sk-***abcd
     7  notes        api_key  AKI***MPLE
     9  email        email    d***@e***.com
     9  phone        phone    ***-****-6666
     9  resident_id  kr_rrn   ******-*******
     9  card         card     ************4444
     9  last_ip      ipv4     192.0.***.***
```

`examples/scrubbed_users.csv` — masked in place; row 5 (the near-miss row) is untouched, quoting is preserved, and PII inside the `notes` prose is masked:

```csv
user_id,name,email,phone,resident_id,card,last_ip,notes
1,Kim Minsu,m***@e***.com,***-****-5678,******-*******,****-****-****-0366,203.0.***.***,prefers email contact
2,Lee Jiyoon,j***@e***.org,+** **-****-5432,******-*******,**** **** **** 1111,198.51.***.***,renewal due 2027
3,Park Hyun,h***@m***.e***.c***.kr,**-***-0199,******-*******,****-******-*0005,10.20.***.***,Seoul office
4,Choi Daeun,n/a,1234-5678,991332-1234567,4111-1111-1111-1112,256.1.1.1,"legacy row: Luhn-invalid card, invalid RRN month and a non-IP on purpose"
5,Jung Hana,j***@e***.net,***-***-4567,,,192.0.***.***,Call ***-****-5678 or write j***@e***.net about the refund
6,Kang Seojun,k***@e***.com,*** **** 3333,******-*******,,203.0.***.***,rotate api_key=sk-***abcd and AKI***MPLE
7,Yoon Min,,,,,,"order ORD-20261230-0001 paid 1,250,000 KRW on 2026-12-30"
8,"Choi, Daeun",d***@e***.com,***-****-6666,******-*******,************4444,192.0.***.***,"note: ""legacy"" import, recheck"
```

`csv-pii-scrub scrub examples/sample_events.jsonl -o examples/scrubbed_events.jsonl --mode hash --salt demo-salt` (`examples/scrubbed_events.jsonl`) — nested strings replaced with deterministic tokens, clean `healthcheck` line copied verbatim:

```json
{"event": "login", "user": {"id": 1, "email": "email_0f130c1c467ff321", "phone": "phone_b130e80ec41a0225"}, "ip": "ipv4_0f80563154d8c1cc", "at": "2026-12-30T08:15:00Z"}
{"event": "api_call", "user": {"id": 2, "email": "email_ff646f13cc5a8f03"}, "meta": {"api_key": "api_key_2b7932a474948c00", "source": "batch-import"}, "note": "contact phone_886aa6f01b718699 for support", "ip": "ipv4_e6656d29dad9c7df", "at": "2026-12-30T08:20:00Z"}
{"event": "update", "user": {"id": 3, "email": "email_98dbcd436cf25c73", "profile": {"resident_id": "kr_rrn_53ad410da35b5335", "card": "card_7ac21fb9d5d1050c", "phones": ["phone_acc4d7a4a66abfdd", "phone_51b9cf109f428416"]}}, "ip": "ipv4_aa8d681ab6223f05", "at": "2026-12-30T08:30:00Z"}
{"event": "audit", "actor": {"id": 4, "email": null, "ip": "ipv4_26b39e77aecb334a"}, "details": [{"field": "notes", "text": "rotate api_key_f9e2cde15a651176, api_key_14c4f2432d915ccf and api_key_14eefbfa1245e2b0"}, {"field": "score", "value": 42}], "at": "2026-12-30T08:40:00Z"}
{"event": "job", "user": {"id": 5, "email": "email_403b11a2077d4ddc"}, "meta": {"google_api_key": "api_key_0e3df50e51305e73", "billing_key": "api_key_d50b11e73e218694"}, "tags": ["prod", "clean"], "at": "2026-12-30T08:50:00Z"}
{"event": "healthcheck", "status": "ok", "latency_ms": 12, "id": "ORD-20261230-0001", "note": "no sensitive values", "at": "2026-12-30T09:00:00Z"}
```

More committed outputs: `examples/scan.md` (GitHub Step Summary-ready Markdown), `examples/scan.json` (machine-readable: `files[]`, `totals`, `by_rule`, `findings[]` with previews only), `examples/scrub_report_events.txt`, `examples/rules.txt`.

## Rule catalog

```text
$ csv-pii-scrub rules
csv-pii-scrub 0.2.0 — built-in rules

[email] severity: medium — Email address
  Detects : Email addresses (local@domain.tld), including "+tag" locals and subdomains.
  Masked  : j***@e***.com

[phone] severity: medium — Korean phone number
  Detects : Korean phone numbers: mobile 010/011/016-019 and landline/area codes 02, 031-064, 070, with '-', '.', space or no separator, plus +82 international forms.
  Masked  : ***-****-5678

[kr_rrn] severity: high — Korean resident registration number
  Detects : Korean RRN: YYMMDD + hyphen/space + 7 digits. The date must be a real calendar date (month 01-12, day valid for that month) and the first of the 7 digits must be 1-8.
  Masked  : ******-*******

[card] severity: high — Payment card number
  Detects : Payment card numbers: 13-19 digits, written contiguous or grouped 4-4-4-4 / 4-6-5, first digit 2-9, not all identical digits, Luhn checksum valid.
  Masked  : ****-****-****-0366

[ipv4] severity: low — IPv4 address
  Detects : IPv4 addresses (four octets, 0-255 each).
  Masked  : 203.0.***.***

[api_key] severity: high — API key / secret
  Detects : API keys and secrets: AWS access key id, GitHub token, OpenAI/Anthropic sk- key, Slack token, Google API key, Stripe key, or a 16+ character value assigned to api_key/secret/token/password.
  Masked  : AKI***MPLE

Modes
  mask   - rule-specific mask (see 'Masked' above)
  hash   - "<rule>_<16 hex>": first 16 hex chars of HMAC-SHA256(key=--salt, msg=raw value)
  redact - "[REDACTED:<rule>]"

Reports never include raw matched values — only masked previews like the ones above.
```

`csv-pii-scrub rules --format json` returns the same catalog as JSON (`name`, `title`, `severity`, `masked_example`, `validator`, `description`).

## Benchmarks — Python v0.1.0 vs Rust v0.2.0

Warm median of 3 runs, byte-identical output verified on every run (stdout, generated files and exit
codes; only the embedded version string is normalised). Synthetic deterministic datasets (seed 20261230):
a 150,000-row CSV of 9.1 MB (30 % rows with PII, free-text notes with phones/emails/API keys) and a
90,000-line nested events JSONL of 20.5 MB. Scripts and raw results live in `work/rust-migration/benchmarks/`
of the workspace that built this release.

| Workload | Python v0.1.0 | Rust v0.2.0 | Speed-up |
|---|---:|---:|---:|
| `scan` 150k-row CSV, text (8.3 MB output) | 3.145 s | 0.516 s | **6.1×** |
| `scan` 150k-row CSV, JSON (23.6 MB output) | 3.394 s | 0.546 s | **6.2×** |
| `scan` 150k-row CSV, Markdown (9.1 MB output) | 2.977 s | 0.489 s | **6.1×** |
| `scan` 90k-line JSONL, JSON (10.0 MB output) | 2.507 s | 0.453 s | **5.5×** |
| `scan` both files + `--fail-on-findings`, JSON (33.7 MB output) | 5.825 s | 1.031 s | **5.7×** |
| `scrub` 150k-row CSV `--mode mask` | 3.425 s | 0.577 s | **5.9×** |
| `scrub` 90k-line JSONL `--mode hash --salt` + JSON report | 2.854 s | 0.751 s | **3.8×** |
| `scrub` 150k-row CSV `--mode redact` | 3.364 s | 0.565 s | **6.0×** |

## Design notes & limitations

- **Reports cannot leak raw PII by construction**: detection produces an internal `Detected` object whose raw value is excluded from its `Debug` output; report renderers only ever receive `Finding` objects that carry a pre-masked `preview`.
- **Rust rewrite notes (v0.2.0)**: built-in detection patterns are compiled with the pure-Rust `regex` crate; Python's lookbehind/lookahead boundaries are reproduced as explicit neighbour-character checks, so the same spans are accepted and rejected. Masking, HMAC-SHA256, CSV quoting and Python-style JSON serialisation (insertion order, float `repr`, arbitrary-size integers) are implemented in-crate and covered by the Python-vs-Rust parity harness (82/82 cases byte-identical).
- **Precision over recall where it is cheap**: Luhn validation for cards, calendar-date + gender-digit validation for RRN, octet range checks for IPv4, word boundaries for phone numbers and emails, and a letter/mixed-content check for generic `password=…` values.
- **Heuristic by nature**: API-key and generic secret detection is pattern-based, not a compliance scanner; custom or obfuscated formats may be missed. It focuses on Korean phone/RRN formats (plus international `+82` phones); other national ID formats are not covered. IPv6, JSON numbers, CSV/JSON key names and binary files are not scanned. `mask` is not a mathematical anonymisation — use `hash` with a secret salt (or `redact`) when the output leaves your trust boundary.
- **CSV re-serialisation** uses minimal quoting (values that need quotes get them); the *set* of quoted cells is not copied verbatim from the input. JSONL blank lines are dropped.
- **Output path must differ from input** (`scrub in.csv -o in.csv` is refused) to protect the original file.

## Development

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test                       # 118 tests
cargo build --release            # target/release/csv-pii-scrub
bash examples/run_demo.sh        # regenerate examples/ (then `git diff --exit-code -- examples/`)
```

Layout:

```text
src/
  main.rs       binary entry point (exit code from cli::run)
  cli.rs        argparse-compatible CLI (scan / scrub / rules / version), exit codes 0/1/2
  rules.rs      the 6 built-in rules, regexes, Luhn / RRN / generic-secret validators
  detect.rs     overlap resolution (earliest start, longest, priority) + text scrubbing
  mask.rs       rule-specific masks, redact marker, HMAC-SHA256 pseudonyms
  sha256.rs     SHA-256 + HMAC-SHA256 (RFC 4231 vectors)
  csv.rs        streaming CSV reader/writer (Python csv QUOTE_MINIMAL / CRLF / BOM semantics)
  json.rs       Python-compatible JSON parser/serializer (no serde)
  files.rs      CSV / TSV / JSONL scanning and scrubbing
  report.rs     text / Markdown / JSON renderers and the rule catalog
tests/          Rust integration tests: cli.rs, files.rs, report.rs, examples.rs
examples/       sample files, run_demo.sh, committed outputs
```

## License

MIT © 2026 Taeyoon Kim — see [LICENSE](LICENSE).
