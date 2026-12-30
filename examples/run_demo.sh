#!/usr/bin/env bash
# Regenerate the committed examples/ outputs (scan reports, scrubbed files, scrub reports, rules)
# from the sample files and a fixed demo salt. Inputs, salt and paths are fixed, so every output
# is byte-for-byte reproducible. Used by CI: after running, `git diff --exit-code -- examples/`
# must be clean.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT_DIR="${CSV_PII_SCRUB_DEMO_OUT:-$ROOT/examples}"
mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"
PY="${PYTHON:-python3}"

if [ -n "${CSV_PII_SCRUB_BIN:-}" ]; then
  BIN="$CSV_PII_SCRUB_BIN"
elif [ -x "$ROOT/target/release/csv-pii-scrub" ]; then
  BIN="$ROOT/target/release/csv-pii-scrub"
elif [ -x "$ROOT/target/x86_64-unknown-linux-musl/release/csv-pii-scrub" ]; then
  BIN="$ROOT/target/x86_64-unknown-linux-musl/release/csv-pii-scrub"
elif command -v cargo >/dev/null 2>&1; then
  cargo build --release --quiet --manifest-path "$ROOT/Cargo.toml"
  BIN="$ROOT/target/release/csv-pii-scrub"
else
  echo "::error::no csv-pii-scrub binary found — set CSV_PII_SCRUB_BIN or run 'cargo build --release'" >&2
  exit 1
fi

run() { $BIN "$@"; }

expect_exit() {
  local expected="$1"
  shift
  local status=0
  run "$@" >/dev/null 2>&1 || status=$?
  if [ "$status" -ne "$expected" ]; then
    echo "::error::expected exit $expected from '$*' but got $status" >&2
    exit 1
  fi
}

# Work inside a scratch directory whose relative layout is exactly "examples/<sample>", so the
# reports always show the same relative paths no matter where this repository is checked out.
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/examples"
cp "$ROOT/examples/sample_users.csv" "$ROOT/examples/sample_events.jsonl" "$WORK/examples/"
cd "$WORK"

# 1) scan reports (masked previews only — raw values never appear)
run scan examples/sample_users.csv examples/sample_events.jsonl --format text --output examples/scan.txt
run scan examples/sample_users.csv examples/sample_events.jsonl --format markdown --output examples/scan.md
run scan examples/sample_users.csv examples/sample_events.jsonl --format json --output examples/scan.json

# 2) scrub: mask mode for the CSV, deterministic HMAC hashing for the JSONL
run scrub examples/sample_users.csv -o examples/scrubbed_users.csv --mode mask --report examples/scrub_report_users.txt
run scrub examples/sample_events.jsonl -o examples/scrubbed_events.jsonl --mode hash --salt demo-salt --report examples/scrub_report_events.txt

# 3) rule catalog
run rules > examples/rules.txt

# 4) CI gate + round-trip checks
expect_exit 1 scan examples/sample_users.csv --fail-on-findings
printf 'id,name\n1,Alice\n' > clean.csv
expect_exit 0 scan clean.csv --fail-on-findings
expect_exit 0 scan examples/scrubbed_users.csv examples/scrubbed_events.jsonl --fail-on-findings

# redact mode replaces every detection with [REDACTED:<rule>]
run scrub examples/sample_users.csv -o redacted.csv --mode redact >/dev/null
grep -q '\[REDACTED:email\]' redacted.csv

# no raw sample value may survive in any generated report or scrubbed file
for raw in 'minsu.kim@example.com' '010-1234-5678' '900101-1234567' '4532-0151-1283-0366' '203.0.113.42'; do
  if grep -Fq -- "$raw" examples/scan.txt examples/scan.md examples/scan.json \
      examples/scrub_report_users.txt examples/scrub_report_events.txt \
      examples/scrubbed_users.csv examples/scrubbed_events.jsonl examples/rules.txt; then
    echo "::error::raw value leaked into an example output: $raw" >&2
    exit 1
  fi
done

# 5) error paths -> exit 2
printf 'not a data file\n' > notes.txt
expect_exit 2 scan missing.csv
expect_exit 2 scan notes.txt
expect_exit 2 scan examples/sample_users.csv --format yaml
expect_exit 2 scrub examples/sample_users.csv
expect_exit 0 version

for name in scan.txt scan.md scan.json scrub_report_users.txt scrub_report_events.txt \
            scrubbed_users.csv scrubbed_events.jsonl rules.txt; do
  cp "examples/$name" "$OUT_DIR/$name"
done

echo "examples regenerated: scan.txt scan.md scan.json scrubbed_users.csv scrubbed_events.jsonl scrub_report_users.txt scrub_report_events.txt rules.txt"
