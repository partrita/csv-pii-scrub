//! Render scan / scrub reports and the rule catalog as text, JSON or Markdown.
//!
//! Every renderer takes already-masked [`Finding`] objects; raw PII values never enter this
//! module, so no report can leak them.

use crate::files::{FileScan, Finding, ScanReport, ScrubResult};
use crate::json::{dump_pretty, JsonValue};
use crate::rules::{rule_by_name, rules};

pub const TOOL_NAME: &str = "csv-pii-scrub";
pub const SCAN_FORMATS: [&str; 3] = ["text", "json", "markdown"];
pub const SCRUB_FORMATS: [&str; 3] = ["text", "json", "markdown"];
pub const RULES_FORMATS: [&str; 2] = ["text", "json"];

fn obj(pairs: Vec<(&str, JsonValue)>) -> JsonValue {
    JsonValue::Object(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

fn jstr(text: &str) -> JsonValue {
    JsonValue::Str(text.to_string())
}

fn jint(n: usize) -> JsonValue {
    JsonValue::Int(n as i64)
}

/// Python `len(str)` — number of Unicode code points.
fn char_len(text: &str) -> usize {
    text.chars().count()
}

fn pad_right(text: &str, width: usize) -> String {
    let len = char_len(text);
    if len >= width {
        text.to_string()
    } else {
        format!("{}{}", text, " ".repeat(width - len))
    }
}

fn pad_left(text: &str, width: usize) -> String {
    let len = char_len(text);
    if len >= width {
        text.to_string()
    } else {
        format!("{}{}", " ".repeat(width - len), text)
    }
}

fn table(headers: &[&str], rows: &[Vec<String>], right: &[usize]) -> Vec<String> {
    let mut widths: Vec<usize> = headers.iter().map(|h| char_len(h)).collect();
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            widths[i] = widths[i].max(char_len(cell));
        }
    }
    let fmt_row = |cells: &[String]| -> String {
        let mut parts: Vec<String> = Vec::with_capacity(cells.len());
        for (i, cell) in cells.iter().enumerate() {
            let padded = if right.contains(&i) {
                pad_left(cell, widths[i])
            } else {
                pad_right(cell, widths[i])
            };
            parts.push(padded);
        }
        format!("  {}", parts.join("  ").trim_end())
    };
    let header_cells: Vec<String> = headers.iter().map(|h| h.to_string()).collect();
    let mut lines = vec![fmt_row(&header_cells)];
    for row in rows {
        lines.push(fmt_row(row));
    }
    lines
}

fn md_escape(text: &str) -> String {
    text.replace('|', "\\|")
}

fn md_code(text: &str) -> String {
    format!("`{}`", md_escape(text))
}

fn rule_rows(counts: &[(String, usize)]) -> Vec<Vec<String>> {
    counts
        .iter()
        .map(|(name, count)| {
            let severity = rule_by_name(name).map(|r| r.severity).unwrap_or("?");
            vec![name.clone(), severity.to_string(), count.to_string()]
        })
        .collect()
}

fn finding_dict(finding: &Finding) -> JsonValue {
    obj(vec![
        ("file", jstr(&finding.file)),
        ("line", jint(finding.line)),
        ("location", jstr(&finding.location)),
        ("rule", jstr(&finding.rule)),
        ("severity", jstr(&finding.severity)),
        ("preview", jstr(&finding.preview)),
    ])
}

// --------------------------------------------------------------------------- scan

pub fn scan_to_dict(report: &ScanReport, version: &str) -> JsonValue {
    let files: Vec<JsonValue> = report
        .files
        .iter()
        .map(|f: &FileScan| {
            obj(vec![
                ("path", jstr(&f.path)),
                ("kind", jstr(&f.kind)),
                ("records", jint(f.records)),
                ("values_scanned", jint(f.values_scanned)),
                ("findings", jint(f.findings.len())),
            ])
        })
        .collect();
    let by_rule: Vec<(String, JsonValue)> = report
        .by_rule()
        .into_iter()
        .map(|(name, count)| (name, jint(count)))
        .collect();
    obj(vec![
        ("tool", jstr(TOOL_NAME)),
        ("version", jstr(version)),
        ("files", JsonValue::Array(files)),
        (
            "totals",
            obj(vec![
                ("files", jint(report.files.len())),
                ("records", jint(report.total_records())),
                ("values_scanned", jint(report.total_values())),
                ("findings", jint(report.total_findings())),
            ]),
        ),
        ("by_rule", JsonValue::Object(by_rule)),
        (
            "findings",
            JsonValue::Array(
                report
                    .all_findings()
                    .into_iter()
                    .map(finding_dict)
                    .collect(),
            ),
        ),
    ])
}

pub fn render_scan_text(report: &ScanReport, version: &str) -> String {
    let mut lines: Vec<String> = vec![
        format!("{} {} — PII scan report", TOOL_NAME, version),
        String::new(),
        format!("Files scanned : {}", report.files.len()),
        format!("Records       : {}", report.total_records()),
        format!("Values scanned: {}", report.total_values()),
        format!("Findings      : {}", report.total_findings()),
        String::new(),
        "Per file".to_string(),
    ];
    let file_rows: Vec<Vec<String>> = report
        .files
        .iter()
        .map(|f| {
            vec![
                f.path.clone(),
                f.kind.clone(),
                f.records.to_string(),
                f.values_scanned.to_string(),
                f.findings.len().to_string(),
            ]
        })
        .collect();
    lines.extend(table(
        &["FILE", "KIND", "RECORDS", "VALUES", "FINDINGS"],
        &file_rows,
        &[2, 3, 4],
    ));
    lines.push(String::new());

    if report.total_findings() == 0 {
        lines.push("No PII-like values detected.".to_string());
        lines.push(String::new());
        return lines.join("\n");
    }

    lines.push("Findings by rule".to_string());
    lines.extend(table(
        &["RULE", "SEVERITY", "FINDINGS"],
        &rule_rows(&report.by_rule()),
        &[2],
    ));
    lines.push(String::new());
    lines.push("Findings (previews are masked — raw values are never printed)".to_string());
    let finding_rows: Vec<Vec<String>> = report
        .all_findings()
        .into_iter()
        .map(|f| {
            vec![
                f.file.clone(),
                f.line.to_string(),
                f.location.clone(),
                f.rule.clone(),
                f.preview.clone(),
            ]
        })
        .collect();
    lines.extend(table(
        &["FILE", "LINE", "LOCATION", "RULE", "PREVIEW"],
        &finding_rows,
        &[1],
    ));
    lines.push(String::new());
    lines.join("\n")
}

pub fn render_scan_markdown(report: &ScanReport, version: &str) -> String {
    let mut lines: Vec<String> = vec![
        "# csv-pii-scrub scan report".to_string(),
        String::new(),
        format!(
            "`{}` {} — **{} findings** across **{} files** ({} records, {} values scanned)",
            TOOL_NAME,
            version,
            report.total_findings(),
            report.files.len(),
            report.total_records(),
            report.total_values()
        ),
        String::new(),
        "## Per file".to_string(),
        String::new(),
        "| File | Kind | Records | Values | Findings |".to_string(),
        "|---|---|---:|---:|---:|".to_string(),
    ];
    for f in &report.files {
        lines.push(format!(
            "| {} | {} | {} | {} | {} |",
            md_code(&f.path),
            f.kind,
            f.records,
            f.values_scanned,
            f.findings.len()
        ));
    }
    lines.push(String::new());

    if report.total_findings() == 0 {
        lines.push("No PII-like values detected.".to_string());
        lines.push(String::new());
        return lines.join("\n");
    }

    lines.extend([
        "## Findings by rule".to_string(),
        String::new(),
        "| Rule | Severity | Findings |".to_string(),
        "|---|---|---:|".to_string(),
    ]);
    for (name, count) in report.by_rule() {
        let severity = rule_by_name(&name).map(|r| r.severity).unwrap_or("?");
        lines.push(format!("| `{}` | {} | {} |", name, severity, count));
    }
    lines.push(String::new());
    lines.extend([
        "## Findings".to_string(),
        String::new(),
        "| File | Line | Location | Rule | Masked preview |".to_string(),
        "|---|---:|---|---|---|".to_string(),
    ]);
    for finding in report.all_findings() {
        lines.push(format!(
            "| {} | {} | {} | `{}` | {} |",
            md_code(&finding.file),
            finding.line,
            md_code(&finding.location),
            finding.rule,
            md_code(&finding.preview)
        ));
    }
    lines.push(String::new());
    lines.push(
        "<sub>Previews are masked — raw values are never included in this report.</sub>"
            .to_string(),
    );
    lines.push(String::new());
    lines.join("\n")
}

pub fn render_scan_json(report: &ScanReport, version: &str) -> String {
    format!("{}\n", dump_pretty(&scan_to_dict(report, version)))
}

pub fn render_scan(report: &ScanReport, version: &str, fmt: &str) -> Result<String, String> {
    match fmt {
        "text" => Ok(render_scan_text(report, version)),
        "json" => Ok(render_scan_json(report, version)),
        "markdown" => Ok(render_scan_markdown(report, version)),
        _ => Err(format!(
            "unsupported format: '{}' (choose from {})",
            fmt,
            SCAN_FORMATS.join(", ")
        )),
    }
}

// --------------------------------------------------------------------------- scrub

fn salt_line(result: &ScrubResult) -> String {
    if result.mode != "hash" {
        return "n/a".to_string();
    }
    if result.salt_provided {
        return "provided (not shown)".to_string();
    }
    "not provided (empty key — use --salt for real pseudonymization)".to_string()
}

pub fn scrub_to_dict(result: &ScrubResult, version: &str) -> JsonValue {
    let by_rule: Vec<(String, JsonValue)> = result
        .by_rule()
        .into_iter()
        .map(|(name, count)| (name, jint(count)))
        .collect();
    obj(vec![
        ("tool", jstr(TOOL_NAME)),
        ("version", jstr(version)),
        ("input", jstr(&result.input)),
        ("output", jstr(&result.output)),
        ("kind", jstr(&result.kind)),
        ("mode", jstr(&result.mode)),
        ("salt_provided", JsonValue::Bool(result.salt_provided)),
        ("records", jint(result.records)),
        ("values_scanned", jint(result.values_scanned)),
        ("findings_replaced", jint(result.findings.len())),
        ("by_rule", JsonValue::Object(by_rule)),
        (
            "findings",
            JsonValue::Array(result.findings.iter().map(finding_dict).collect()),
        ),
    ])
}

pub fn render_scrub_text(result: &ScrubResult, version: &str) -> String {
    let mut lines: Vec<String> = vec![
        format!("{} {} — scrub report", TOOL_NAME, version),
        String::new(),
        format!(
            "Input        : {} ({}, {} records, {} values)",
            result.input, result.kind, result.records, result.values_scanned
        ),
        format!("Output       : {}", result.output),
        format!("Mode         : {}", result.mode),
        format!("Salt         : {}", salt_line(result)),
        format!("Findings     : {} replaced", result.findings.len()),
        String::new(),
    ];
    if result.findings.is_empty() {
        lines.push("No PII-like values replaced — the output is an unchanged copy.".to_string());
        lines.push(String::new());
        return lines.join("\n");
    }

    lines.push("Findings by rule".to_string());
    lines.extend(table(
        &["RULE", "SEVERITY", "FINDINGS"],
        &rule_rows(&result.by_rule()),
        &[2],
    ));
    lines.push(String::new());
    lines.push("Findings (previews are masked — raw values are never printed)".to_string());
    let rows: Vec<Vec<String>> = result
        .findings
        .iter()
        .map(|f| {
            vec![
                f.line.to_string(),
                f.location.clone(),
                f.rule.clone(),
                f.preview.clone(),
            ]
        })
        .collect();
    lines.extend(table(&["LINE", "LOCATION", "RULE", "PREVIEW"], &rows, &[0]));
    lines.push(String::new());
    lines.join("\n")
}

pub fn render_scrub_markdown(result: &ScrubResult, version: &str) -> String {
    let mut lines: Vec<String> = vec![
        "# csv-pii-scrub scrub report".to_string(),
        String::new(),
        format!(
            "`{}` {} — **{} findings replaced** in `{}` ({} mode)",
            TOOL_NAME,
            version,
            result.findings.len(),
            result.output,
            result.mode
        ),
        String::new(),
        "| Fact | Value |".to_string(),
        "|---|---|".to_string(),
        format!(
            "| Input | {} ({}, {} records, {} values) |",
            md_code(&result.input),
            result.kind,
            result.records,
            result.values_scanned
        ),
        format!("| Output | {} |", md_code(&result.output)),
        format!("| Mode | `{}` |", result.mode),
        format!("| Salt | {} |", md_escape(&salt_line(result))),
        format!("| Findings replaced | {} |", result.findings.len()),
        String::new(),
    ];
    if result.findings.is_empty() {
        lines.push("No PII-like values replaced — the output is an unchanged copy.".to_string());
        lines.push(String::new());
        return lines.join("\n");
    }

    lines.extend([
        "## Findings by rule".to_string(),
        String::new(),
        "| Rule | Severity | Findings |".to_string(),
        "|---|---|---:|".to_string(),
    ]);
    for (name, count) in result.by_rule() {
        let severity = rule_by_name(&name).map(|r| r.severity).unwrap_or("?");
        lines.push(format!("| `{}` | {} | {} |", name, severity, count));
    }
    lines.push(String::new());
    lines.extend([
        "## Findings".to_string(),
        String::new(),
        "| Line | Location | Rule | Masked preview |".to_string(),
        "|---:|---|---|---|".to_string(),
    ]);
    for finding in &result.findings {
        lines.push(format!(
            "| {} | {} | `{}` | {} |",
            finding.line,
            md_code(&finding.location),
            finding.rule,
            md_code(&finding.preview)
        ));
    }
    lines.push(String::new());
    lines.push(
        "<sub>Previews are masked — raw values are never included in this report.</sub>"
            .to_string(),
    );
    lines.push(String::new());
    lines.join("\n")
}

pub fn render_scrub_json(result: &ScrubResult, version: &str) -> String {
    format!("{}\n", dump_pretty(&scrub_to_dict(result, version)))
}

pub fn render_scrub(result: &ScrubResult, version: &str, fmt: &str) -> Result<String, String> {
    match fmt {
        "text" => Ok(render_scrub_text(result, version)),
        "json" => Ok(render_scrub_json(result, version)),
        "markdown" => Ok(render_scrub_markdown(result, version)),
        _ => Err(format!(
            "unsupported format: '{}' (choose from {})",
            fmt,
            SCRUB_FORMATS.join(", ")
        )),
    }
}

pub fn infer_report_format(filename: &str) -> &'static str {
    let lowered = filename.to_lowercase();
    if lowered.ends_with(".json") {
        "json"
    } else if lowered.ends_with(".md") || lowered.ends_with(".markdown") {
        "markdown"
    } else {
        "text"
    }
}

// --------------------------------------------------------------------------- rules

pub fn rules_to_dict(version: &str) -> JsonValue {
    let rules_json: Vec<JsonValue> = rules()
        .iter()
        .map(|rule| {
            obj(vec![
                ("name", jstr(rule.name)),
                ("title", jstr(rule.title)),
                ("severity", jstr(rule.severity)),
                ("masked_example", jstr(rule.masked_example)),
                (
                    "validator",
                    match rule.validator {
                        Some(v) => jstr(v),
                        None => JsonValue::Null,
                    },
                ),
                ("description", jstr(rule.description)),
            ])
        })
        .collect();
    obj(vec![
        ("tool", jstr(TOOL_NAME)),
        ("version", jstr(version)),
        ("rules", JsonValue::Array(rules_json)),
    ])
}

pub fn render_rules_text(version: &str) -> String {
    let mut lines: Vec<String> = vec![
        format!("{} {} — built-in rules", TOOL_NAME, version),
        String::new(),
    ];
    for rule in rules() {
        lines.push(format!(
            "[{}] severity: {} — {}",
            rule.name, rule.severity, rule.title
        ));
        lines.push(format!("  Detects : {}", rule.description));
        lines.push(format!("  Masked  : {}", rule.masked_example));
        lines.push(String::new());
    }
    lines.extend(
        [
            "Modes",
            "  mask   - rule-specific mask (see 'Masked' above)",
            "  hash   - \"<rule>_<16 hex>\": first 16 hex chars of HMAC-SHA256(key=--salt, msg=raw value)",
            "  redact - \"[REDACTED:<rule>]\"",
            "",
            "Reports never include raw matched values — only masked previews like the ones above.",
            "",
        ]
        .iter()
        .map(|s| s.to_string()),
    );
    lines.join("\n")
}

pub fn render_rules_json(version: &str) -> String {
    format!("{}\n", dump_pretty(&rules_to_dict(version)))
}

pub fn render_rules(version: &str, fmt: &str) -> Result<String, String> {
    match fmt {
        "text" => Ok(render_rules_text(version)),
        "json" => Ok(render_rules_json(version)),
        _ => Err(format!(
            "unsupported format: '{}' (choose from {})",
            fmt,
            RULES_FORMATS.join(", ")
        )),
    }
}
