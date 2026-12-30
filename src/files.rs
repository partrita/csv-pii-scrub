//! Streaming CSV / TSV / JSONL scanning and scrubbing.

use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::Path;

use crate::csv::{write_record, CsvReader};
use crate::detect::{detect, scrub_text, Detected};
use crate::json::{self, JsonValue};
use crate::rules::rule_rank;

/// Extension → CSV delimiter. Everything else with a supported extension is JSON Lines.
pub const CSV_DELIMITERS: [(&str, u8); 2] = [(".csv", b','), (".tsv", b'\t')];
pub const JSONL_EXTENSIONS: [&str; 2] = [".jsonl", ".ndjson"];
pub const SUPPORTED: &str = ".csv, .tsv, .jsonl, .ndjson";

/// Report-safe finding: a masked preview only, never the raw value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub file: String,
    pub line: usize,
    pub location: String,
    pub rule: String,
    pub severity: String,
    pub preview: String,
}

#[derive(Debug, Clone, Default)]
pub struct FileScan {
    pub path: String,
    /// "csv" | "tsv" | "jsonl"
    pub kind: String,
    pub records: usize,
    pub values_scanned: usize,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone, Default)]
pub struct ScanReport {
    pub files: Vec<FileScan>,
}

impl ScanReport {
    pub fn total_records(&self) -> usize {
        self.files.iter().map(|f| f.records).sum()
    }

    pub fn total_values(&self) -> usize {
        self.files.iter().map(|f| f.values_scanned).sum()
    }

    pub fn total_findings(&self) -> usize {
        self.files.iter().map(|f| f.findings.len()).sum()
    }

    pub fn all_findings(&self) -> Vec<&Finding> {
        self.files.iter().flat_map(|f| f.findings.iter()).collect()
    }

    pub fn by_rule(&self) -> Vec<(String, usize)> {
        count_by_rule(self.files.iter().flat_map(|f| f.findings.iter()))
    }
}

#[derive(Debug, Clone)]
pub struct ScrubResult {
    pub input: String,
    pub output: String,
    pub kind: String,
    pub mode: String,
    pub salt_provided: bool,
    pub records: usize,
    pub values_scanned: usize,
    pub findings: Vec<Finding>,
}

impl ScrubResult {
    pub fn by_rule(&self) -> Vec<(String, usize)> {
        count_by_rule(self.findings.iter())
    }
}

/// Rule → count, in the rule catalog order (deterministic).
pub fn count_by_rule<'a, I: Iterator<Item = &'a Finding>>(findings: I) -> Vec<(String, usize)> {
    let mut counts: Vec<(String, usize)> = Vec::new();
    for finding in findings {
        if let Some(slot) = counts.iter_mut().find(|(name, _)| *name == finding.rule) {
            slot.1 += 1;
        } else {
            counts.push((finding.rule.clone(), 1));
        }
    }
    // Stable sort by catalog position; unknown rules keep first-seen order at the end.
    counts.sort_by_key(|(name, _)| rule_rank(name));
    counts
}

/// Python `pathlib.Path(display).suffix.lower()` ("" when there is no suffix).
fn python_suffix(display: &str) -> String {
    let trimmed = display.trim_end_matches('/');
    let name = trimmed.rsplit('/').next().unwrap_or(trimmed);
    if name.is_empty() || name == "." || name == ".." {
        return String::new();
    }
    match name.rfind('.') {
        Some(idx) if idx > 0 && idx < name.len() - 1 => name[idx..].to_lowercase(),
        _ => String::new(),
    }
}

/// Return `(kind, delimiter)` for a supported path, or an error message.
pub fn split_kind(display: &str) -> Result<(&'static str, Option<u8>), String> {
    let suffix = python_suffix(display);
    for (ext, delim) in CSV_DELIMITERS {
        if suffix == ext {
            return Ok((if ext == ".tsv" { "tsv" } else { "csv" }, Some(delim)));
        }
    }
    if JSONL_EXTENSIONS.contains(&suffix.as_str()) {
        return Ok(("jsonl", None));
    }
    let shown = if suffix.is_empty() {
        "(none)"
    } else {
        suffix.as_str()
    };
    Err(format!(
        "{}: unsupported file type {} (supported: {})",
        display, shown, SUPPORTED
    ))
}

fn check_input(path: &Path, display: &str) -> Result<(), String> {
    match fs::metadata(path) {
        Ok(meta) => {
            if meta.is_dir() {
                Err(format!("{}: is a directory, not a file", display))
            } else {
                Ok(())
            }
        }
        Err(_) => Err(format!("{}: file not found", display)),
    }
}

/// Python-style `OSError.strerror` for the common errno values.
pub fn io_error_message(err: &std::io::Error) -> String {
    if let Some(code) = err.raw_os_error() {
        let msg = match code {
            2 => "No such file or directory",
            13 => "Permission denied",
            20 => "Not a directory",
            21 => "Is a directory",
            28 => "No space left on device",
            30 => "Read-only file system",
            36 => "File name too long",
            _ => "",
        };
        if !msg.is_empty() {
            return msg.to_string();
        }
    }
    match err.kind() {
        std::io::ErrorKind::NotFound => "No such file or directory".to_string(),
        std::io::ErrorKind::PermissionDenied => "Permission denied".to_string(),
        _ => err.to_string(),
    }
}

fn open_read(path: &Path, display: &str) -> Result<BufReader<File>, String> {
    let file = File::open(path)
        .map_err(|e| format!("cannot read {}: {}", display, io_error_message(&e)))?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    // Python opens with encoding="utf-8-sig": strip a leading UTF-8 BOM if present.
    loop {
        match reader.fill_buf() {
            Ok(buf) => {
                if buf.len() >= 3 && buf[0] == 0xEF && buf[1] == 0xBB && buf[2] == 0xBF {
                    reader.consume(3);
                }
                break;
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    Ok(reader)
}

fn open_write(path: &Path, display: &str) -> Result<BufWriter<File>, String> {
    let file = File::create(path)
        .map_err(|e| format!("cannot write {}: {}", display, io_error_message(&e)))?;
    Ok(BufWriter::with_capacity(64 * 1024, file))
}

fn detect_newline(path: &Path, display: &str) -> Result<&'static str, String> {
    let mut file = File::open(path)
        .map_err(|e| format!("cannot read {}: {}", display, io_error_message(&e)))?;
    let mut head = [0u8; 65536];
    let mut filled = 0usize;
    while filled < head.len() {
        match std::io::Read::read(&mut file, &mut head[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("cannot read {}: {}", display, io_error_message(&e))),
        }
    }
    let head = &head[..filled];
    if head.windows(2).any(|w| w == b"\r\n") {
        Ok("\r\n")
    } else {
        Ok("\n")
    }
}

fn column_name(header: &[String], index: usize) -> String {
    if index < header.len() && !header[index].is_empty() {
        header[index].clone()
    } else {
        format!("col{}", index + 1)
    }
}

fn finding(display: &str, line: usize, location: &str, item: &Detected) -> Finding {
    Finding {
        file: display.to_string(),
        line,
        location: location.to_string(),
        rule: item.rule.to_string(),
        severity: item.severity.to_string(),
        preview: item.preview(),
    }
}

pub fn scan_csv(path_text: &str, delimiter: u8) -> Result<FileScan, String> {
    let path = Path::new(path_text);
    check_input(path, path_text)?;
    let mut info = FileScan {
        path: path_text.to_string(),
        kind: if delimiter == b'\t' { "tsv" } else { "csv" }.to_string(),
        ..Default::default()
    };
    let reader = open_read(path, path_text)?;
    let mut reader = CsvReader::new(reader, delimiter);
    let header = match reader.next_record() {
        Err(e) => return Err(format!("{}: not valid UTF-8: {}", path_text, e)),
        Ok(None) => return Err(format!("{}: empty CSV file (no header row)", path_text)),
        Ok(Some(rec)) => rec.fields,
    };
    let names: Vec<String> = header.iter().map(|c| c.trim().to_string()).collect();
    loop {
        match reader.next_record() {
            Err(e) => return Err(format!("{}: not valid UTF-8: {}", path_text, e)),
            Ok(None) => break,
            Ok(Some(rec)) => {
                if rec.fields.is_empty() {
                    continue; // blank line
                }
                info.records += 1;
                let line = rec.line_num;
                for (index, cell) in rec.fields.iter().enumerate() {
                    info.values_scanned += 1;
                    let location = column_name(&names, index);
                    for item in detect(cell) {
                        info.findings
                            .push(finding(path_text, line, &location, &item));
                    }
                }
            }
        }
    }
    Ok(info)
}

fn collect_strings<'a>(value: &'a JsonValue, path: &str, out: &mut Vec<(String, &'a str)>) {
    match value {
        JsonValue::Str(text) => {
            out.push((
                if path.is_empty() {
                    "$".to_string()
                } else {
                    path.to_string()
                },
                text.as_str(),
            ));
        }
        JsonValue::Object(entries) => {
            for (key, item) in entries {
                let child = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{}.{}", path, key)
                };
                collect_strings(item, &child, out);
            }
        }
        JsonValue::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                let child = format!("{}[{}]", path, index);
                collect_strings(item, &child, out);
            }
        }
        _ => {}
    }
}

struct LineReader {
    reader: BufReader<File>,
    buf: Vec<u8>,
    line_no: usize,
    byte_offset: usize,
    display: String,
}

impl LineReader {
    fn new(reader: BufReader<File>, display: &str) -> Self {
        LineReader {
            reader,
            buf: Vec::new(),
            line_no: 0,
            byte_offset: 0,
            display: display.to_string(),
        }
    }

    /// Next line as a UTF-8 string (including its terminator); `None` at EOF.
    fn next_line(&mut self) -> Result<Option<String>, String> {
        self.buf.clear();
        loop {
            match self.reader.read_until(b'\n', &mut self.buf) {
                Ok(0) => return Ok(None),
                Ok(_) => break,
                Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    return Err(format!(
                        "cannot read {}: {}",
                        self.display,
                        io_error_message(&e)
                    ))
                }
            }
        }
        match std::str::from_utf8(&self.buf) {
            Ok(text) => {
                self.line_no += 1;
                self.byte_offset += text.len();
                Ok(Some(text.to_string()))
            }
            Err(err) => {
                let bad_index = err.valid_up_to();
                let bad = *self.buf.get(bad_index).unwrap_or(&0);
                let reason = if err.error_len().is_none() {
                    "unexpected end of data"
                } else if bad < 0x80 || (0xc2..=0xf4).contains(&bad) {
                    "invalid continuation byte"
                } else {
                    "invalid start byte"
                };
                Err(format!(
                    "{}: not valid UTF-8: 'utf-8' codec can't decode byte 0x{:02x} in position {}: {}",
                    self.display,
                    bad,
                    self.byte_offset + bad_index,
                    reason
                ))
            }
        }
    }
}

pub fn scan_jsonl(path_text: &str) -> Result<FileScan, String> {
    let path = Path::new(path_text);
    check_input(path, path_text)?;
    let mut info = FileScan {
        path: path_text.to_string(),
        kind: "jsonl".to_string(),
        ..Default::default()
    };
    let reader = open_read(path, path_text)?;
    let mut lines = LineReader::new(reader, path_text);
    while let Some(raw) = lines.next_line()? {
        let line_no = lines.line_no;
        let stripped = raw.trim();
        if stripped.is_empty() {
            continue;
        }
        let obj = json::parse(stripped).map_err(|err| {
            format!(
                "{}:{}: invalid JSON: {} (column {})",
                path_text, line_no, err.msg, err.col
            )
        })?;
        info.records += 1;
        let mut strings: Vec<(String, &str)> = Vec::new();
        collect_strings(&obj, "", &mut strings);
        for (location, text) in strings {
            info.values_scanned += 1;
            for item in detect(text) {
                info.findings
                    .push(finding(path_text, line_no, &location, &item));
            }
        }
    }
    Ok(info)
}

pub fn scan_paths(displays: &[String]) -> Result<ScanReport, String> {
    let mut report = ScanReport::default();
    for display in displays {
        check_input(Path::new(display), display)?;
        let (kind, delimiter) = split_kind(display)?;
        if kind == "jsonl" {
            report.files.push(scan_jsonl(display)?);
        } else {
            report.files.push(scan_csv(display, delimiter.unwrap())?);
        }
    }
    Ok(report)
}

fn scrub_node(
    value: &JsonValue,
    path: &str,
    mode: &str,
    salt: &str,
    found: &mut Vec<(String, Detected)>,
    counter: &mut usize,
) -> Result<JsonValue, String> {
    match value {
        JsonValue::Str(text) => {
            *counter += 1;
            let (scrubbed, detections) = scrub_text(text, mode, salt)?;
            let location = if path.is_empty() {
                "$".to_string()
            } else {
                path.to_string()
            };
            for item in detections {
                found.push((location.clone(), item));
            }
            Ok(JsonValue::Str(scrubbed))
        }
        JsonValue::Object(entries) => {
            let mut out = Vec::with_capacity(entries.len());
            for (key, item) in entries {
                let child = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{}.{}", path, key)
                };
                let scrubbed = scrub_node(item, &child, mode, salt, found, counter)?;
                out.push((key.clone(), scrubbed));
            }
            Ok(JsonValue::Object(out))
        }
        JsonValue::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for (index, item) in items.iter().enumerate() {
                let child = format!("{}[{}]", path, index);
                out.push(scrub_node(item, &child, mode, salt, found, counter)?);
            }
            Ok(JsonValue::Array(out))
        }
        other => Ok(other.clone()),
    }
}

fn same_file(src: &Path, dst: &Path) -> bool {
    if !dst.exists() {
        return false;
    }
    match (fs::canonicalize(src), fs::canonicalize(dst)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

pub fn scrub_csv(
    source: &str,
    destination: &str,
    delimiter: u8,
    mode: &str,
    salt: &str,
) -> Result<ScrubResult, String> {
    let src_path = Path::new(source);
    let out_path = Path::new(destination);
    check_input(src_path, source)?;
    if same_file(src_path, out_path) {
        return Err("output path must differ from the input path".to_string());
    }
    let mut result = ScrubResult {
        input: source.to_string(),
        output: destination.to_string(),
        kind: if delimiter == b'\t' { "tsv" } else { "csv" }.to_string(),
        mode: mode.to_string(),
        salt_provided: !salt.is_empty(),
        records: 0,
        values_scanned: 0,
        findings: Vec::new(),
    };
    let newline = detect_newline(src_path, source)?;
    let reader = open_read(src_path, source)?;
    let writer = open_write(out_path, destination)?;
    let mut writer = writer;
    let mut encode_buf: Vec<u8> = Vec::with_capacity(1024);
    let mut reader = CsvReader::new(reader, delimiter);
    let header = match reader.next_record() {
        Err(e) => return Err(format!("{}: not valid UTF-8: {}", source, e)),
        Ok(None) => return Err(format!("{}: empty CSV file (no header row)", source)),
        Ok(Some(rec)) => rec.fields,
    };
    let names: Vec<String> = header.iter().map(|c| c.trim().to_string()).collect();
    write_record(&mut writer, &header, delimiter, newline, &mut encode_buf)
        .map_err(|e| format!("cannot write {}: {}", destination, io_error_message(&e)))?;
    loop {
        match reader.next_record() {
            Err(e) => return Err(format!("{}: not valid UTF-8: {}", source, e)),
            Ok(None) => break,
            Ok(Some(rec)) => {
                if rec.fields.is_empty() {
                    continue;
                }
                result.records += 1;
                let line = rec.line_num;
                let mut out_row: Vec<String> = Vec::with_capacity(rec.fields.len());
                for (index, cell) in rec.fields.iter().enumerate() {
                    result.values_scanned += 1;
                    let (scrubbed, detections) = scrub_text(cell, mode, salt)?;
                    out_row.push(scrubbed);
                    let location = column_name(&names, index);
                    for item in &detections {
                        result.findings.push(finding(source, line, &location, item));
                    }
                }
                write_record(&mut writer, &out_row, delimiter, newline, &mut encode_buf).map_err(
                    |e| format!("cannot write {}: {}", destination, io_error_message(&e)),
                )?;
            }
        }
    }
    writer
        .flush()
        .map_err(|e| format!("cannot write {}: {}", destination, io_error_message(&e)))?;
    Ok(result)
}

pub fn scrub_jsonl(
    source: &str,
    destination: &str,
    mode: &str,
    salt: &str,
) -> Result<ScrubResult, String> {
    let src_path = Path::new(source);
    let out_path = Path::new(destination);
    check_input(src_path, source)?;
    if same_file(src_path, out_path) {
        return Err("output path must differ from the input path".to_string());
    }
    let mut result = ScrubResult {
        input: source.to_string(),
        output: destination.to_string(),
        kind: "jsonl".to_string(),
        mode: mode.to_string(),
        salt_provided: !salt.is_empty(),
        records: 0,
        values_scanned: 0,
        findings: Vec::new(),
    };
    let newline = detect_newline(src_path, source)?;
    let reader = open_read(src_path, source)?;
    let mut writer = open_write(out_path, destination)?;
    let mut lines = LineReader::new(reader, source);
    while let Some(raw) = lines.next_line()? {
        let line_no = lines.line_no;
        let stripped = raw.trim_end_matches(['\r', '\n']);
        if stripped.trim().is_empty() {
            continue;
        }
        let obj = json::parse(stripped).map_err(|err| {
            format!(
                "{}:{}: invalid JSON: {} (column {})",
                source, line_no, err.msg, err.col
            )
        })?;
        result.records += 1;
        let mut line_findings: Vec<(String, Detected)> = Vec::new();
        let mut counter = 0usize;
        let new_obj = scrub_node(&obj, "", mode, salt, &mut line_findings, &mut counter)?;
        result.values_scanned += counter;
        for (location, item) in &line_findings {
            result
                .findings
                .push(finding(source, line_no, location, item));
        }
        let out_line = if !line_findings.is_empty() {
            json::dump_compact(&new_obj)
        } else {
            stripped.to_string()
        };
        writer
            .write_all(out_line.as_bytes())
            .and_then(|_| writer.write_all(newline.as_bytes()))
            .map_err(|e| format!("cannot write {}: {}", destination, io_error_message(&e)))?;
    }
    writer
        .flush()
        .map_err(|e| format!("cannot write {}: {}", destination, io_error_message(&e)))?;
    Ok(result)
}

pub fn scrub_path(
    source: &str,
    destination: &str,
    mode: &str,
    salt: &str,
) -> Result<ScrubResult, String> {
    check_input(Path::new(source), source)?;
    let (kind, delimiter) = split_kind(source)?;
    if kind == "jsonl" {
        scrub_jsonl(source, destination, mode, salt)
    } else {
        scrub_csv(source, destination, delimiter.unwrap(), mode, salt)
    }
}
