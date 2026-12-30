//! Command-line interface for csv-pii-scrub (argparse-compatible flags and exit codes).

use std::io::Write;

use crate::files::{io_error_message, scan_paths, scrub_path};
use crate::mask::MODES;
use crate::report::{
    infer_report_format, render_rules, render_scan, render_scrub, RULES_FORMATS, SCAN_FORMATS,
    SCRUB_FORMATS,
};
use crate::TOOL_NAME;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const EXIT_OK: i32 = 0;
pub const EXIT_FINDINGS: i32 = 1;
pub const EXIT_ERROR: i32 = 2;

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Scan {
        files: Vec<String>,
        format: String,
        fail_on_findings: bool,
        output: Option<String>,
    },
    Scrub {
        input: String,
        output: String,
        mode: String,
        salt: Option<String>,
        report: Option<String>,
        report_format: Option<String>,
    },
    Rules {
        format: String,
    },
    Version,
}

#[derive(Debug)]
enum Action {
    Run(Command),
    Help(String),
    Version,
}

struct ParseError {
    prog: String,
    usage: String,
    message: String,
}

impl ParseError {
    fn sub(subcommand: &str, usage: String, message: String) -> ParseError {
        ParseError {
            prog: format!("{} {}", TOOL_NAME, subcommand),
            usage,
            message,
        }
    }

    fn top(usage: String, message: String) -> ParseError {
        ParseError {
            prog: TOOL_NAME.to_string(),
            usage,
            message,
        }
    }
}

fn top_usage() -> String {
    format!(
        "usage: {} [-h] [--version] {{scan,scrub,rules,version}} ...",
        TOOL_NAME
    )
}

fn scan_usage() -> String {
    format!(
        "usage: {} scan [-h] [--format {{{}}}]\n                          [--fail-on-findings] [--output FILE]\n                          FILE [FILE ...]",
        TOOL_NAME,
        SCAN_FORMATS.join(",")
    )
}

fn scrub_usage() -> String {
    format!(
        "usage: {} scrub [-h] -o OUT [--mode {{{}}}]\n                           [--salt STR] [--report FILE]\n                           [--report-format {{{}}}]\n                           FILE",
        TOOL_NAME,
        MODES.join(","),
        SCRUB_FORMATS.join(",")
    )
}

fn rules_usage() -> String {
    format!(
        "usage: {} rules [-h] [--format {{{}}}]",
        TOOL_NAME,
        RULES_FORMATS.join(",")
    )
}

fn version_usage() -> String {
    format!("usage: {} version [-h]", TOOL_NAME)
}

fn top_help() -> String {
    format!(
        "{usage}\n\nDetect and scrub PII (emails, Korean phone numbers, RRN, card numbers with\nLuhn check, IPv4, API keys) in CSV / TSV / JSONL files — offline, streaming,\nzero dependencies.\n\npositional arguments:\n  {{scan,scrub,rules,version}}\n    scan                scan files and report PII findings (masked previews)\n    scrub               write a scrubbed copy of a CSV/TSV or JSONL file\n    rules               list the built-in detection rules\n    version             print the version and exit\n\noptions:\n  -h, --help            show this help message and exit\n  --version             show program's version number and exit\n",
        usage = top_usage()
    )
}

fn scan_help() -> String {
    format!(
        "{usage}\n\npositional arguments:\n  FILE                  input .csv, .tsv, .jsonl or .ndjson files\n\noptions:\n  -h, --help            show this help message and exit\n  --format {{text,json,markdown}}\n                        output format (default: text)\n  --fail-on-findings    exit 1 when at least one finding is detected (CI gate)\n  --output FILE         write the report to FILE instead of stdout\n",
        usage = scan_usage()
    )
}

fn scrub_help() -> String {
    format!(
        "{usage}\n\npositional arguments:\n  FILE                  input .csv, .tsv, .jsonl or .ndjson file\n\noptions:\n  -h, --help            show this help message and exit\n  -o OUT, --output OUT  output file path (must differ from input)\n  --mode {{mask,hash,redact}}\n                        mask: rule-specific mask; hash: deterministic HMAC\n                        token; redact: [REDACTED:<rule>] (default: mask)\n  --salt STR            secret key for --mode hash (same salt + value -> same\n                        token; different salt -> different token)\n  --report FILE         write the scrub report to FILE instead of stdout\n  --report-format {{text,json,markdown}}\n                        report format (default: inferred from --report\n                        extension, else text)\n",
        usage = scrub_usage()
    )
}

fn rules_help() -> String {
    format!(
        "{usage}\n\noptions:\n  -h, --help            show this help message and exit\n  --format {{text,json}}  output format (default: text)\n",
        usage = rules_usage()
    )
}

fn usage_for(subcommand: &str) -> String {
    match subcommand {
        "scan" => scan_usage(),
        "scrub" => scrub_usage(),
        "rules" => rules_usage(),
        "version" => version_usage(),
        _ => top_usage(),
    }
}

fn help_for(subcommand: &str) -> String {
    match subcommand {
        "scan" => scan_help(),
        "scrub" => scrub_help(),
        "rules" => rules_help(),
        "version" => format!(
            "{}\n\noptions:\n  -h, --help  show this help message and exit\n",
            version_usage()
        ),
        _ => top_help(),
    }
}

fn choice_error(
    subcommand: &str,
    option: &str,
    value: &str,
    choices: &[&str],
    usage: String,
) -> ParseError {
    let listed = choices.join(", ");
    ParseError::sub(
        subcommand,
        usage,
        format!(
            "argument {}: invalid choice: '{}' (choose from {})",
            option, value, listed
        ),
    )
}

fn unrecognized(arg: &str) -> ParseError {
    ParseError::top(top_usage(), format!("unrecognized arguments: {}", arg))
}

fn expected_value(subcommand: &str, option: &str, usage: String) -> ParseError {
    ParseError::sub(
        subcommand,
        usage,
        format!("argument {}: expected one argument", option),
    )
}

/// Split `--opt=value` into `("--opt", Some("value"))`.
fn split_option(arg: &str) -> (&str, Option<&str>) {
    if arg.starts_with("--") {
        if let Some((name, value)) = arg.split_once('=') {
            return (name, Some(value));
        }
    }
    (arg, None)
}

fn take_value(
    subcommand: &str,
    inline: Option<&str>,
    args: &[String],
    index: &mut usize,
    option: &str,
    usage: String,
) -> Result<String, ParseError> {
    if let Some(value) = inline {
        return Ok(value.to_string());
    }
    if *index + 1 < args.len() {
        *index += 1;
        Ok(args[*index].clone())
    } else {
        Err(expected_value(subcommand, option, usage))
    }
}

fn reject_inline(
    subcommand: &str,
    inline: Option<&str>,
    option: &str,
    usage: String,
) -> Result<(), ParseError> {
    if let Some(value) = inline {
        return Err(ParseError::sub(
            subcommand,
            usage,
            format!("argument {}: ignored explicit argument '{}'", option, value),
        ));
    }
    Ok(())
}

fn parse_scan(args: &[String]) -> Result<Action, ParseError> {
    let usage = scan_usage();
    let mut files: Vec<String> = Vec::new();
    let mut format: Option<String> = None;
    let mut fail_on_findings = false;
    let mut output: Option<String> = None;
    let mut only_positional = false;
    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        if only_positional {
            files.push(arg.clone());
            i += 1;
            continue;
        }
        if arg == "--" {
            only_positional = true;
            i += 1;
            continue;
        }
        if arg == "-h" || arg == "--help" {
            return Ok(Action::Help(scan_help()));
        }
        if arg.starts_with("--") {
            let (name, inline) = split_option(arg);
            match name {
                "--format" => {
                    let value =
                        take_value("scan", inline, args, &mut i, "--format", usage.clone())?;
                    if !SCAN_FORMATS.contains(&value.as_str()) {
                        return Err(choice_error(
                            "scan",
                            "--format",
                            &value,
                            &SCAN_FORMATS,
                            usage,
                        ));
                    }
                    format = Some(value);
                }
                "--fail-on-findings" => {
                    reject_inline("scan", inline, "--fail-on-findings", usage.clone())?;
                    fail_on_findings = true;
                }
                "--output" => {
                    let value =
                        take_value("scan", inline, args, &mut i, "--output", usage.clone())?;
                    output = Some(value);
                }
                _ => return Err(unrecognized(arg)),
            }
            i += 1;
            continue;
        }
        if arg.starts_with('-') && arg.len() > 1 {
            return Err(unrecognized(arg));
        }
        files.push(arg.clone());
        i += 1;
    }
    if files.is_empty() {
        return Err(ParseError::sub(
            "scan",
            usage,
            "the following arguments are required: FILE".to_string(),
        ));
    }
    Ok(Action::Run(Command::Scan {
        files,
        format: format.unwrap_or_else(|| "text".to_string()),
        fail_on_findings,
        output,
    }))
}

fn parse_scrub(args: &[String]) -> Result<Action, ParseError> {
    let usage = scrub_usage();
    let mut input: Option<String> = None;
    let mut output: Option<String> = None;
    let mut mode: Option<String> = None;
    let mut salt: Option<String> = None;
    let mut report: Option<String> = None;
    let mut report_format: Option<String> = None;
    let mut extra: Vec<String> = Vec::new();
    let mut only_positional = false;
    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        if only_positional {
            if input.is_none() {
                input = Some(arg.clone());
            } else {
                extra.push(arg.clone());
            }
            i += 1;
            continue;
        }
        if arg == "--" {
            only_positional = true;
            i += 1;
            continue;
        }
        if arg == "-h" || arg == "--help" {
            return Ok(Action::Help(scrub_help()));
        }
        if arg.starts_with("--") {
            let (name, inline) = split_option(arg);
            match name {
                "--output" => {
                    output = Some(take_value(
                        "scrub",
                        inline,
                        args,
                        &mut i,
                        "--output",
                        usage.clone(),
                    )?);
                }
                "--mode" => {
                    let value = take_value("scrub", inline, args, &mut i, "--mode", usage.clone())?;
                    if !MODES.contains(&value.as_str()) {
                        return Err(choice_error("scrub", "--mode", &value, &MODES, usage));
                    }
                    mode = Some(value);
                }
                "--salt" => {
                    salt = Some(take_value(
                        "scrub",
                        inline,
                        args,
                        &mut i,
                        "--salt",
                        usage.clone(),
                    )?);
                }
                "--report" => {
                    report = Some(take_value(
                        "scrub",
                        inline,
                        args,
                        &mut i,
                        "--report",
                        usage.clone(),
                    )?);
                }
                "--report-format" => {
                    let value = take_value(
                        "scrub",
                        inline,
                        args,
                        &mut i,
                        "--report-format",
                        usage.clone(),
                    )?;
                    if !SCRUB_FORMATS.contains(&value.as_str()) {
                        return Err(choice_error(
                            "scrub",
                            "--report-format",
                            &value,
                            &SCRUB_FORMATS,
                            usage,
                        ));
                    }
                    report_format = Some(value);
                }
                _ => return Err(unrecognized(arg)),
            }
            i += 1;
            continue;
        }
        if arg == "-o" || arg.starts_with("-o") && arg.len() > 2 {
            if arg.len() > 2 {
                output = Some(arg[2..].to_string());
            } else {
                output = Some(take_value(
                    "scrub",
                    None,
                    args,
                    &mut i,
                    "-o/--output",
                    usage.clone(),
                )?);
            }
            i += 1;
            continue;
        }
        if arg.starts_with('-') && arg.len() > 1 {
            return Err(unrecognized(arg));
        }
        if input.is_none() {
            input = Some(arg.clone());
        } else {
            extra.push(arg.clone());
        }
        i += 1;
    }
    if !extra.is_empty() {
        return Err(unrecognized(&extra.join(" ")));
    }
    if input.is_none() || output.is_none() {
        let mut missing: Vec<&str> = Vec::new();
        if input.is_none() {
            missing.push("FILE");
        }
        if output.is_none() {
            missing.push("-o/--output");
        }
        return Err(ParseError::sub(
            "scrub",
            usage,
            format!(
                "the following arguments are required: {}",
                missing.join(", ")
            ),
        ));
    }
    Ok(Action::Run(Command::Scrub {
        input: input.unwrap(),
        output: output.unwrap(),
        mode: mode.unwrap_or_else(|| "mask".to_string()),
        salt,
        report,
        report_format,
    }))
}

fn parse_rules(args: &[String]) -> Result<Action, ParseError> {
    let usage = rules_usage();
    let mut format: Option<String> = None;
    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        if arg == "-h" || arg == "--help" {
            return Ok(Action::Help(rules_help()));
        }
        if arg.starts_with("--") {
            let (name, inline) = split_option(arg);
            match name {
                "--format" => {
                    let value =
                        take_value("rules", inline, args, &mut i, "--format", usage.clone())?;
                    if !RULES_FORMATS.contains(&value.as_str()) {
                        return Err(choice_error(
                            "rules",
                            "--format",
                            &value,
                            &RULES_FORMATS,
                            usage,
                        ));
                    }
                    format = Some(value);
                }
                _ => return Err(unrecognized(arg)),
            }
            i += 1;
            continue;
        }
        return Err(unrecognized(arg));
    }
    Ok(Action::Run(Command::Rules {
        format: format.unwrap_or_else(|| "text".to_string()),
    }))
}

fn parse_version(args: &[String]) -> Result<Action, ParseError> {
    if let Some(arg) = args.first() {
        if arg == "-h" || arg == "--help" {
            return Ok(Action::Help(help_for("version")));
        }
        return Err(unrecognized(arg));
    }
    Ok(Action::Run(Command::Version))
}

fn parse_args(args: &[String]) -> Result<Action, ParseError> {
    if args.is_empty() {
        return Err(ParseError::top(
            top_usage(),
            "the following arguments are required: command".to_string(),
        ));
    }
    let first = &args[0];
    if first == "-h" || first == "--help" {
        return Ok(Action::Help(top_help()));
    }
    if first == "--version" {
        return Ok(Action::Version);
    }
    if first.starts_with('-') {
        return Err(unrecognized(first));
    }
    match first.as_str() {
        "scan" => parse_scan(&args[1..]),
        "scrub" => parse_scrub(&args[1..]),
        "rules" => parse_rules(&args[1..]),
        "version" => parse_version(&args[1..]),
        other => {
            let choices = ["scan", "scrub", "rules", "version"];
            Err(ParseError::top(
                top_usage(),
                format!(
                    "argument command: invalid choice: '{}' (choose from {})",
                    other,
                    choices.join(", ")
                ),
            ))
        }
    }
}

fn write_stdout(text: &str) {
    let stdout = std::io::stdout();
    let mut handle = stdout.lock();
    let _ = handle.write_all(text.as_bytes());
    let _ = handle.flush();
}

fn emit(text: &str, output: Option<&str>) -> Result<(), String> {
    match output {
        Some(path) => {
            std::fs::write(path, text)
                .map_err(|e| format!("cannot write {}: {}", path, io_error_message(&e)))?;
            eprintln!("wrote {}", path);
            Ok(())
        }
        None => {
            write_stdout(text);
            Ok(())
        }
    }
}

fn execute(command: Command) -> i32 {
    match command {
        Command::Scan {
            files,
            format,
            fail_on_findings,
            output,
        } => {
            let report = match scan_paths(&files) {
                Ok(report) => report,
                Err(message) => {
                    eprintln!("{}: error: {}", TOOL_NAME, message);
                    return EXIT_ERROR;
                }
            };
            let rendered = match render_scan(&report, VERSION, &format) {
                Ok(text) => text,
                Err(message) => {
                    eprintln!("{}: error: {}", TOOL_NAME, message);
                    return EXIT_ERROR;
                }
            };
            if let Err(message) = emit(&rendered, output.as_deref()) {
                eprintln!("{}: error: {}", TOOL_NAME, message);
                return EXIT_ERROR;
            }
            if fail_on_findings && report.total_findings() > 0 {
                eprintln!(
                    "{}: {} PII-like finding(s) detected (--fail-on-findings)",
                    TOOL_NAME,
                    report.total_findings()
                );
                return EXIT_FINDINGS;
            }
            EXIT_OK
        }
        Command::Scrub {
            input,
            output,
            mode,
            salt,
            report,
            report_format,
        } => {
            let salt = salt.unwrap_or_default();
            if mode == "hash" && salt.is_empty() {
                eprintln!(
                    "{}: warning: --mode hash without --salt uses an empty key; the hashes are deterministic and easy to brute-force for short values. Pass --salt SECRET.",
                    TOOL_NAME
                );
            }
            let result = match scrub_path(&input, &output, &mode, &salt) {
                Ok(result) => result,
                Err(message) => {
                    eprintln!("{}: error: {}", TOOL_NAME, message);
                    return EXIT_ERROR;
                }
            };
            let format = match (&report_format, &report) {
                (Some(f), _) => f.as_str(),
                (None, Some(path)) => infer_report_format(path),
                (None, None) => "text",
            };
            let rendered = match render_scrub(&result, VERSION, format) {
                Ok(text) => text,
                Err(message) => {
                    eprintln!("{}: error: {}", TOOL_NAME, message);
                    return EXIT_ERROR;
                }
            };
            if let Err(message) = emit(&rendered, report.as_deref()) {
                eprintln!("{}: error: {}", TOOL_NAME, message);
                return EXIT_ERROR;
            }
            EXIT_OK
        }
        Command::Rules { format } => {
            let rendered = match render_rules(VERSION, &format) {
                Ok(text) => text,
                Err(message) => {
                    eprintln!("{}: error: {}", TOOL_NAME, message);
                    return EXIT_ERROR;
                }
            };
            write_stdout(&rendered);
            EXIT_OK
        }
        Command::Version => {
            println!("{} {}", TOOL_NAME, VERSION);
            EXIT_OK
        }
    }
}

/// Entry point used by `main` and the integration tests.
pub fn run(args: &[String]) -> i32 {
    match parse_args(args) {
        Ok(Action::Help(text)) => {
            write_stdout(&text);
            EXIT_OK
        }
        Ok(Action::Version) => {
            println!("{} {}", TOOL_NAME, VERSION);
            EXIT_OK
        }
        Ok(Action::Run(command)) => execute(command),
        Err(err) => {
            eprintln!("{}", err.usage);
            eprintln!("{}: error: {}", err.prog, err.message);
            EXIT_ERROR
        }
    }
}

/// Usage string for a subcommand, exposed for tests.
pub fn usage(subcommand: &str) -> String {
    usage_for(subcommand)
}
