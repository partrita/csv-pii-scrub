use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

use csv_pii_scrub::json;

static COUNTER: AtomicUsize = AtomicUsize::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "csv_pii_scrub_test_{}_{}_{}",
            prefix,
            std::process::id(),
            n
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        TempDir { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn write(&self, name: &str, text: &str) -> PathBuf {
        let p = self.path.join(name);
        fs::write(&p, text).unwrap();
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_csv-pii-scrub")
}

fn run(args: &[&str]) -> Output {
    Command::new(bin()).args(args).output().unwrap()
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).to_string()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).to_string()
}

fn code(out: &Output) -> i32 {
    out.status.code().unwrap_or(-1)
}

fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[test]
fn version_command() {
    let out = run(&["version"]);
    assert_eq!(code(&out), 0);
    assert_eq!(stdout(&out), format!("csv-pii-scrub {}\n", version()));
}

#[test]
fn dash_dash_version_flag() {
    let out = run(&["--version"]);
    assert_eq!(code(&out), 0);
    assert!(stdout(&out).contains(version()));
}

#[test]
fn rules_text_and_json() {
    let out = run(&["rules"]);
    assert_eq!(code(&out), 0);
    let text = stdout(&out);
    assert!(text.contains("built-in rules") && text.contains("[api_key]"));

    let out = run(&["rules", "--format", "json"]);
    assert_eq!(code(&out), 0);
    let payload = json::parse(&stdout(&out)).unwrap();
    let rules = match payload.get("rules").unwrap() {
        json::JsonValue::Array(items) => items.clone(),
        _ => panic!("rules not array"),
    };
    assert_eq!(rules.len(), 6);
    assert_eq!(rules[0].get("name").unwrap().as_str(), Some("email"));
}

#[test]
fn rules_bad_format() {
    let out = run(&["rules", "--format", "markdown"]);
    assert_eq!(code(&out), 2);
}

#[test]
fn scan_text_json_markdown() {
    let dir = TempDir::new("scanfmt");
    let file = dir.write(
        "users.csv",
        "id,email,phone\n1,a@b.com,010-1111-2222\n2,clean,n/a\n",
    );
    let f = file.to_str().unwrap();

    let out = run(&["scan", f]);
    assert_eq!(code(&out), 0);
    let text = stdout(&out);
    assert!(text.contains("PII scan report"));
    assert!(text.contains("a***@b***.com"));
    assert!(!text.contains("a@b.com"));

    let out = run(&["scan", f, "--format", "json"]);
    assert_eq!(code(&out), 0);
    let payload = json::parse(&stdout(&out)).unwrap();
    assert_eq!(
        payload.get("totals").unwrap().get("findings").unwrap(),
        &json::JsonValue::Int(2)
    );

    let out = run(&["scan", f, "--format", "markdown"]);
    assert_eq!(code(&out), 0);
    assert!(stdout(&out).starts_with("# csv-pii-scrub scan report"));
}

#[test]
fn scan_output_file() {
    let dir = TempDir::new("scanout");
    let file = dir.write(
        "users.csv",
        "id,email,phone\n1,a@b.com,010-1111-2222\n2,clean,n/a\n",
    );
    let report = dir.path().join("report.json");
    let out = run(&[
        "scan",
        file.to_str().unwrap(),
        "--format",
        "json",
        "--output",
        report.to_str().unwrap(),
    ]);
    assert_eq!(code(&out), 0);
    assert_eq!(stdout(&out), "");
    assert!(stderr(&out).contains(&format!("wrote {}", report.display())));
    let payload = json::parse(&fs::read_to_string(&report).unwrap()).unwrap();
    assert_eq!(
        payload.get("totals").unwrap().get("findings").unwrap(),
        &json::JsonValue::Int(2)
    );
}

#[test]
fn scan_fail_on_findings() {
    let dir = TempDir::new("scangate");
    let sample = dir.write(
        "users.csv",
        "id,email,phone\n1,a@b.com,010-1111-2222\n2,clean,n/a\n",
    );
    let clean = dir.write("clean.csv", "id,name\n1,Alice\n");

    let out = run(&["scan", sample.to_str().unwrap(), "--fail-on-findings"]);
    assert_eq!(code(&out), 1);
    assert!(stdout(&out).contains("a***@b***.com"));
    assert!(stderr(&out).contains("2 PII-like finding(s) detected (--fail-on-findings)"));

    let out = run(&["scan", clean.to_str().unwrap(), "--fail-on-findings"]);
    assert_eq!(code(&out), 0);
    assert!(stdout(&out).contains("No PII-like values detected."));
    assert_eq!(stderr(&out), "");

    let report = dir.path().join("report.txt");
    let out = run(&[
        "scan",
        sample.to_str().unwrap(),
        "--fail-on-findings",
        "--output",
        report.to_str().unwrap(),
    ]);
    assert_eq!(code(&out), 1);
    assert!(fs::read_to_string(&report)
        .unwrap()
        .contains("a***@b***.com"));
}

#[test]
fn scan_errors_exit_2() {
    let dir = TempDir::new("scanerr");
    let out = run(&["scan", dir.path().join("missing.csv").to_str().unwrap()]);
    assert_eq!(code(&out), 2);
    assert!(stderr(&out).contains("file not found"));

    let notes = dir.write("notes.txt", "hello");
    let out = run(&["scan", notes.to_str().unwrap()]);
    assert_eq!(code(&out), 2);
    assert!(stderr(&out).contains("unsupported file type"));

    let bad = dir.write("bad.jsonl", "{\"ok\": true}\n{nope\n");
    let out = run(&["scan", bad.to_str().unwrap()]);
    assert_eq!(code(&out), 2);
    assert!(stderr(&out).contains("invalid JSON"));

    let empty = dir.write("empty.csv", "");
    let out = run(&["scan", empty.to_str().unwrap()]);
    assert_eq!(code(&out), 2);
    assert!(stderr(&out).contains("no header row"));

    let users = dir.write("u.csv", "id\n1\n");
    let out = run(&[
        "scan",
        users.to_str().unwrap(),
        "--output",
        dir.path().to_str().unwrap(),
    ]);
    assert_eq!(code(&out), 2);
    assert!(stderr(&out).contains("cannot write"));
}

#[test]
fn bad_options_exit_2() {
    let bad_cases: Vec<Vec<&str>> = vec![
        vec!["scan"],
        vec!["scan", "a.csv", "--format", "yaml"],
        vec!["scrub"],
        vec!["scrub", "a.csv"],
        vec!["scrub", "a.csv", "-o", "b.csv", "--mode", "scramble"],
        vec!["scrub", "a.csv", "-o", "b.csv", "--report-format", "html"],
        vec!["rules", "--format", "yaml"],
        vec![],
    ];
    for argv in bad_cases {
        let out = run(&argv);
        assert_eq!(code(&out), 2, "args {:?}", argv);
    }
}

#[test]
fn scrub_mask_to_stdout_report() {
    let dir = TempDir::new("scrubmask");
    let file = dir.write(
        "users.csv",
        "id,email,phone\n1,a@b.com,010-1111-2222\n2,clean,n/a\n",
    );
    let out_path = dir.path().join("out.csv");
    let out = run(&[
        "scrub",
        file.to_str().unwrap(),
        "-o",
        out_path.to_str().unwrap(),
    ]);
    assert_eq!(code(&out), 0);
    let text = stdout(&out);
    assert!(text.starts_with(&format!("csv-pii-scrub {} — scrub report", version())));
    assert!(text.contains("Mode         : mask"));
    assert!(text.contains("a***@b***.com"));
    assert_eq!(stderr(&out), "");
    assert!(fs::read_to_string(&out_path)
        .unwrap()
        .contains("a***@b***.com"));
}

#[test]
fn scrub_report_file_and_format_inference() {
    let dir = TempDir::new("scrubreport");
    let file = dir.write(
        "users.csv",
        "id,email,phone\n1,a@b.com,010-1111-2222\n2,clean,n/a\n",
    );
    let out_path = dir.path().join("out.csv");
    let report = dir.path().join("report.json");
    let out = run(&[
        "scrub",
        file.to_str().unwrap(),
        "-o",
        out_path.to_str().unwrap(),
        "--report",
        report.to_str().unwrap(),
    ]);
    assert_eq!(code(&out), 0);
    assert_eq!(stdout(&out), "");
    assert!(stderr(&out).contains(&format!("wrote {}", report.display())));
    let payload = json::parse(&fs::read_to_string(&report).unwrap()).unwrap();
    assert_eq!(
        payload.get("findings_replaced").unwrap(),
        &json::JsonValue::Int(2)
    );

    let md_report = dir.path().join("report.md");
    let out = run(&[
        "scrub",
        file.to_str().unwrap(),
        "-o",
        out_path.to_str().unwrap(),
        "--report",
        md_report.to_str().unwrap(),
        "--mode",
        "redact",
    ]);
    assert_eq!(code(&out), 0);
    assert!(fs::read_to_string(&md_report)
        .unwrap()
        .starts_with("# csv-pii-scrub scrub report"));

    let override_path = dir.path().join("report.txt");
    let out = run(&[
        "scrub",
        file.to_str().unwrap(),
        "-o",
        out_path.to_str().unwrap(),
        "--report",
        override_path.to_str().unwrap(),
        "--report-format",
        "json",
    ]);
    assert_eq!(code(&out), 0);
    let payload = json::parse(&fs::read_to_string(&override_path).unwrap()).unwrap();
    assert_eq!(payload.get("tool").unwrap().as_str(), Some("csv-pii-scrub"));
}

#[test]
fn scrub_hash_warns_without_salt() {
    let dir = TempDir::new("scrubwarn");
    let file = dir.write(
        "users.csv",
        "id,email,phone\n1,a@b.com,010-1111-2222\n2,clean,n/a\n",
    );
    let out_path = dir.path().join("out.csv");
    let out = run(&[
        "scrub",
        file.to_str().unwrap(),
        "-o",
        out_path.to_str().unwrap(),
        "--mode",
        "hash",
    ]);
    assert_eq!(code(&out), 0);
    assert!(stderr(&out).contains("warning: --mode hash without --salt"));
    assert!(stdout(&out).contains("not provided (empty key"));

    let out = run(&[
        "scrub",
        file.to_str().unwrap(),
        "-o",
        out_path.to_str().unwrap(),
        "--mode",
        "hash",
        "--salt",
        "pepper",
    ]);
    assert_eq!(code(&out), 0);
    assert!(!stderr(&out).contains("warning"));
    assert!(stdout(&out).contains("provided (not shown)"));
    assert!(!stdout(&out).contains("pepper"));
}

#[test]
fn scrub_errors_exit_2() {
    let dir = TempDir::new("scruberr");
    let sample = dir.write("users.csv", "id,email\n1,a@b.com\n");
    let notes = dir.write("notes.txt", "x");
    let out_csv = dir.path().join("o.csv");

    let out = run(&[
        "scrub",
        dir.path().join("missing.csv").to_str().unwrap(),
        "-o",
        out_csv.to_str().unwrap(),
    ]);
    assert_eq!(code(&out), 2);
    assert!(stderr(&out).contains("file not found"));

    let out = run(&[
        "scrub",
        notes.to_str().unwrap(),
        "-o",
        out_csv.to_str().unwrap(),
    ]);
    assert_eq!(code(&out), 2);
    assert!(stderr(&out).contains("unsupported file type"));

    let out = run(&[
        "scrub",
        sample.to_str().unwrap(),
        "-o",
        sample.to_str().unwrap(),
    ]);
    assert_eq!(code(&out), 2);
    assert!(stderr(&out).contains("must differ"));

    let out = run(&[
        "scrub",
        sample.to_str().unwrap(),
        "-o",
        dir.path().to_str().unwrap(),
        "--report",
        dir.path().to_str().unwrap(),
    ]);
    assert_eq!(code(&out), 2);
    assert!(stderr(&out).contains("cannot write"));
}

#[test]
fn help_and_usage_outputs() {
    let out = run(&["--help"]);
    assert_eq!(code(&out), 0);
    assert!(stdout(&out).contains("{scan,scrub,rules,version}"));
    let out = run(&["scan", "--help"]);
    assert_eq!(code(&out), 0);
    assert!(stdout(&out).contains("--fail-on-findings"));
    let out = run(&["--bogus"]);
    assert_eq!(code(&out), 2);
    assert!(stderr(&out).contains("unrecognized arguments"));
}
