use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use csv_pii_scrub::files::{scan_paths, scrub_path, ScanReport};
use csv_pii_scrub::json;
use csv_pii_scrub::report::{
    infer_report_format, render_rules, render_rules_json, render_rules_text, render_scan,
    render_scan_json, render_scan_markdown, render_scan_text, render_scrub, render_scrub_json,
    render_scrub_markdown, render_scrub_text, rules_to_dict, scan_to_dict, scrub_to_dict,
};
use csv_pii_scrub::rules::rules;

static COUNTER: AtomicUsize = AtomicUsize::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "csv_pii_scrub_report_{}_{}_{}",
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

    fn write(&self, name: &str, text: &str) -> String {
        let p = self.path.join(name);
        fs::write(&p, text).unwrap();
        p.to_str().unwrap().to_string()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn files_fixture() -> (TempDir, String, String, String) {
    let dir = TempDir::new("files");
    let users = dir.write(
        "users.csv",
        "id,email,phone\n1,a@b.com,010-1111-2222\n2,clean,n/a\n",
    );
    let events = dir.write(
        "events.jsonl",
        "{\"event\": \"ping\", \"ip\": \"203.0.113.9\"}\n",
    );
    let clean = dir.write("clean.csv", "id,name\n1,Alice\n");
    (dir, users, events, clean)
}

#[test]
fn scan_to_dict_and_json() {
    let (_dir, users, events, _clean) = files_fixture();
    let report = scan_paths(&[users, events]).unwrap();
    let payload = json::parse(&render_scan_json(&report, "0.1.0")).unwrap();
    assert_eq!(payload, scan_to_dict(&report, "0.1.0"));
    assert_eq!(payload.get("tool").unwrap().as_str(), Some("csv-pii-scrub"));
    assert_eq!(payload.get("version").unwrap().as_str(), Some("0.1.0"));
    let totals = payload.get("totals").unwrap();
    assert_eq!(totals.get("files").unwrap(), &json::JsonValue::Int(2));
    assert_eq!(totals.get("records").unwrap(), &json::JsonValue::Int(3));
    assert_eq!(
        totals.get("values_scanned").unwrap(),
        &json::JsonValue::Int(8)
    );
    assert_eq!(totals.get("findings").unwrap(), &json::JsonValue::Int(3));
    let files = match payload.get("files").unwrap() {
        json::JsonValue::Array(items) => items,
        _ => panic!("files"),
    };
    assert_eq!(files[0].get("kind").unwrap().as_str(), Some("csv"));
    assert_eq!(files[0].get("findings").unwrap(), &json::JsonValue::Int(2));
    assert_eq!(files[1].get("kind").unwrap().as_str(), Some("jsonl"));
    assert_eq!(files[1].get("findings").unwrap(), &json::JsonValue::Int(1));
    assert_eq!(
        payload.get("by_rule").unwrap(),
        &json::JsonValue::Object(vec![
            ("email".to_string(), json::JsonValue::Int(1)),
            ("phone".to_string(), json::JsonValue::Int(1)),
            ("ipv4".to_string(), json::JsonValue::Int(1)),
        ])
    );
    let findings = match payload.get("findings").unwrap() {
        json::JsonValue::Array(items) => items,
        _ => panic!("findings"),
    };
    let first = &findings[0];
    assert_eq!(
        first.get("preview").unwrap().as_str(),
        Some("a***@b***.com")
    );
    let keys: Vec<&str> = match first {
        json::JsonValue::Object(entries) => entries.iter().map(|(k, _)| k.as_str()).collect(),
        _ => panic!("finding"),
    };
    assert_eq!(
        keys,
        vec!["file", "line", "location", "rule", "severity", "preview"]
    );
}

#[test]
fn scan_text_report() {
    let (_dir, users, events, _clean) = files_fixture();
    let report = scan_paths(&[users.clone(), events.clone()]).unwrap();
    let text = render_scan_text(&report, "0.1.0");
    assert!(text.starts_with("csv-pii-scrub 0.1.0 — PII scan report\n"));
    assert!(text.contains("Files scanned : 2\n"));
    assert!(text.contains("Records       : 3\n"));
    assert!(text.contains("Values scanned: 8\n"));
    assert!(text.contains("Findings      : 3\n"));
    assert!(text.contains("Per file") && text.contains("Findings by rule"));
    assert!(text.contains("Findings (previews are masked — raw values are never printed)"));
    assert!(text.contains("a***@b***.com"));
    assert!(text.contains("203.0.***.***"));
    for raw in ["a@b.com", "010-1111-2222", "203.0.113.9"] {
        assert!(!text.contains(raw));
    }
    assert_eq!(
        render_scan_text(&scan_paths(&[users, events]).unwrap(), "0.1.0"),
        text
    );
}

#[test]
fn scan_text_report_no_findings() {
    let (_dir, _users, _events, clean) = files_fixture();
    let text = render_scan_text(&scan_paths(&[clean]).unwrap(), "0.1.0");
    assert!(text.contains("Findings      : 0\n"));
    assert!(text.contains("No PII-like values detected."));
    assert!(!text.contains("Findings by rule"));
}

#[test]
fn scan_markdown_report() {
    let (_dir, users, events, clean) = files_fixture();
    let md = render_scan_markdown(&scan_paths(&[users, events]).unwrap(), "0.1.0");
    assert!(md.starts_with("# csv-pii-scrub scan report\n"));
    assert!(md.contains("**3 findings** across **2 files** (3 records, 8 values scanned)"));
    assert!(md.contains("| File | Kind | Records | Values | Findings |"));
    assert!(md.contains("| `email` | medium | 1 |"));
    assert!(md.contains("| `ipv4` | low | 1 |"));
    assert!(md.contains("| Masked preview |"));
    assert!(md.contains("`a***@b***.com`"));
    assert!(md.contains(
        "<sub>Previews are masked — raw values are never included in this report.</sub>"
    ));
    for raw in ["a@b.com", "010-1111-2222", "203.0.113.9"] {
        assert!(!md.contains(raw));
    }
    let clean_md = render_scan_markdown(&scan_paths(&[clean]).unwrap(), "0.1.0");
    assert!(clean_md.contains("No PII-like values detected."));
    assert!(!clean_md.contains("## Findings by rule"));
}

#[test]
fn scan_dispatch_and_bad_format() {
    let (_dir, users, _events, _clean) = files_fixture();
    let report = scan_paths(&[users]).unwrap();
    assert_eq!(
        render_scan(&report, "0.1.0", "text").unwrap(),
        render_scan_text(&report, "0.1.0")
    );
    assert_eq!(
        render_scan(&report, "0.1.0", "json").unwrap(),
        render_scan_json(&report, "0.1.0")
    );
    assert_eq!(
        render_scan(&report, "0.1.0", "markdown").unwrap(),
        render_scan_markdown(&report, "0.1.0")
    );
    assert!(render_scan(&report, "0.1.0", "yaml").is_err());
}

#[test]
fn scrub_reports_for_each_mode() {
    let (dir, users, _events, _clean) = files_fixture();
    let mask = scrub_path(
        &users,
        dir.path().join("mask.csv").to_str().unwrap(),
        "mask",
        "",
    )
    .unwrap();
    let text = render_scrub_text(&mask, "0.1.0");
    assert!(text.starts_with("csv-pii-scrub 0.1.0 — scrub report\n"));
    assert!(text.contains("(csv, 2 records, 6 values)"));
    assert!(text.contains("Mode         : mask\n"));
    assert!(text.contains("Salt         : n/a\n"));
    assert!(text.contains("Findings     : 2 replaced\n"));
    assert!(text.contains("a***@b***.com"));
    for raw in ["a@b.com", "010-1111-2222"] {
        assert!(!text.contains(raw));
    }

    let hashed = scrub_path(
        &users,
        dir.path().join("hash.csv").to_str().unwrap(),
        "hash",
        "demo-salt",
    )
    .unwrap();
    let hash_text = render_scrub_text(&hashed, "0.1.0");
    assert!(hash_text.contains("Mode         : hash\n"));
    assert!(hash_text.contains("Salt         : provided (not shown)\n"));
    assert!(!hash_text.contains("demo-salt"));

    let no_salt = scrub_path(
        &users,
        dir.path().join("nosalt.csv").to_str().unwrap(),
        "hash",
        "",
    )
    .unwrap();
    assert!(render_scrub_text(&no_salt, "0.1.0").contains(
        "Salt         : not provided (empty key — use --salt for real pseudonymization)\n"
    ));

    let redacted = scrub_path(
        &users,
        dir.path().join("redact.csv").to_str().unwrap(),
        "redact",
        "",
    )
    .unwrap();
    assert!(fs::read_to_string(dir.path().join("redact.csv"))
        .unwrap()
        .contains("[REDACTED:email]"));
    assert!(render_scrub_text(&redacted, "0.1.0").contains("Mode         : redact\n"));

    let md = render_scrub_markdown(&mask, "0.1.0");
    assert!(md.starts_with("# csv-pii-scrub scrub report\n"));
    assert!(md.contains("**2 findings replaced**"));
    assert!(md.contains("| Salt | n/a |"));
    assert!(md.contains("| `email` | medium | 1 |"));
    assert!(md.contains("a***@b***.com"));

    let payload = json::parse(&render_scrub_json(&hashed, "0.1.0")).unwrap();
    assert_eq!(payload, scrub_to_dict(&hashed, "0.1.0"));
    assert_eq!(payload.get("mode").unwrap().as_str(), Some("hash"));
    assert_eq!(
        payload.get("salt_provided").unwrap(),
        &json::JsonValue::Bool(true)
    );
    assert_eq!(payload.get("records").unwrap(), &json::JsonValue::Int(2));
    assert_eq!(
        payload.get("values_scanned").unwrap(),
        &json::JsonValue::Int(6)
    );
    assert_eq!(
        payload.get("findings_replaced").unwrap(),
        &json::JsonValue::Int(2)
    );
    assert_eq!(
        payload.get("by_rule").unwrap(),
        &json::JsonValue::Object(vec![
            ("email".to_string(), json::JsonValue::Int(1)),
            ("phone".to_string(), json::JsonValue::Int(1)),
        ])
    );
}

#[test]
fn scrub_reports_with_zero_findings() {
    let (dir, _users, _events, clean) = files_fixture();
    let result = scrub_path(
        &clean,
        dir.path().join("clean-out.csv").to_str().unwrap(),
        "mask",
        "",
    )
    .unwrap();
    let text = render_scrub_text(&result, "0.1.0");
    assert!(text.contains("Findings     : 0 replaced"));
    assert!(text.contains("No PII-like values replaced — the output is an unchanged copy."));
    assert!(!text.contains("Findings by rule"));
    let md = render_scrub_markdown(&result, "0.1.0");
    assert!(md.contains("No PII-like values replaced — the output is an unchanged copy."));
    let payload = json::parse(&render_scrub_json(&result, "0.1.0")).unwrap();
    assert_eq!(
        payload.get("findings_replaced").unwrap(),
        &json::JsonValue::Int(0)
    );
    assert_eq!(
        payload.get("findings").unwrap(),
        &json::JsonValue::Array(vec![])
    );
    assert_eq!(
        payload.get("by_rule").unwrap(),
        &json::JsonValue::Object(vec![])
    );
}

#[test]
fn scrub_dispatch_and_bad_format() {
    let (dir, users, _events, _clean) = files_fixture();
    let result = scrub_path(
        &users,
        dir.path().join("o.csv").to_str().unwrap(),
        "mask",
        "",
    )
    .unwrap();
    assert_eq!(
        render_scrub(&result, "0.1.0", "text").unwrap(),
        render_scrub_text(&result, "0.1.0")
    );
    assert_eq!(
        render_scrub(&result, "0.1.0", "json").unwrap(),
        render_scrub_json(&result, "0.1.0")
    );
    assert_eq!(
        render_scrub(&result, "0.1.0", "markdown").unwrap(),
        render_scrub_markdown(&result, "0.1.0")
    );
    assert!(render_scrub(&result, "0.1.0", "html").is_err());
}

#[test]
fn infer_report_format_cases() {
    for (filename, expected) in [
        ("report.json", "json"),
        ("REPORT.JSON", "json"),
        ("report.md", "markdown"),
        ("report.markdown", "markdown"),
        ("report.txt", "text"),
        ("report", "text"),
    ] {
        assert_eq!(infer_report_format(filename), expected, "{}", filename);
    }
}

#[test]
fn render_empty_scan_report() {
    let text = render_scan_text(&ScanReport::default(), "0.1.0");
    assert!(text.contains("Files scanned : 0"));
    assert!(text.contains("No PII-like values detected."));
    assert_eq!(
        scan_to_dict(&ScanReport::default(), "0.1.0")
            .get("totals")
            .unwrap()
            .get("findings")
            .unwrap(),
        &json::JsonValue::Int(0)
    );
}

#[test]
fn rules_outputs() {
    let text = render_rules_text("0.1.0");
    assert!(text.starts_with("csv-pii-scrub 0.1.0 — built-in rules\n"));
    for rule in rules() {
        assert!(text.contains(&format!("[{}] severity: {}", rule.name, rule.severity)));
        assert!(text.contains(rule.masked_example));
    }
    assert!(text.contains("Modes") && text.contains("redact - \"[REDACTED:<rule>]\""));

    let payload = json::parse(&render_rules_json("0.1.0")).unwrap();
    assert_eq!(payload, rules_to_dict("0.1.0"));
    let rule_items = match payload.get("rules").unwrap() {
        json::JsonValue::Array(items) => items,
        _ => panic!("rules"),
    };
    let names: Vec<&str> = rule_items
        .iter()
        .map(|r| r.get("name").unwrap().as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        vec!["email", "phone", "kr_rrn", "card", "ipv4", "api_key"]
    );
    let api_key = rule_items
        .iter()
        .find(|r| r.get("name").unwrap().as_str() == Some("api_key"))
        .unwrap();
    assert_eq!(
        api_key.get("validator").unwrap().as_str(),
        Some("generic_secret")
    );
    assert_eq!(api_key.get("severity").unwrap().as_str(), Some("high"));
    let email = rule_items
        .iter()
        .find(|r| r.get("name").unwrap().as_str() == Some("email"))
        .unwrap();
    assert_eq!(email.get("validator").unwrap(), &json::JsonValue::Null);

    assert_eq!(render_rules("0.1.0", "text").unwrap(), text);
    assert_eq!(
        render_rules("0.1.0", "json").unwrap(),
        render_rules_json("0.1.0")
    );
    assert!(render_rules("0.1.0", "markdown").is_err());
}
