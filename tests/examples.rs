use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use csv_pii_scrub::csv::CsvReader;
use csv_pii_scrub::detect::detect;
use csv_pii_scrub::files::{scan_paths, scrub_path};
use csv_pii_scrub::json::{self, JsonValue};
use csv_pii_scrub::mask::hash_value;
use csv_pii_scrub::report::render_scan_text;
use csv_pii_scrub::rules::rules;

const OUTPUTS: [&str; 8] = [
    "scan.txt",
    "scan.md",
    "scan.json",
    "scrubbed_users.csv",
    "scrubbed_events.jsonl",
    "scrub_report_users.txt",
    "scrub_report_events.txt",
    "rules.txt",
];

fn examples_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("examples")
}

fn read_example(name: &str) -> String {
    fs::read_to_string(examples_dir().join(name)).unwrap()
}

fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

fn demo_out_dir() -> PathBuf {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let path =
        std::env::temp_dir().join(format!("csv_pii_scrub_demo_{}_{}", std::process::id(), n));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).unwrap();
    path
}

fn run_demo(out_dir: &Path) -> std::process::Output {
    Command::new("bash")
        .arg(examples_dir().join("run_demo.sh"))
        .env("CSV_PII_SCRUB_DEMO_OUT", out_dir)
        .env("CSV_PII_SCRUB_BIN", env!("CARGO_BIN_EXE_csv-pii-scrub"))
        .output()
        .unwrap()
}

fn raw_sample_values() -> BTreeSet<String> {
    let mut raws: BTreeSet<String> = BTreeSet::new();
    let csv_text = read_example("sample_users.csv");
    let mut reader = CsvReader::new(csv_text.as_bytes(), b',');
    let _header = reader.next_record().unwrap().unwrap();
    while let Some(rec) = reader.next_record().unwrap() {
        for cell in rec.fields {
            for item in detect(&cell) {
                raws.insert(item.value);
            }
        }
    }
    fn walk(value: &JsonValue, raws: &mut BTreeSet<String>) {
        match value {
            JsonValue::Str(text) => {
                for item in detect(text) {
                    raws.insert(item.value);
                }
            }
            JsonValue::Object(entries) => {
                for (_, item) in entries {
                    walk(item, raws);
                }
            }
            JsonValue::Array(items) => {
                for item in items {
                    walk(item, raws);
                }
            }
            _ => {}
        }
    }
    for line in read_example("sample_events.jsonl").lines() {
        if !line.trim().is_empty() {
            walk(&json::parse(line).unwrap(), &mut raws);
        }
    }
    raws
}

#[test]
fn run_demo_reproduces_committed_examples() {
    let out_dir = demo_out_dir();
    let result = run_demo(&out_dir);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(String::from_utf8_lossy(&result.stdout).contains("examples regenerated"));
    for name in OUTPUTS {
        let fresh = fs::read_to_string(out_dir.join(name)).unwrap();
        let committed = read_example(name);
        assert_eq!(
            fresh, committed,
            "{} is stale — rerun examples/run_demo.sh",
            name
        );
    }
    let _ = fs::remove_dir_all(&out_dir);
}

#[test]
fn committed_outputs_contain_no_raw_pii() {
    let raws = raw_sample_values();
    assert!(raws.len() >= 30);
    for name in OUTPUTS {
        let text = read_example(name);
        for raw in &raws {
            assert!(
                !text.contains(raw.as_str()),
                "{} leaks raw value {:?}",
                name,
                raw
            );
        }
    }
}

#[test]
fn committed_outputs_do_not_leak_machine_paths() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .to_string_lossy()
        .to_string();
    for name in OUTPUTS {
        let text = read_example(name);
        assert!(!text.contains("/tmp"), "{} leaks a temp path", name);
        assert!(!text.contains(&root), "{} leaks the repository path", name);
    }
}

#[test]
fn committed_scan_json() {
    let payload = json::parse(&read_example("scan.json")).unwrap();
    assert_eq!(payload.get("tool").unwrap().as_str(), Some("csv-pii-scrub"));
    assert_eq!(payload.get("version").unwrap().as_str(), Some(version()));
    let totals = payload.get("totals").unwrap();
    assert_eq!(totals.get("files").unwrap(), &JsonValue::Int(2));
    assert_eq!(totals.get("records").unwrap(), &JsonValue::Int(14));
    assert_eq!(totals.get("values_scanned").unwrap(), &JsonValue::Int(102));
    assert_eq!(totals.get("findings").unwrap(), &JsonValue::Int(51));

    let files = match payload.get("files").unwrap() {
        JsonValue::Array(items) => items,
        _ => panic!("files"),
    };
    assert_eq!(files.len(), 2);
    assert_eq!(
        files[0].get("path").unwrap().as_str(),
        Some("examples/sample_users.csv")
    );
    assert_eq!(files[0].get("kind").unwrap().as_str(), Some("csv"));
    assert_eq!(files[0].get("records").unwrap(), &JsonValue::Int(8));
    assert_eq!(files[0].get("values_scanned").unwrap(), &JsonValue::Int(64));
    assert_eq!(files[0].get("findings").unwrap(), &JsonValue::Int(31));
    assert_eq!(
        files[1].get("path").unwrap().as_str(),
        Some("examples/sample_events.jsonl")
    );
    assert_eq!(files[1].get("kind").unwrap().as_str(), Some("jsonl"));
    assert_eq!(files[1].get("records").unwrap(), &JsonValue::Int(6));
    assert_eq!(files[1].get("values_scanned").unwrap(), &JsonValue::Int(38));
    assert_eq!(files[1].get("findings").unwrap(), &JsonValue::Int(20));

    assert_eq!(
        payload.get("by_rule").unwrap(),
        &JsonValue::Object(vec![
            ("email".to_string(), JsonValue::Int(11)),
            ("phone".to_string(), JsonValue::Int(11)),
            ("kr_rrn".to_string(), JsonValue::Int(6)),
            ("card".to_string(), JsonValue::Int(5)),
            ("ipv4".to_string(), JsonValue::Int(10)),
            ("api_key".to_string(), JsonValue::Int(8)),
        ])
    );

    let findings = match payload.get("findings").unwrap() {
        JsonValue::Array(items) => items,
        _ => panic!("findings"),
    };
    assert_eq!(findings.len(), 51);
    let first = &findings[0];
    assert_eq!(
        first.get("file").unwrap().as_str(),
        Some("examples/sample_users.csv")
    );
    assert_eq!(first.get("line").unwrap(), &JsonValue::Int(2));
    assert_eq!(first.get("location").unwrap().as_str(), Some("email"));
    assert_eq!(first.get("rule").unwrap().as_str(), Some("email"));
    assert_eq!(first.get("severity").unwrap().as_str(), Some("medium"));
    assert_eq!(
        first.get("preview").unwrap().as_str(),
        Some("m***@e***.com")
    );

    for line in [5, 8] {
        let rows: Vec<&JsonValue> = findings
            .iter()
            .filter(|f| {
                f.get("file").unwrap().as_str() == Some("examples/sample_users.csv")
                    && f.get("line").unwrap() == &JsonValue::Int(line)
            })
            .collect();
        assert!(rows.is_empty(), "line {} should have no findings", line);
    }
    let detail_rules: Vec<&str> = findings
        .iter()
        .filter(|f| {
            f.get("file").unwrap().as_str() == Some("examples/sample_events.jsonl")
                && f.get("location").unwrap().as_str() == Some("details[0].text")
        })
        .map(|f| f.get("rule").unwrap().as_str().unwrap())
        .collect();
    assert_eq!(detail_rules, vec!["api_key", "api_key", "api_key"]);
    assert!(findings
        .iter()
        .all(|f| !f.get("preview").unwrap().as_str().unwrap().is_empty()));
}

#[test]
fn committed_scan_text_and_markdown() {
    let text = read_example("scan.txt");
    assert!(text.contains("Files scanned : 2"));
    assert!(text.contains("Records       : 14"));
    assert!(text.contains("Values scanned: 102"));
    assert!(text.contains("Findings      : 51"));
    assert!(text.contains("Findings (previews are masked — raw values are never printed)"));
    assert!(text.contains("examples/sample_events.jsonl"));

    let md = read_example("scan.md");
    assert!(md.starts_with("# csv-pii-scrub scan report"));
    assert!(md.contains("**51 findings** across **2 files** (14 records, 102 values scanned)"));
    assert!(md.contains("| `examples/sample_users.csv` | csv | 8 | 64 | 31 |"));
    assert!(md.contains("| `examples/sample_events.jsonl` | jsonl | 6 | 38 | 20 |"));
}

#[test]
fn committed_scrubbed_users_csv() {
    let raw_text = read_example("scrubbed_users.csv");
    assert!(raw_text.contains("\"Choi, Daeun\""));
    assert!(raw_text.contains("\"note: \"\"legacy\"\" import, recheck\""));
    assert!(raw_text
        .contains("\"legacy row: Luhn-invalid card, invalid RRN month and a non-IP on purpose\""));

    let mut reader = CsvReader::new(raw_text.as_bytes(), b',');
    let mut rows: Vec<Vec<String>> = Vec::new();
    while let Some(rec) = reader.next_record().unwrap() {
        rows.push(rec.fields);
    }
    assert_eq!(
        rows[0],
        vec![
            "user_id",
            "name",
            "email",
            "phone",
            "resident_id",
            "card",
            "last_ip",
            "notes"
        ]
    );
    assert_eq!(
        rows[1],
        vec![
            "1",
            "Kim Minsu",
            "m***@e***.com",
            "***-****-5678",
            "******-*******",
            "****-****-****-0366",
            "203.0.***.***",
            "prefers email contact"
        ]
    );
    assert_eq!(rows[4][5], "4111-1111-1111-1112");
    assert_eq!(rows[4][4], "991332-1234567");
    assert_eq!(rows[4][6], "256.1.1.1");
    assert_eq!(
        rows[5][7],
        "Call ***-****-5678 or write j***@e***.net about the refund"
    );
    assert_eq!(rows[6][7], "rotate api_key=sk-***abcd and AKI***MPLE");
    assert_eq!(
        rows[7][7],
        "order ORD-20261230-0001 paid 1,250,000 KRW on 2026-12-30"
    );
    assert_eq!(rows[8][1], "Choi, Daeun");
    assert_eq!(rows[8][7], "note: \"legacy\" import, recheck");
    assert_eq!(rows.len(), 9);
}

#[test]
fn committed_scrubbed_events_jsonl() {
    let text = read_example("scrubbed_events.jsonl");
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 6);
    let records: Vec<JsonValue> = lines.iter().map(|l| json::parse(l).unwrap()).collect();

    let first = &records[0];
    assert_eq!(first.get("event").unwrap().as_str(), Some("login"));
    assert_eq!(
        first.get("user").unwrap().get("id").unwrap(),
        &JsonValue::Int(1)
    );
    assert_eq!(
        first.get("user").unwrap().get("email").unwrap().as_str(),
        Some(hash_value("email", "minsu.kim@example.com", "demo-salt").as_str())
    );
    assert_eq!(
        first.get("user").unwrap().get("email").unwrap().as_str(),
        Some("email_0f130c1c467ff321")
    );
    assert_eq!(
        first.get("user").unwrap().get("phone").unwrap().as_str(),
        Some("phone_b130e80ec41a0225")
    );
    assert_eq!(
        first.get("ip").unwrap().as_str(),
        Some("ipv4_0f80563154d8c1cc")
    );
    assert_eq!(
        first.get("at").unwrap().as_str(),
        Some("2026-12-30T08:15:00Z")
    );

    let profile = records[2].get("user").unwrap().get("profile").unwrap();
    assert_eq!(
        profile.get("resident_id").unwrap().as_str(),
        Some(hash_value("kr_rrn", "850512-2345678", "demo-salt").as_str())
    );
    assert!(profile
        .get("card")
        .unwrap()
        .as_str()
        .unwrap()
        .starts_with("card_"));
    let phones = match profile.get("phones").unwrap() {
        JsonValue::Array(items) => items,
        _ => panic!("phones"),
    };
    assert!(phones
        .iter()
        .all(|p| p.as_str().unwrap().starts_with("phone_")));

    let text4 = records[3]
        .get("details")
        .unwrap()
        .get_element(0)
        .unwrap()
        .get("text")
        .unwrap()
        .as_str()
        .unwrap();
    assert!(text4.starts_with("rotate api_key_") && text4.matches("api_key_").count() == 3);
    assert_eq!(
        text4,
        "rotate api_key_f9e2cde15a651176, api_key_14c4f2432d915ccf and api_key_14eefbfa1245e2b0"
    );
    let score_obj = records[3].get("details").unwrap().get_element(1).unwrap();
    assert_eq!(score_obj.get("field").unwrap().as_str(), Some("score"));
    assert_eq!(score_obj.get("value").unwrap(), &JsonValue::Int(42));
    assert_eq!(
        records[3].get("actor").unwrap().get("email").unwrap(),
        &JsonValue::Null
    );

    let original_last = read_example("sample_events.jsonl")
        .lines()
        .nth(5)
        .unwrap()
        .to_string();
    assert_eq!(lines[5], original_last);
    assert_eq!(records[5].get("latency_ms").unwrap(), &JsonValue::Int(12));
    assert_eq!(
        records[5].get("id").unwrap().as_str(),
        Some("ORD-20261230-0001")
    );
}

trait GetElement {
    fn get_element(&self, index: usize) -> Option<&JsonValue>;
}

impl GetElement for JsonValue {
    fn get_element(&self, index: usize) -> Option<&JsonValue> {
        match self {
            JsonValue::Array(items) => items.get(index),
            _ => None,
        }
    }
}

#[test]
fn scrubbed_outputs_rescan_clean() {
    let dir = demo_out_dir();
    let users = examples_dir().join("scrubbed_users.csv");
    let events = examples_dir().join("scrubbed_events.jsonl");
    let report = scan_paths(&[
        users.to_str().unwrap().to_string(),
        events.to_str().unwrap().to_string(),
    ])
    .unwrap();
    assert_eq!(report.total_findings(), 0);
    assert_eq!(report.total_records(), 14);

    let users_out = dir.join("u.csv");
    let events_out = dir.join("e.jsonl");
    scrub_path(
        examples_dir().join("sample_users.csv").to_str().unwrap(),
        users_out.to_str().unwrap(),
        "mask",
        "",
    )
    .unwrap();
    scrub_path(
        examples_dir().join("sample_events.jsonl").to_str().unwrap(),
        events_out.to_str().unwrap(),
        "hash",
        "demo-salt",
    )
    .unwrap();
    assert_eq!(
        fs::read(&users_out).unwrap(),
        fs::read(examples_dir().join("scrubbed_users.csv")).unwrap()
    );
    assert_eq!(
        fs::read(&events_out).unwrap(),
        fs::read(examples_dir().join("scrubbed_events.jsonl")).unwrap()
    );

    let other = dir.join("other.jsonl");
    scrub_path(
        examples_dir().join("sample_events.jsonl").to_str().unwrap(),
        other.to_str().unwrap(),
        "hash",
        "other-salt",
    )
    .unwrap();
    assert_ne!(
        fs::read(&other).unwrap(),
        fs::read(examples_dir().join("scrubbed_events.jsonl")).unwrap()
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn committed_scrub_reports_and_rules() {
    let users = read_example("scrub_report_users.txt");
    assert!(users.contains("Input        : examples/sample_users.csv (csv, 8 records, 64 values)"));
    assert!(users.contains("Output       : examples/scrubbed_users.csv"));
    assert!(users.contains("Mode         : mask"));
    assert!(users.contains("Salt         : n/a"));
    assert!(users.contains("Findings     : 31 replaced"));

    let events = read_example("scrub_report_events.txt");
    assert!(events
        .contains("Input        : examples/sample_events.jsonl (jsonl, 6 records, 38 values)"));
    assert!(events.contains("Mode         : hash"));
    assert!(events.contains("Salt         : provided (not shown)"));
    assert!(events.contains("Findings     : 20 replaced"));
    assert!(!events.contains("demo-salt"));

    let rules_text = read_example("rules.txt");
    for rule in rules() {
        assert!(rules_text.contains(&format!("[{}] severity: {}", rule.name, rule.severity)));
        assert!(rules_text.contains(rule.masked_example));
    }
    // smoke: rendering the committed scan report shows the tool version
    let scan = render_scan_text(&scan_paths(&[]).unwrap(), version());
    assert!(scan.contains(version()));
}
