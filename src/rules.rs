//! Built-in PII rules: regexes, checksum/format validators and human-readable metadata.

use std::sync::OnceLock;

use regex::Regex;

const DAYS_IN_MONTH: [u32; 12] = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];

pub type Validator = fn(&str) -> bool;

/// One compiled regex plus the boundary checks Python expressed with lookarounds.
///
/// The Rust `regex` crate has no lookbehind/lookahead, so a pattern is stored as a
/// regex for the value itself and optional excluded character classes checked
/// manually just before / after the match (`prefix_excluded` / `suffix_excluded`
/// hold the *body* of a character class, e.g. `A-Za-z0-9-`).
///
/// `capture_value` patterns (the generic `api_key=...` rule) match a wider span
/// (key + assignment + value) and take capture group 1 as the detected value.
pub struct Pattern {
    pub regex: Regex,
    pub capture_value: bool,
    pub prefix_excluded: Option<Regex>,
    pub suffix_excluded: Option<Regex>,
    pub validator: Option<Validator>,
}

impl Pattern {
    fn value_only(
        source: &str,
        prefix_excluded: Option<&str>,
        suffix_excluded: Option<&str>,
        validator: Option<Validator>,
    ) -> Pattern {
        let boundary =
            |body: &str| Regex::new(&format!(r"\A[{}]\z", body)).expect("boundary regex");
        Pattern {
            regex: Regex::new(source).expect("rule regex"),
            capture_value: false,
            prefix_excluded: prefix_excluded.map(boundary),
            suffix_excluded: suffix_excluded.map(boundary),
            validator,
        }
    }

    fn capturing(source: &str, validator: Option<Validator>) -> Pattern {
        Pattern {
            regex: Regex::new(source).expect("rule regex"),
            capture_value: true,
            prefix_excluded: None,
            suffix_excluded: None,
            validator,
        }
    }
}

pub struct Rule {
    pub name: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    /// "high" | "medium" | "low"
    pub severity: &'static str,
    pub masked_example: &'static str,
    /// Metadata shown by `rules` / `rules --format json` (None for regex-only rules).
    pub validator: Option<&'static str>,
    /// Higher wins when two matches start at the same offset with the same length.
    pub priority: i32,
    pub patterns: Vec<Pattern>,
}

/// Return True when `digits` (a string of decimal digits) passes the Luhn checksum.
pub fn luhn_valid(digits: &str) -> bool {
    if digits.is_empty() || !digits.chars().all(|c| c.is_numeric()) {
        return false;
    }
    let mut total: i64 = 0;
    for (index, ch) in digits.chars().rev().enumerate() {
        let mut value = ch as i64 - 48;
        if index % 2 == 1 {
            value *= 2;
            if value > 9 {
                value -= 9;
            }
        }
        total += value;
    }
    total % 10 == 0
}

/// 13–19 digits, first digit 2–9, not all identical, and Luhn checksum valid.
pub fn valid_card(value: &str) -> bool {
    let digits: String = value.chars().filter(|c| c.is_numeric()).collect();
    let count = digits.chars().count();
    if !(13..=19).contains(&count) {
        return false;
    }
    let first = digits.chars().next().unwrap();
    if !('2'..='9').contains(&first) {
        return false;
    }
    if digits.chars().all(|c| c == first) {
        return false;
    }
    luhn_valid(&digits)
}

/// Korean RRN shape: YYMMDD + hyphen/space + 7 digits, real calendar date, gender digit 1–8.
pub fn valid_rrn(value: &str) -> bool {
    let chars: Vec<char> = value.chars().collect();
    if chars.len() != 14 {
        return false;
    }
    if !(chars[6] == '-' || chars[6] == ' ') {
        return false;
    }
    if !chars[..6].iter().all(|c| c.is_ascii_digit())
        || !chars[7..].iter().all(|c| c.is_ascii_digit())
    {
        return false;
    }
    let digit = |c: char| c as u32 - '0' as u32;
    let yy = digit(chars[0]) * 10 + digit(chars[1]);
    let mm = digit(chars[2]) * 10 + digit(chars[3]);
    let dd = digit(chars[4]) * 10 + digit(chars[5]);
    if !(1..=12).contains(&mm) {
        return false;
    }
    // Only February's length depends on the year, so YY is enough to pick the leap rule.
    let year = if yy <= 26 { 2000 + yy } else { 1900 + yy };
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let max_day = DAYS_IN_MONTH[(mm - 1) as usize] + if mm == 2 && leap { 1 } else { 0 };
    if !(1..=max_day).contains(&dd) {
        return false;
    }
    ('1'..='8').contains(&chars[7])
}

/// A value assigned to `password=…` / `api_key=…`: needs letters and real variety.
pub fn valid_generic_secret(value: &str) -> bool {
    let has_alpha = value.chars().any(|c| c.is_alphabetic());
    let mut distinct: Vec<char> = Vec::new();
    for c in value.chars() {
        if !distinct.contains(&c) {
            distinct.push(c);
            if distinct.len() > 2 {
                break;
            }
        }
    }
    has_alpha && distinct.len() > 2
}

fn build_rules() -> Vec<Rule> {
    const EMAIL_RE: &str =
        r"[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)+[A-Za-z]{2,}";

    // Korean mobile (010/011/016-019) and landline/area-code numbers (02, 031-064, 070),
    // with "-", ".", space or no separator, plus +82 international forms.
    const PHONE_RE: &str = r"\+82[-. ]?0?(?:10|1[1-9]|2|[3-6]\d|70)[-. ]?\d{3,4}[-. ]?\d{4}|0(?:10|1[1-9]|2|[3-6]\d|70)[-. ]?\d{3,4}[-. ]?\d{4}";

    const RRN_RE: &str = r"\d{6}[- ]\d{7}";

    const CARD_RE: &str = r"\d{13,19}|\d{4}[ -]\d{4}[ -]\d{4}[ -]\d{4}|\d{4}[ -]\d{6}[ -]\d{5}";

    const IPV4_OCTET: &str = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)";
    let ipv4_re = format!(r"{}(?:\.{}){{3}}", IPV4_OCTET, IPV4_OCTET);

    let api_key_patterns = vec![
        // AWS access key id
        Pattern::value_only(
            r"(?:AKIA|ASIA|AIDA|AROA|AIPA|ANPA|ANVA)[A-Z0-9]{16}",
            Some("A-Z0-9"),
            Some("A-Z0-9"),
            None,
        ),
        // GitHub classic and fine-grained tokens
        Pattern::value_only(
            r"gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,}",
            Some("A-Za-z0-9_"),
            Some("A-Za-z0-9_"),
            None,
        ),
        // OpenAI / Anthropic style secret keys
        Pattern::value_only(
            r"sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}",
            Some("A-Za-z0-9_-"),
            Some("A-Za-z0-9_-"),
            None,
        ),
        // Slack tokens
        Pattern::value_only(
            r"xox[abprs]-[A-Za-z0-9-]{10,}",
            Some("A-Za-z0-9-"),
            Some("A-Za-z0-9-"),
            None,
        ),
        // Google API key
        Pattern::value_only(
            r"AIza[0-9A-Za-z_-]{35}",
            Some("A-Za-z0-9_-"),
            Some("A-Za-z0-9_-"),
            None,
        ),
        // Stripe secret/restricted keys
        Pattern::value_only(
            r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}",
            Some("A-Za-z0-9_"),
            Some("A-Za-z0-9_"),
            None,
        ),
        // Generic secret assignment: the key name and "=" stay, only the value is replaced.
        Pattern::capturing(
            r#"(?i)\b(?:api[_-]?key|apikey|secret|token|password|passwd|access[_-]?key|auth[_-]?token)\b['"]?[ \t]*[:=][ \t]*['"]?([A-Za-z0-9+/_.-]{16,})['"]?"#,
            Some(valid_generic_secret),
        ),
    ];

    vec![
        Rule {
            name: "email",
            title: "Email address",
            description: r#"Email addresses (local@domain.tld), including "+tag" locals and subdomains."#,
            severity: "medium",
            masked_example: "j***@e***.com",
            validator: None,
            priority: 30,
            patterns: vec![Pattern::value_only(EMAIL_RE, Some("A-Za-z0-9._%+-"), Some("A-Za-z0-9-"), None)],
        },
        Rule {
            name: "phone",
            title: "Korean phone number",
            description: "Korean phone numbers: mobile 010/011/016-019 and landline/area codes 02, 031-064, 070, with '-', '.', space or no separator, plus +82 international forms.",
            severity: "medium",
            masked_example: "***-****-5678",
            validator: None,
            priority: 20,
            patterns: vec![Pattern::value_only(PHONE_RE, Some(r"\d+"), Some(r"\d"), None)],
        },
        Rule {
            name: "kr_rrn",
            title: "Korean resident registration number",
            description: "Korean RRN: YYMMDD + hyphen/space + 7 digits. The date must be a real calendar date (month 01-12, day valid for that month) and the first of the 7 digits must be 1-8.",
            severity: "high",
            masked_example: "******-*******",
            validator: Some("kr_rrn_date"),
            priority: 60,
            patterns: vec![Pattern::value_only(RRN_RE, Some(r"\d"), Some(r"\d"), Some(valid_rrn))],
        },
        Rule {
            name: "card",
            title: "Payment card number",
            description: "Payment card numbers: 13-19 digits, written contiguous or grouped 4-4-4-4 / 4-6-5, first digit 2-9, not all identical digits, Luhn checksum valid.",
            severity: "high",
            masked_example: "****-****-****-0366",
            validator: Some("luhn"),
            priority: 50,
            patterns: vec![Pattern::value_only(CARD_RE, Some(r"\d-"), Some(r"\d-"), Some(valid_card))],
        },
        Rule {
            name: "ipv4",
            title: "IPv4 address",
            description: "IPv4 addresses (four octets, 0-255 each).",
            severity: "low",
            masked_example: "203.0.***.***",
            validator: None,
            priority: 10,
            patterns: vec![Pattern::value_only(&ipv4_re, Some(r"\d."), Some(r"\d."), None)],
        },
        Rule {
            name: "api_key",
            title: "API key / secret",
            description: "API keys and secrets: AWS access key id, GitHub token, OpenAI/Anthropic sk- key, Slack token, Google API key, Stripe key, or a 16+ character value assigned to api_key/secret/token/password.",
            severity: "high",
            masked_example: "AKI***MPLE",
            validator: Some("generic_secret"),
            priority: 40,
            patterns: api_key_patterns,
        },
    ]
}

/// Built-in rules in catalog order (`email`, `phone`, `kr_rrn`, `card`, `ipv4`, `api_key`).
pub fn rules() -> &'static [Rule] {
    static RULES: OnceLock<Vec<Rule>> = OnceLock::new();
    RULES.get_or_init(build_rules)
}

pub fn rule_by_name(name: &str) -> Option<&'static Rule> {
    rules().iter().find(|r| r.name == name)
}

/// Catalog position of a rule (used to order `by_rule` summaries deterministically).
pub fn rule_rank(name: &str) -> usize {
    rules()
        .iter()
        .position(|r| r.name == name)
        .unwrap_or(rules().len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_catalog_shape() {
        let names: Vec<&str> = rules().iter().map(|r| r.name).collect();
        assert_eq!(
            names,
            ["email", "phone", "kr_rrn", "card", "ipv4", "api_key"]
        );
        let severities: Vec<(&str, &str)> = rules().iter().map(|r| (r.name, r.severity)).collect();
        assert_eq!(
            severities,
            [
                ("email", "medium"),
                ("phone", "medium"),
                ("kr_rrn", "high"),
                ("card", "high"),
                ("ipv4", "low"),
                ("api_key", "high")
            ]
        );
        for rule in rules() {
            assert!(!rule.description.is_empty());
            assert!(!rule.masked_example.is_empty());
            assert!(!rule.title.is_empty());
            assert!(!rule.patterns.is_empty());
        }
    }

    #[test]
    fn luhn_cases() {
        for digits in [
            "4111111111111111",
            "79927398713",
            "5555555555554444",
            "378282246310005",
        ] {
            assert!(luhn_valid(digits));
        }
        for digits in [
            "4111111111111112",
            "79927398710",
            "1234567890123456",
            "",
            "abcd",
            "00a",
        ] {
            assert!(!luhn_valid(digits));
        }
    }

    #[test]
    fn card_cases() {
        for card in [
            "4532015112830366",
            "4532-0151-1283-0366",
            "4111 1111 1111 1111",
            "5555555555554444",
            "3782-822463-10005",
            "4111-1111-1111-1111",
        ] {
            assert!(valid_card(card), "{}", card);
        }
        for card in [
            "4111-1111-1111-1112",
            "1234567890123456",
            "411111111111",
            "41111111111111111111",
            "0000000000000000",
            "1111111111111111",
            "4111-1111-1111",
            "not-a-card",
        ] {
            assert!(!valid_card(card), "{}", card);
        }
    }

    #[test]
    fn rrn_cases() {
        for rrn in [
            "900101-1234567",
            "850512 2345678",
            "000229-1234567",
            "760228-1456789",
            "991231-8765432",
        ] {
            assert!(valid_rrn(rrn), "{}", rrn);
        }
        for rrn in [
            "991332-1234567",
            "900230-1234567",
            "990229-1234567",
            "901301-1234567",
            "900101-0234567",
            "900101-9234567",
            "900101-123456",
            "9001011234567",
            "900101-12345a7",
        ] {
            assert!(!valid_rrn(rrn), "{}", rrn);
        }
    }

    #[test]
    fn generic_secret_cases() {
        assert!(valid_generic_secret("Abcdefghij123456"));
        assert!(valid_generic_secret("correcthorsebatterystaple"));
        assert!(!valid_generic_secret("1234567890123456"));
        assert!(!valid_generic_secret("aaaaaaaaaaaaaaaa"));
    }
}
