//! Match text against every rule, resolve overlaps, and scrub detected spans.

use regex::Regex;

use crate::mask::{mask_value, replace_value};
use crate::rules::rules;

/// One detected span. `value` is the raw match and must never reach a report.
#[derive(Clone)]
pub struct Detected {
    pub rule: &'static str,
    pub severity: &'static str,
    pub start: usize,
    pub end: usize,
    pub value: String,
    pub priority: i32,
}

impl std::fmt::Debug for Detected {
    /// Raw matched values are excluded from Debug output, like the Python dataclass `repr`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Detected")
            .field("rule", &self.rule)
            .field("severity", &self.severity)
            .field("start", &self.start)
            .field("end", &self.end)
            .field("preview", &self.preview())
            .finish()
    }
}

impl Detected {
    pub fn preview(&self) -> String {
        mask_value(self.rule, &self.value)
    }
}

fn boundary_ok(excluded: &Option<Regex>, ch: Option<char>) -> bool {
    match (excluded, ch) {
        (Some(re), Some(c)) => {
            let mut buf = [0u8; 4];
            let s = c.encode_utf8(&mut buf);
            !re.is_match(s)
        }
        _ => true,
    }
}

fn next_boundary(text: &str, start: usize) -> usize {
    match text[start..].chars().next() {
        Some(c) => start + c.len_utf8(),
        None => text.len() + 1,
    }
}

/// Return non-overlapping detections ordered by position.
///
/// When candidates overlap, the one that starts first wins; at the same start, the longer match,
/// then the higher-priority rule. This keeps a card number from also being reported as a phone
/// number and stops the generic secret rule from duplicating a specific API-key match.
pub fn detect(text: &str) -> Vec<Detected> {
    if text.is_empty() {
        return Vec::new();
    }
    let mut candidates: Vec<Detected> = Vec::new();
    for rule in rules() {
        for pattern in &rule.patterns {
            if pattern.capture_value {
                let mut pos = 0usize;
                while pos <= text.len() {
                    let Some(caps) = pattern.regex.captures_at(text, pos) else {
                        break;
                    };
                    let Some(whole) = caps.get(0) else { break };
                    let next_pos = if whole.end() > pos {
                        whole.end()
                    } else {
                        next_boundary(text, whole.start())
                    };
                    if let Some(v) = caps.get(1) {
                        let value = v.as_str();
                        let valid = !value.is_empty()
                            && pattern.validator.map_or(true, |check| check(value));
                        if valid {
                            candidates.push(Detected {
                                rule: rule.name,
                                severity: rule.severity,
                                start: v.start(),
                                end: v.end(),
                                value: value.to_string(),
                                priority: rule.priority,
                            });
                        }
                    }
                    pos = next_pos;
                }
            } else {
                let mut pos = 0usize;
                while pos <= text.len() {
                    let Some(m) = pattern.regex.find_at(text, pos) else {
                        break;
                    };
                    let (s, e) = (m.start(), m.end());
                    let value = m.as_str();
                    let before = text[..s].chars().next_back();
                    let after = text[e..].chars().next();
                    let valid = !value.is_empty()
                        && boundary_ok(&pattern.prefix_excluded, before)
                        && boundary_ok(&pattern.suffix_excluded, after)
                        && pattern.validator.map_or(true, |check| check(value));
                    if valid {
                        candidates.push(Detected {
                            rule: rule.name,
                            severity: rule.severity,
                            start: s,
                            end: e,
                            value: value.to_string(),
                            priority: rule.priority,
                        });
                        pos = if e > pos { e } else { next_boundary(text, s) };
                    } else {
                        pos = next_boundary(text, s);
                    }
                }
            }
        }
    }
    candidates.sort_by(|a, b| {
        a.start
            .cmp(&b.start)
            .then_with(|| (b.end - b.start).cmp(&(a.end - a.start)))
            .then_with(|| b.priority.cmp(&a.priority))
            .then_with(|| a.rule.cmp(b.rule))
    });
    let mut accepted: Vec<Detected> = Vec::new();
    let mut last_end: isize = -1;
    for candidate in candidates {
        if candidate.start as isize >= last_end {
            last_end = candidate.end as isize;
            accepted.push(candidate);
        }
    }
    accepted
}

/// Replace every detected span in `text` and return `(scrubbed_text, detections)`.
pub fn scrub_text(text: &str, mode: &str, salt: &str) -> Result<(String, Vec<Detected>), String> {
    let detections = detect(text);
    if detections.is_empty() {
        return Ok((text.to_string(), detections));
    }
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    for item in &detections {
        out.push_str(&text[cursor..item.start]);
        let replacement = replace_value(item.rule, &item.value, mode, salt)?;
        out.push_str(&replacement);
        cursor = item.end;
    }
    out.push_str(&text[cursor..]);
    Ok((out, detections))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules_of(text: &str) -> Vec<&'static str> {
        detect(text).into_iter().map(|d| d.rule).collect()
    }

    fn values_of(text: &str) -> Vec<(&'static str, String)> {
        detect(text)
            .into_iter()
            .map(|d| (d.rule, d.value))
            .collect()
    }

    #[test]
    fn email_detects() {
        for text in [
            "minsu.kim@example.com",
            "jiyoon+alerts@example.org",
            "h.park@mail.example.co.kr",
            "user@sub-domain.example.com",
            "a@b.io",
        ] {
            assert_eq!(
                values_of(text),
                vec![("email", text.to_string())],
                "{}",
                text
            );
        }
    }

    #[test]
    fn email_ignores_non_addresses() {
        for text in [
            "foo@bar",
            "foo@bar.c",
            "just text",
            "@example.com",
            "user@.com",
            "user@example..com",
        ] {
            assert!(!rules_of(text).contains(&"email"), "{}", text);
        }
    }

    #[test]
    fn email_in_sentence_and_korean() {
        assert_eq!(
            values_of("Email: a.b@example.co.kr, or c@d.org."),
            vec![
                ("email", "a.b@example.co.kr".to_string()),
                ("email", "c@d.org".to_string())
            ]
        );
        assert_eq!(
            values_of("연락처는 minsu@example.com 입니다"),
            vec![("email", "minsu@example.com".to_string())]
        );
    }

    #[test]
    fn phone_detects() {
        for phone in [
            "010-1234-5678",
            "010 1234 5678",
            "010.1234.5678",
            "01012345678",
            "011-222-3333",
            "016-1234-5678",
            "019-1234-5678",
            "+82 10-9876-5432",
            "+82-10-1234-5678",
            "02-555-0199",
            "02-1234-5678",
            "+82 2-6000-1234",
            "031-123-4567",
            "031-1234-5678",
            "051-123-4567",
            "064-1234-5678",
            "070-1234-5678",
        ] {
            assert_eq!(
                values_of(phone),
                vec![("phone", phone.to_string())],
                "{}",
                phone
            );
        }
    }

    #[test]
    fn phone_ignores_lookalikes() {
        for text in [
            "1234-5678",
            "2026-12-30",
            "12345",
            "010-1234",
            "010-1234-56789",
            "82-10-1234-5678",
            "010123456789",
            "order ORD-20261230-0001",
        ] {
            assert!(!rules_of(text).contains(&"phone"), "{}", text);
        }
    }

    #[test]
    fn phone_in_sentence() {
        assert_eq!(
            values_of("Call 070-1234-5678 or write 02-555-0199 about the refund"),
            vec![
                ("phone", "070-1234-5678".to_string()),
                ("phone", "02-555-0199".to_string())
            ]
        );
    }

    #[test]
    fn card_detects_and_ignores() {
        for card in [
            "4532-0151-1283-0366",
            "4111 1111 1111 1111",
            "4111111111111111",
            "3782-822463-10005",
            "5555555555554444",
        ] {
            assert_eq!(
                values_of(card),
                vec![("card", card.to_string())],
                "{}",
                card
            );
        }
        for text in [
            "4111-1111-1111-1112",
            "4111 1111 1111 1112",
            "123456789012",
            "12345678901234567890",
            "900101-1234567",
            "010-1234-5678-9012",
        ] {
            assert!(!rules_of(text).contains(&"card"), "{}", text);
        }
        assert_eq!(
            values_of("card: 4532-0151-1283-0366."),
            vec![("card", "4532-0151-1283-0366".to_string())]
        );
    }

    #[test]
    fn ipv4_cases() {
        for ip in [
            "203.0.113.42",
            "10.20.30.40",
            "198.51.100.7",
            "192.0.2.15",
            "0.0.0.0",
            "255.255.255.255",
        ] {
            assert_eq!(values_of(ip), vec![("ipv4", ip.to_string())], "{}", ip);
        }
        for text in [
            "256.1.1.1",
            "1.2.3",
            "1.2.3.4.5",
            "192.168.01.1",
            "999.999.999.999",
            "version 1.2.3",
            "1234.5.6.7",
        ] {
            assert!(!rules_of(text).contains(&"ipv4"), "{}", text);
        }
        assert_eq!(
            values_of("ip=10.0.0.1:8080 ok"),
            vec![("ipv4", "10.0.0.1".to_string())]
        );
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
            assert_eq!(
                rules_of(&format!("id {} ok", rrn)),
                vec!["kr_rrn"],
                "{}",
                rrn
            );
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
            assert_eq!(rules_of(rrn), Vec::<&str>::new(), "{}", rrn);
        }
    }

    #[test]
    fn api_key_specific_patterns() {
        let aws_key = "AKIAIOSFODNN7EXAMPLE";
        let github_token = "ghp_1234567890abcdefghijklmnopqrstuvwxyz";
        let github_pat = format!("github_pat_{}", "A1b2C3d4E5".repeat(6));
        let slack_token = format!(
            "xoxb-{}",
            "123456789012-123456789012-AbCdEfGhIjKlMnOpQrStUvWx"
        );
        let google_key = "AIzaSyA1234567890abcdefghijklmnopqrstuv";
        let stripe_key = "sk_live_51AbCdEfGh1234567890";
        let openai_key = "sk-proj-AbCdEf1234567890XyZabcd";
        for secret in [
            aws_key.to_string(),
            github_token.to_string(),
            github_pat,
            slack_token,
            google_key.to_string(),
            stripe_key.to_string(),
            openai_key.to_string(),
        ] {
            assert_eq!(
                values_of(&secret),
                vec![("api_key", secret.clone())],
                "{}",
                secret
            );
        }
    }

    #[test]
    fn generic_secret_assignment_matches_only_the_value() {
        for text in [
            "api_key=sk-proj-AbCdEf1234567890XyZabcd",
            "password=Abcdefghij123456",
            "password: \"Abcdefghij123456\"",
            "\"api_key\": \"Abcdefghij123456\"",
            "token=Abcdefghij123456",
            "secret = Abcdefghij123456",
            "auth_token=Abcdefghij123456",
        ] {
            let found = detect(text);
            assert_eq!(found.len(), 1, "{}", text);
            assert_eq!(found[0].rule, "api_key");
            assert!(
                found[0].value == "sk-proj-AbCdEf1234567890XyZabcd"
                    || found[0].value == "Abcdefghij123456"
            );
            assert_eq!(&text[found[0].start..found[0].end], found[0].value.as_str());
            assert!(found[0].start > 0);
        }
    }

    #[test]
    fn generic_secret_rejects_noise() {
        for text in [
            "password=short",
            "token=1234567890123456789",
            "password=aaaaaaaaaaaaaaaaaa",
            "api_key=",
            "monkey=Abcdefghij123456",
        ] {
            assert!(!rules_of(text).contains(&"api_key"), "{}", text);
        }
    }

    #[test]
    fn overlap_resolution() {
        let found = detect("900101-1234567");
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].rule, "kr_rrn");
        assert_eq!((found[0].start, found[0].end), (0, 14));

        let openai_key = "sk-proj-AbCdEf1234567890XyZabcd";
        assert_eq!(
            values_of("api_key=AKIAIOSFODNN7EXAMPLE"),
            vec![("api_key", "AKIAIOSFODNN7EXAMPLE".to_string())]
        );
        assert_eq!(
            values_of(&format!("\"api_key\": \"{}\"", openai_key)),
            vec![("api_key", openai_key.to_string())]
        );
        assert_eq!(
            values_of(&format!("password={}", openai_key)),
            vec![("api_key", openai_key.to_string())]
        );

        let greedy_secret = "AKIAIOSFODNN7EXAMPLE";
        let github_token = "ghp_1234567890abcdefghijklmnopqrstuvwxyz";
        let slack_token = concat!(
            "xoxb-",
            "123456789012-",
            "123456789012-AbCdEfGhIjKlMnOpQrStUvWx"
        );
        let text = format!(
            "rotate {}, {} and {}",
            greedy_secret, github_token, slack_token
        );
        assert_eq!(
            values_of(&text),
            vec![
                ("api_key", greedy_secret.to_string()),
                ("api_key", github_token.to_string()),
                ("api_key", slack_token.to_string())
            ]
        );
    }

    #[test]
    fn ordered_by_position_and_clean_text() {
        let text = "mail a@b.co or call 010-1111-2222, ip 203.0.113.9";
        assert_eq!(rules_of(text), vec!["email", "phone", "ipv4"]);
        let starts: Vec<usize> = detect(text).iter().map(|d| d.start).collect();
        let mut sorted = starts.clone();
        sorted.sort_unstable();
        assert_eq!(starts, sorted);

        for clean in [
            "",
            "hello world",
            "order ORD-20261230-0001 paid 1,250,000 KRW on 2026-12-30",
            "version 1.2.3; latency 12 ms; status ok",
            "2026-12-30T08:15:00Z",
        ] {
            assert!(detect(clean).is_empty(), "{}", clean);
        }
    }

    #[test]
    fn debug_hides_raw_value() {
        let item = &detect("a@b.com")[0];
        let debug = format!("{:?}", item);
        assert!(!debug.contains("a@b.com"));
        assert_eq!(item.value, "a@b.com");
        assert_eq!(item.preview(), "a***@b***.com");
    }

    #[test]
    fn scrub_text_cases() {
        let (out, found) =
            scrub_text("Call 010-1111-2222 or mail a@b.com please.", "mask", "").unwrap();
        assert_eq!(out, "Call ***-****-2222 or mail a***@b***.com please.");
        assert_eq!(
            found.iter().map(|d| d.rule).collect::<Vec<_>>(),
            vec!["phone", "email"]
        );

        let (out, _) =
            scrub_text("Call 010-1111-2222 or mail a@b.com please.", "redact", "").unwrap();
        assert_eq!(
            out,
            "Call [REDACTED:phone] or mail [REDACTED:email] please."
        );

        let (out, found) = scrub_text(
            "a@b.com called 010-1111-2222; reply to a@b.com",
            "hash",
            "pepper",
        )
        .unwrap();
        assert_eq!(found.len(), 3);
        let token = crate::mask::hash_value("email", "a@b.com", "pepper");
        let phone = crate::mask::hash_value("phone", "010-1111-2222", "pepper");
        assert_eq!(
            out,
            format!("{} called {}; reply to {}", token, phone, token)
        );
        assert!(!out.contains("a@b.com") && !out.contains("010-1111-2222"));

        let (out, found) = scrub_text("nothing sensitive here", "mask", "").unwrap();
        assert_eq!(out, "nothing sensitive here");
        assert!(found.is_empty());

        let (out, found) = scrub_text(
            "config: api_key=ABcdEf1234567890XyZ and password=\"Abcdefghij123456\"",
            "mask",
            "",
        )
        .unwrap();
        assert_eq!(
            out,
            "config: api_key=ABc***0XyZ and password=\"Abc***3456\""
        );
        assert_eq!(
            found.iter().map(|d| d.rule).collect::<Vec<_>>(),
            vec!["api_key", "api_key"]
        );
    }
}
