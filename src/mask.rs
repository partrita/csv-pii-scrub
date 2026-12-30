//! Masked previews and replacement values for PII detections.
//!
//! A masked preview is safe to print in reports; the raw matched value never is.

use crate::sha256::{hex, hmac_sha256};

/// Supported scrub modes, in CLI order.
pub const MODES: [&str; 3] = ["mask", "hash", "redact"];

fn is_digit(ch: char) -> bool {
    // Python `str.isdigit()` is true for decimal digits and a few digit-like numeric
    // characters; `char::is_numeric()` is a close superset for our ASCII inputs.
    ch.is_numeric()
}

/// Replace every digit except the last `keep` with `*`, preserving separators.
pub fn mask_digits_keep_last(value: &str, keep: usize) -> String {
    let total_digits = value.chars().filter(|c| is_digit(*c)).count();
    let mut mask_remaining = total_digits.saturating_sub(keep);
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        if is_digit(ch) && mask_remaining > 0 {
            out.push('*');
            mask_remaining -= 1;
        } else {
            out.push(ch);
        }
    }
    out
}

fn mask_email(value: &str) -> String {
    let (local, domain) = match value.split_once('@') {
        Some((l, d)) => (l, d),
        None => (value, ""),
    };
    let masked_local = match local.chars().next() {
        Some(c) => format!("{}***", c),
        None => "***".to_string(),
    };
    let labels: Vec<&str> = if domain.is_empty() {
        Vec::new()
    } else {
        domain.split('.').collect()
    };
    let masked_domain = if labels.len() > 1 {
        let mut parts: Vec<String> = labels[..labels.len() - 1]
            .iter()
            .map(|label| match label.chars().next() {
                Some(c) => format!("{}***", c),
                None => "***".to_string(),
            })
            .collect();
        parts.push(labels[labels.len() - 1].to_string());
        parts.join(".")
    } else {
        "***".to_string()
    };
    format!("{}@{}", masked_local, masked_domain)
}

fn mask_ipv4(value: &str) -> String {
    let parts: Vec<&str> = value.split('.').collect();
    if parts.len() != 4 {
        return mask_digits_keep_last(value, 0);
    }
    format!("{}.{}.{}.{}", parts[0], parts[1], "***", "***")
}

fn mask_api_key(value: &str) -> String {
    if value.chars().count() <= 8 {
        return "***".to_string();
    }
    let chars: Vec<char> = value.chars().collect();
    let head: String = chars[..3].iter().collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{}***{}", head, tail)
}

/// Rule-specific mask that keeps the value recognisable without revealing it.
pub fn mask_value(rule: &str, value: &str) -> String {
    match rule {
        "email" => mask_email(value),
        "phone" => mask_digits_keep_last(value, 4),
        "kr_rrn" => mask_digits_keep_last(value, 0),
        "card" => mask_digits_keep_last(value, 4),
        "ipv4" => mask_ipv4(value),
        "api_key" => mask_api_key(value),
        _ => mask_digits_keep_last(value, 0),
    }
}

/// Deterministic pseudonym: `<rule>_<first 16 hex of HMAC-SHA256(key=salt, msg=value)>`.
pub fn hash_value(rule: &str, value: &str, salt: &str) -> String {
    let digest = hmac_sha256(salt.as_bytes(), value.as_bytes());
    let hex_digest = hex(&digest);
    format!("{}_{}", rule, &hex_digest[..16])
}

pub fn redact_value(rule: &str) -> String {
    format!("[REDACTED:{}]", rule)
}

pub fn replace_value(rule: &str, value: &str, mode: &str, salt: &str) -> Result<String, String> {
    match mode {
        "mask" => Ok(mask_value(rule, value)),
        "hash" => Ok(hash_value(rule, value, salt)),
        "redact" => Ok(redact_value(rule)),
        _ => Err(format!(
            "unsupported mode: '{}' (choose from {})",
            mode,
            MODES.join(", ")
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks() {
        assert_eq!(
            mask_value("email", "minsu.kim@example.com"),
            "m***@e***.com"
        );
        assert_eq!(mask_value("email", "a@b.co"), "a***@b***.co");
        assert_eq!(
            mask_value("email", "h.park@mail.example.co.kr"),
            "h***@m***.e***.c***.kr"
        );
        assert_eq!(mask_value("phone", "010-1234-5678"), "***-****-5678");
        assert_eq!(mask_value("phone", "+82 10-9876-5432"), "+** **-****-5432");
        assert_eq!(mask_value("phone", "02-555-0199"), "**-***-0199");
        assert_eq!(mask_value("phone", "01012345678"), "*******5678");
        assert_eq!(mask_value("kr_rrn", "900101-1234567"), "******-*******");
        assert_eq!(mask_value("kr_rrn", "850512 2345678"), "****** *******");
        assert_eq!(
            mask_value("card", "4532-0151-1283-0366"),
            "****-****-****-0366"
        );
        assert_eq!(
            mask_value("card", "4111 1111 1111 1111"),
            "**** **** **** 1111"
        );
        assert_eq!(mask_value("card", "3782-822463-10005"), "****-******-*0005");
        assert_eq!(mask_value("card", "5555555555554444"), "************4444");
        assert_eq!(mask_value("ipv4", "203.0.113.42"), "203.0.***.***");
        assert_eq!(mask_value("ipv4", "10.20.30.40"), "10.20.***.***");
        assert_eq!(mask_value("api_key", "AKIAIOSFODNN7EXAMPLE"), "AKI***MPLE");
        assert_eq!(
            mask_value("api_key", "sk-proj-AbCdEf1234567890XyZabcd"),
            "sk-***abcd"
        );
        assert_eq!(mask_value("api_key", "short123"), "***");
        assert_eq!(mask_value("custom", "abc-123-456"), "abc-***-***");
    }

    #[test]
    fn hash_known_vector() {
        assert_eq!(
            hash_value("email", "minsu.kim@example.com", "demo-salt"),
            "email_0f130c1c467ff321"
        );
    }

    #[test]
    fn hash_is_deterministic_and_salted() {
        let token = hash_value("phone", "010-1234-5678", "salt");
        assert_eq!(token, hash_value("phone", "010-1234-5678", "salt"));
        assert_ne!(token, hash_value("phone", "010-1234-5678", "other-salt"));
        assert_ne!(token, hash_value("phone", "010-1234-5679", "salt"));
        assert_eq!(token.len(), "phone_".len() + 16);
        assert!(token.starts_with("phone_"));
    }

    #[test]
    fn hash_empty_salt_and_unicode() {
        let token = hash_value("email", "a@b.com", "");
        assert!(token.starts_with("email_"));
        assert_eq!(token.chars().count(), "email_".len() + 16);
        let unicode = hash_value("api_key", "키-테스트-값", "소금");
        assert!(unicode.starts_with("api_key_"));
    }

    #[test]
    fn redact_and_replace() {
        assert_eq!(redact_value("email"), "[REDACTED:email]");
        assert_eq!(redact_value("kr_rrn"), "[REDACTED:kr_rrn]");
        assert_eq!(
            replace_value("email", "a@b.com", "mask", "").unwrap(),
            "a***@b***.com"
        );
        assert!(replace_value("email", "a@b.com", "hash", "s")
            .unwrap()
            .starts_with("email_"));
        assert_eq!(
            replace_value("email", "a@b.com", "redact", "").unwrap(),
            "[REDACTED:email]"
        );
        let err = replace_value("email", "a@b.com", "scramble", "").unwrap_err();
        assert!(err.contains("unsupported mode"));
    }
}
