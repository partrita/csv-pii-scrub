import hashlib
import hmac
import re

import pytest

from csv_pii_scrub.detect import detect, scrub_text
from csv_pii_scrub.mask import hash_value, mask_value, redact_value, replace_value


@pytest.mark.parametrize(
    ("rule", "raw", "expected"),
    [
        ("email", "minsu.kim@example.com", "m***@e***.com"),
        ("email", "a@b.co", "a***@b***.co"),
        ("email", "h.park@mail.example.co.kr", "h***@m***.e***.c***.kr"),
        ("phone", "010-1234-5678", "***-****-5678"),
        ("phone", "+82 10-9876-5432", "+** **-****-5432"),
        ("phone", "02-555-0199", "**-***-0199"),
        ("phone", "01012345678", "*******5678"),
        ("kr_rrn", "900101-1234567", "******-*******"),
        ("kr_rrn", "850512 2345678", "****** *******"),
        ("card", "4532-0151-1283-0366", "****-****-****-0366"),
        ("card", "4111 1111 1111 1111", "**** **** **** 1111"),
        ("card", "3782-822463-10005", "****-******-*0005"),
        ("card", "5555555555554444", "************4444"),
        ("ipv4", "203.0.113.42", "203.0.***.***"),
        ("ipv4", "10.20.30.40", "10.20.***.***"),
        ("api_key", "AKIAIOSFODNN7EXAMPLE", "AKI***MPLE"),
        ("api_key", "sk-proj-AbCdEf1234567890XyZabcd", "sk-***abcd"),
        ("api_key", "short123", "***"),  # 8 chars or fewer: fully hidden
    ],
)
def test_mask_value(rule, raw, expected):
    masked = mask_value(rule, raw)
    assert masked == expected
    assert raw not in masked


def test_mask_unknown_rule_masks_all_digits():
    assert mask_value("custom", "abc-123-456") == "abc-***-***"


@pytest.mark.parametrize(
    "raw",
    [
        "minsu.kim@example.com",
        "010-1234-5678",
        "900101-1234567",
        "4532-0151-1283-0366",
        "203.0.113.42",
        "AKIAIOSFODNN7EXAMPLE",
    ],
)
def test_masked_preview_never_contains_the_raw_value(raw):
    rule = detect(raw)[0].rule
    assert raw not in mask_value(rule, raw)


def test_redact_value():
    assert redact_value("email") == "[REDACTED:email]"
    assert redact_value("kr_rrn") == "[REDACTED:kr_rrn]"


def test_hash_value_known_vector():
    # HMAC-SHA256(key="demo-salt", msg="minsu.kim@example.com")[:16]
    assert hash_value("email", "minsu.kim@example.com", "demo-salt") == "email_0f130c1c467ff321"


def test_hash_value_matches_hmac_and_is_deterministic():
    expected = hmac.new(b"salt", b"010-1234-5678", hashlib.sha256).hexdigest()[:16]
    token = hash_value("phone", "010-1234-5678", "salt")
    assert token == f"phone_{expected}"
    assert token == hash_value("phone", "010-1234-5678", "salt")
    assert token != hash_value("phone", "010-1234-5678", "other-salt")
    assert token != hash_value("phone", "010-1234-5679", "salt")
    assert re.fullmatch(r"[a-z_]+_[0-9a-f]{16}", token)
    assert "010-1234-5678" not in token


def test_hash_value_with_empty_salt_is_supported():
    token = hash_value("email", "a@b.com")
    assert token == hash_value("email", "a@b.com", "")
    assert re.fullmatch(r"email_[0-9a-f]{16}", token)


def test_hash_value_unicode():
    token = hash_value("api_key", "키-테스트-값", "소금")
    assert re.fullmatch(r"api_key_[0-9a-f]{16}", token)


def test_replace_value_modes():
    assert replace_value("email", "a@b.com", mode="mask") == "a***@b***.com"
    assert replace_value("email", "a@b.com", mode="hash", salt="s").startswith("email_")
    assert replace_value("email", "a@b.com", mode="redact") == "[REDACTED:email]"
    with pytest.raises(ValueError, match="unsupported mode"):
        replace_value("email", "a@b.com", mode="scramble")


def test_scrub_text_mask_preserves_surrounding_text():
    text = "Call 010-1111-2222 or mail a@b.com please."
    scrubbed, found = scrub_text(text, mode="mask")
    assert scrubbed == "Call ***-****-2222 or mail a***@b***.com please."
    assert [d.rule for d in found] == ["phone", "email"]


def test_scrub_text_redact():
    text = "Call 010-1111-2222 or mail a@b.com please."
    scrubbed, _ = scrub_text(text, mode="redact")
    assert scrubbed == "Call [REDACTED:phone] or mail [REDACTED:email] please."


def test_scrub_text_hash_uses_salt_and_keeps_repeated_values_equal():
    text = "a@b.com called 010-1111-2222; reply to a@b.com"
    scrubbed, found = scrub_text(text, mode="hash", salt="pepper")
    assert len(found) == 3
    token = hash_value("email", "a@b.com", "pepper")
    assert scrubbed == f"{token} called {hash_value('phone', '010-1111-2222', 'pepper')}; reply to {token}"
    assert "a@b.com" not in scrubbed and "010-1111-2222" not in scrubbed


def test_scrub_text_no_findings_returns_original_object():
    text = "nothing sensitive here"
    scrubbed, found = scrub_text(text)
    assert scrubbed == text
    assert found == []


def test_scrub_text_generic_secret_keeps_key_name():
    text = 'config: api_key=ABcdEf1234567890XyZ and password="Abcdefghij123456"'
    scrubbed, found = scrub_text(text, mode="mask")
    assert scrubbed == "config: api_key=ABc***0XyZ and password=\"Abc***3456\""
    assert [d.rule for d in found] == ["api_key", "api_key"]
