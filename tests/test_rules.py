import pytest

from csv_pii_scrub.detect import Detected, detect
from csv_pii_scrub.rules import RULES, luhn_valid, valid_card, valid_generic_secret, valid_rrn


def rules_of(text):
    return [d.rule for d in detect(text)]


def values_of(text):
    return [(d.rule, d.value) for d in detect(text)]


def test_rule_catalog_shape():
    assert [r.name for r in RULES] == ["email", "phone", "kr_rrn", "card", "ipv4", "api_key"]
    severities = {r.name: r.severity for r in RULES}
    assert severities == {
        "email": "medium",
        "phone": "medium",
        "kr_rrn": "high",
        "card": "high",
        "ipv4": "low",
        "api_key": "high",
    }
    for rule in RULES:
        assert rule.description and rule.masked_example and rule.title
        assert rule.patterns
        for pattern in rule.patterns:
            assert "value" in pattern.regex.groupindex, f"{rule.name} pattern has no 'value' group"


# --------------------------------------------------------------------------- Luhn / card


@pytest.mark.parametrize("digits", ["4111111111111111", "79927398713", "5555555555554444", "378282246310005"])
def test_luhn_valid(digits):
    assert luhn_valid(digits)


@pytest.mark.parametrize("digits", ["4111111111111112", "79927398710", "1234567890123456", "", "abcd", "00a"])
def test_luhn_invalid(digits):
    assert not luhn_valid(digits)


@pytest.mark.parametrize(
    "card",
    [
        "4532015112830366",
        "4532-0151-1283-0366",
        "4111 1111 1111 1111",
        "5555555555554444",
        "3782-822463-10005",
        "4111-1111-1111-1111",
    ],
)
def test_valid_card_accepts_luhn_valid(card):
    assert valid_card(card)


@pytest.mark.parametrize(
    "card",
    [
        "4111-1111-1111-1112",  # fails Luhn
        "1234567890123456",  # fails Luhn
        "411111111111",  # 12 digits: too short
        "41111111111111111111",  # 20 digits: too long
        "0000000000000000",  # all zeros (Luhn-valid in theory, rejected)
        "1111111111111111",  # leading 1 + all identical
        "4111-1111-1111",  # 12 digits grouped
        "not-a-card",
    ],
)
def test_valid_card_rejects_lookalikes(card):
    assert not valid_card(card)


# --------------------------------------------------------------------------- RRN


@pytest.mark.parametrize(
    "rrn",
    ["900101-1234567", "850512 2345678", "000229-1234567", "760228-1456789", "991231-8765432"],
)
def test_valid_rrn_accepts_real_dates_and_gender_digits(rrn):
    assert valid_rrn(rrn)
    assert rules_of(f"id {rrn} ok") == ["kr_rrn"]


@pytest.mark.parametrize(
    "rrn",
    [
        "991332-1234567",  # month 33
        "900230-1234567",  # Feb 30
        "990229-1234567",  # 1999 is not a leap year
        "901301-1234567",  # month 13
        "900101-0234567",  # gender digit 0
        "900101-9234567",  # gender digit 9
        "900101-123456",  # only 6 digits after the hyphen
        "9001011234567",  # no separator
        "900101-12345a7",  # non-digit
    ],
)
def test_valid_rrn_rejects_bad_shapes(rrn):
    assert not valid_rrn(rrn)
    assert rules_of(rrn) == []


# --------------------------------------------------------------------------- email


@pytest.mark.parametrize(
    "text",
    [
        "minsu.kim@example.com",
        "jiyoon+alerts@example.org",
        "h.park@mail.example.co.kr",
        "user@sub-domain.example.com",
        "a@b.io",
    ],
)
def test_email_detects(text):
    assert values_of(text) == [("email", text)]


@pytest.mark.parametrize(
    "text",
    ["foo@bar", "foo@bar.c", "just text", "@example.com", "user@.com", "user@example..com"],
)
def test_email_ignores_non_addresses(text):
    assert "email" not in rules_of(text)


def test_email_in_sentence_excludes_surrounding_punctuation():
    found = values_of("Email: a.b@example.co.kr, or c@d.org.")
    assert found == [("email", "a.b@example.co.kr"), ("email", "c@d.org")]


def test_email_in_korean_text():
    found = values_of("연락처는 minsu@example.com 입니다")
    assert found == [("email", "minsu@example.com")]


# --------------------------------------------------------------------------- phone


@pytest.mark.parametrize(
    "phone",
    [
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
    ],
)
def test_phone_detects(phone):
    assert values_of(phone) == [("phone", phone)]


@pytest.mark.parametrize(
    "text",
    [
        "1234-5678",
        "2026-12-30",
        "12345",
        "010-1234",
        "010-1234-56789",
        "82-10-1234-5678",  # +82 required for the international form
        "010123456789",  # 12 digits
        "order ORD-20261230-0001",
    ],
)
def test_phone_ignores_lookalikes(text):
    assert "phone" not in rules_of(text)


def test_phone_in_sentence():
    found = values_of("Call 070-1234-5678 or write 02-555-0199 about the refund")
    assert found == [("phone", "070-1234-5678"), ("phone", "02-555-0199")]


# --------------------------------------------------------------------------- card


@pytest.mark.parametrize(
    "card",
    [
        "4532-0151-1283-0366",
        "4111 1111 1111 1111",
        "4111111111111111",
        "3782-822463-10005",
        "5555555555554444",
    ],
)
def test_card_detects(card):
    assert values_of(card) == [("card", card)]


@pytest.mark.parametrize(
    "text",
    [
        "4111-1111-1111-1112",  # Luhn mismatch
        "4111 1111 1111 1112",
        "123456789012",  # 12 digits
        "12345678901234567890",  # 20 digits
        "900101-1234567",  # RRN, not a card
        "010-1234-5678-9012",  # not a card grouping
    ],
)
def test_card_ignores_lookalikes(text):
    assert "card" not in rules_of(text)


def test_card_in_sentence_excludes_trailing_punctuation():
    assert values_of("card: 4532-0151-1283-0366.") == [("card", "4532-0151-1283-0366")]


# --------------------------------------------------------------------------- ipv4


@pytest.mark.parametrize("ip", ["203.0.113.42", "10.20.30.40", "198.51.100.7", "192.0.2.15", "0.0.0.0", "255.255.255.255"])
def test_ipv4_detects(ip):
    assert values_of(ip) == [("ipv4", ip)]


@pytest.mark.parametrize(
    "text",
    ["256.1.1.1", "1.2.3", "1.2.3.4.5", "192.168.01.1", "999.999.999.999", "version 1.2.3", "1234.5.6.7"],
)
def test_ipv4_ignores_lookalikes(text):
    assert "ipv4" not in rules_of(text)


def test_ipv4_with_port_and_in_sentence():
    assert values_of("ip=10.0.0.1:8080 ok") == [("ipv4", "10.0.0.1")]


# --------------------------------------------------------------------------- api keys


AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
GITHUB_TOKEN = "ghp_1234567890abcdefghijklmnopqrstuvwxyz"
GITHUB_PAT = "github_pat_" + "A1b2C3d4E5" * 6
SLACK_TOKEN = "xoxb-" + "123456789012-123456789012-AbCdEfGhIjKlMnOpQrStUvWx"
GOOGLE_KEY = "AIzaSyA1234567890abcdefghijklmnopqrstuv"
STRIPE_KEY = "sk_live_51AbCdEfGh1234567890"
OPENAI_KEY = "sk-proj-AbCdEf1234567890XyZabcd"


@pytest.mark.parametrize(
    "secret",
    [AWS_KEY, GITHUB_TOKEN, GITHUB_PAT, SLACK_TOKEN, GOOGLE_KEY, STRIPE_KEY, OPENAI_KEY],
)
def test_api_key_specific_patterns(secret):
    assert values_of(secret) == [("api_key", secret)]


@pytest.mark.parametrize(
    "text",
    [
        "api_key=sk-proj-AbCdEf1234567890XyZabcd",
        "password=Abcdefghij123456",
        'password: "Abcdefghij123456"',
        '"api_key": "Abcdefghij123456"',
        "token=Abcdefghij123456",
        "secret = Abcdefghij123456",
        "auth_token=Abcdefghij123456",
    ],
)
def test_generic_secret_assignment_matches_only_the_value(text):
    found = detect(text)
    assert len(found) == 1
    assert found[0].rule == "api_key"
    assert found[0].value in {"sk-proj-AbCdEf1234567890XyZabcd", "Abcdefghij123456"}
    # the key name and separators stay outside the replaced span
    assert text[found[0].start : found[0].end] == found[0].value
    assert found[0].start > 0


@pytest.mark.parametrize(
    "text",
    [
        "password=short",
        "token=1234567890123456789",  # digits only
        "password=aaaaaaaaaaaaaaaaaa",  # no variety
        "api_key=",
        "monkey=Abcdefghij123456",  # "key" is not on a word boundary with "api_"
    ],
)
def test_generic_secret_rejects_noise(text):
    assert "api_key" not in rules_of(text)


def test_valid_generic_secret():
    assert valid_generic_secret("Abcdefghij123456")
    assert valid_generic_secret("correcthorsebatterystaple")
    assert not valid_generic_secret("1234567890123456")
    assert not valid_generic_secret("aaaaaaaaaaaaaaaa")


def test_specific_key_in_assignment_is_reported_once():
    found = values_of("api_key=AKIAIOSFODNN7EXAMPLE")
    assert found == [("api_key", "AKIAIOSFODNN7EXAMPLE")]
    assert values_of(f'"api_key": "{OPENAI_KEY}"') == [("api_key", OPENAI_KEY)]
    assert values_of(f"password={OPENAI_KEY}") == [("api_key", OPENAI_KEY)]


def test_multiple_keys_in_one_string():
    text = f"rotate {AWS_KEY}, {GITHUB_TOKEN} and {SLACK_TOKEN}"
    assert values_of(text) == [("api_key", AWS_KEY), ("api_key", GITHUB_TOKEN), ("api_key", SLACK_TOKEN)]


# --------------------------------------------------------------------------- overlap & safety


def test_overlapping_rules_resolve_to_one_detection_per_span():
    found = detect("900101-1234567")
    assert [d.rule for d in found] == ["kr_rrn"]
    assert found[0].start == 0 and found[0].end == 14


def test_mixed_findings_are_ordered_by_position():
    text = "mail a@b.co or call 010-1111-2222, ip 203.0.113.9"
    assert rules_of(text) == ["email", "phone", "ipv4"]
    starts = [d.start for d in detect(text)]
    assert starts == sorted(starts)


@pytest.mark.parametrize(
    "text",
    [
        "",
        "hello world",
        "order ORD-20261230-0001 paid 1,250,000 KRW on 2026-12-30",
        "version 1.2.3; latency 12 ms; status ok",
        "2026-12-30T08:15:00Z",
    ],
)
def test_clean_text_has_no_findings(text):
    assert detect(text) == []


def test_detected_repr_hides_raw_value():
    item = detect("a@b.com")[0]
    assert isinstance(item, Detected)
    assert "a@b.com" not in repr(item)
    assert item.value == "a@b.com"
    assert item.preview == "a***@b***.com"
