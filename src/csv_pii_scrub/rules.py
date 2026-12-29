"""Built-in PII rules: regexes, checksum/format validators and human-readable metadata."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

Validator = Callable[[str], bool]

_DAYS_IN_MONTH = (31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)


def luhn_valid(digits: str) -> bool:
    """Return True when ``digits`` (a string of decimal digits) passes the Luhn checksum."""
    if not digits or not digits.isdigit():
        return False
    total = 0
    for index, ch in enumerate(reversed(digits)):
        value = ord(ch) - 48
        if index % 2 == 1:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0


def valid_card(value: str) -> bool:
    """13–19 digits, first digit 2–9, not all identical, and Luhn checksum valid."""
    digits = re.sub(r"\D", "", value)
    if not 13 <= len(digits) <= 19:
        return False
    if digits[0] not in "23456789":
        return False
    if len(set(digits)) == 1:
        return False
    return luhn_valid(digits)


def valid_rrn(value: str) -> bool:
    """Korean RRN shape: YYMMDD + hyphen/space + 7 digits, real calendar date, gender digit 1–8."""
    match = re.fullmatch(r"(\d{6})[- ](\d{7})", value)
    if not match:
        return False
    birth, rest = match.groups()
    yy, mm, dd = int(birth[0:2]), int(birth[2:4]), int(birth[4:6])
    if not 1 <= mm <= 12:
        return False
    # Only February's length depends on the year, so YY is enough to pick the leap rule.
    year = 2000 + yy if yy <= 26 else 1900 + yy
    leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
    max_day = _DAYS_IN_MONTH[mm - 1] + (1 if mm == 2 and leap else 0)
    if not 1 <= dd <= max_day:
        return False
    return rest[0] in "12345678"


def valid_generic_secret(value: str) -> bool:
    """A value assigned to ``password=…`` / ``api_key=…``: needs letters and real variety."""
    return any(ch.isalpha() for ch in value) and len(set(value)) > 2


@dataclass(frozen=True)
class Pattern:
    """One compiled regex with an optional validator. Every pattern has a ``value`` named group."""

    regex: re.Pattern[str]
    validator: Validator | None = None


@dataclass(frozen=True)
class Rule:
    name: str
    title: str
    description: str
    severity: str  # "high" | "medium" | "low"
    masked_example: str
    validator: str | None  # metadata for `rules` / `rules --format json`
    priority: int  # higher wins when two matches start at the same offset with the same length
    patterns: tuple[Pattern, ...]


_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])"
    r"(?P<value>[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)+[A-Za-z]{2,})"
    r"(?![A-Za-z0-9-])"
)

# Korean mobile (010/011/016-019) and landline/area-code numbers (02, 031-064, 070),
# with "-", ".", space or no separator, plus +82 international forms.
_PHONE_RE = re.compile(
    r"(?<![\d+])"
    r"(?P<value>"
    r"\+82[-. ]?0?(?:10|1[1-9]|2|[3-6]\d|70)[-. ]?\d{3,4}[-. ]?\d{4}"
    r"|0(?:10|1[1-9]|2|[3-6]\d|70)[-. ]?\d{3,4}[-. ]?\d{4}"
    r")"
    r"(?!\d)"
)

_RRN_RE = re.compile(r"(?<!\d)(?P<value>\d{6}[- ]\d{7})(?!\d)")

_CARD_RE = re.compile(
    r"(?<![\d-])"
    r"(?P<value>"
    r"\d{13,19}"
    r"|\d{4}[ -]\d{4}[ -]\d{4}[ -]\d{4}"
    r"|\d{4}[ -]\d{6}[ -]\d{5}"
    r")"
    r"(?![\d-])"
)

_IPV4_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
_IPV4_RE = re.compile(
    rf"(?<![\d.])(?P<value>{_IPV4_OCTET}(?:\.{_IPV4_OCTET}){{3}})(?![\d.])"
)

_API_KEY_PATTERNS = (
    # AWS access key id
    Pattern(re.compile(r"(?<![A-Z0-9])(?P<value>(?:AKIA|ASIA|AIDA|AROA|AIPA|ANPA|ANVA)[A-Z0-9]{16})(?![A-Z0-9])")),
    # GitHub classic and fine-grained tokens
    Pattern(
        re.compile(
            r"(?<![A-Za-z0-9_])(?P<value>gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})(?![A-Za-z0-9_])"
        )
    ),
    # OpenAI / Anthropic style secret keys
    Pattern(re.compile(r"(?<![A-Za-z0-9_-])(?P<value>sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,})(?![A-Za-z0-9_-])")),
    # Slack tokens
    Pattern(re.compile(r"(?<![A-Za-z0-9-])(?P<value>xox[abprs]-[A-Za-z0-9-]{10,})(?![A-Za-z0-9-])")),
    # Google API key
    Pattern(re.compile(r"(?<![A-Za-z0-9_-])(?P<value>AIza[0-9A-Za-z_-]{35})(?![A-Za-z0-9_-])")),
    # Stripe secret/restricted keys
    Pattern(re.compile(r"(?<![A-Za-z0-9_])(?P<value>(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,})(?![A-Za-z0-9_])")),
    # Generic secret assignment: the key name and "=" stay, only the value is replaced.
    Pattern(
        re.compile(
            r"(?i)\b(?:api[_-]?key|apikey|secret|token|password|passwd|access[_-]?key|auth[_-]?token)\b"
            r"['\"]?[ \t]*[:=][ \t]*['\"]?(?P<value>[A-Za-z0-9+/_.-]{16,})['\"]?"
        ),
        validator=valid_generic_secret,
    ),
)

RULES: tuple[Rule, ...] = (
    Rule(
        name="email",
        title="Email address",
        description='Email addresses (local@domain.tld), including "+tag" locals and subdomains.',
        severity="medium",
        masked_example="j***@e***.com",
        validator=None,
        priority=30,
        patterns=(Pattern(_EMAIL_RE),),
    ),
    Rule(
        name="phone",
        title="Korean phone number",
        description=(
            "Korean phone numbers: mobile 010/011/016-019 and landline/area codes 02, 031-064, 070, "
            "with '-', '.', space or no separator, plus +82 international forms."
        ),
        severity="medium",
        masked_example="***-****-5678",
        validator=None,
        priority=20,
        patterns=(Pattern(_PHONE_RE),),
    ),
    Rule(
        name="kr_rrn",
        title="Korean resident registration number",
        description=(
            "Korean RRN: YYMMDD + hyphen/space + 7 digits. The date must be a real calendar date "
            "(month 01-12, day valid for that month) and the first of the 7 digits must be 1-8."
        ),
        severity="high",
        masked_example="******-*******",
        validator="kr_rrn_date",
        priority=60,
        patterns=(Pattern(_RRN_RE, validator=valid_rrn),),
    ),
    Rule(
        name="card",
        title="Payment card number",
        description=(
            "Payment card numbers: 13-19 digits, written contiguous or grouped 4-4-4-4 / 4-6-5, "
            "first digit 2-9, not all identical digits, Luhn checksum valid."
        ),
        severity="high",
        masked_example="****-****-****-0366",
        validator="luhn",
        priority=50,
        patterns=(Pattern(_CARD_RE, validator=valid_card),),
    ),
    Rule(
        name="ipv4",
        title="IPv4 address",
        description="IPv4 addresses (four octets, 0-255 each).",
        severity="low",
        masked_example="203.0.***.***",
        validator=None,
        priority=10,
        patterns=(Pattern(_IPV4_RE),),
    ),
    Rule(
        name="api_key",
        title="API key / secret",
        description=(
            "API keys and secrets: AWS access key id, GitHub token, OpenAI/Anthropic sk- key, Slack token, "
            "Google API key, Stripe key, or a 16+ character value assigned to api_key/secret/token/password."
        ),
        severity="high",
        masked_example="AKI***MPLE",
        validator="generic_secret",
        priority=40,
        patterns=_API_KEY_PATTERNS,
    ),
)

RULE_ORDER = tuple(rule.name for rule in RULES)
RULES_BY_NAME = {rule.name: rule for rule in RULES}


def rule_rank(name: str) -> int:
    """Catalog position of a rule (used to order `by_rule` summaries deterministically)."""
    try:
        return RULE_ORDER.index(name)
    except ValueError:
        return len(RULE_ORDER)
