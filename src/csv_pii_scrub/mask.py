"""Masked previews and replacement values for PII detections.

A masked preview is safe to print in reports; the raw matched value never is.
"""

from __future__ import annotations

import hashlib
import hmac

MODES = ("mask", "hash", "redact")


def _mask_digits_keep_last(value: str, keep: int) -> str:
    """Replace every digit except the last ``keep`` with ``*``, preserving separators."""
    total_digits = sum(ch.isdigit() for ch in value)
    mask_remaining = max(0, total_digits - keep)
    out: list[str] = []
    for ch in value:
        if ch.isdigit() and mask_remaining > 0:
            out.append("*")
            mask_remaining -= 1
        else:
            out.append(ch)
    return "".join(out)


def _mask_email(value: str) -> str:
    local, _, domain = value.partition("@")
    masked_local = f"{local[:1]}***" if local else "***"
    labels = domain.split(".") if domain else []
    if len(labels) > 1:
        masked_labels = [f"{label[:1]}***" if label else "***" for label in labels[:-1]]
        masked_domain = ".".join([*masked_labels, labels[-1]])
    else:
        masked_domain = "***"
    return f"{masked_local}@{masked_domain}"


def _mask_ipv4(value: str) -> str:
    parts = value.split(".")
    if len(parts) != 4:
        return _mask_digits_keep_last(value, 0)
    return ".".join([parts[0], parts[1], "***", "***"])


def _mask_api_key(value: str) -> str:
    if len(value) <= 8:
        return "***"
    return f"{value[:3]}***{value[-4:]}"


def mask_value(rule: str, value: str) -> str:
    """Rule-specific mask that keeps the value recognisable without revealing it."""
    if rule == "email":
        return _mask_email(value)
    if rule == "phone":
        return _mask_digits_keep_last(value, 4)
    if rule == "kr_rrn":
        return _mask_digits_keep_last(value, 0)
    if rule == "card":
        return _mask_digits_keep_last(value, 4)
    if rule == "ipv4":
        return _mask_ipv4(value)
    if rule == "api_key":
        return _mask_api_key(value)
    return _mask_digits_keep_last(value, 0)


def hash_value(rule: str, value: str, salt: str = "") -> str:
    """Deterministic pseudonym: ``<rule>_<first 16 hex of HMAC-SHA256(key=salt, msg=value)>``."""
    digest = hmac.new(salt.encode("utf-8"), value.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{rule}_{digest[:16]}"


def redact_value(rule: str) -> str:
    return f"[REDACTED:{rule}]"


def replace_value(rule: str, value: str, *, mode: str = "mask", salt: str = "") -> str:
    if mode == "mask":
        return mask_value(rule, value)
    if mode == "hash":
        return hash_value(rule, value, salt)
    if mode == "redact":
        return redact_value(rule)
    raise ValueError(f"unsupported mode: {mode!r} (choose from {', '.join(MODES)})")
