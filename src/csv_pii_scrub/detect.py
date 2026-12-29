"""Match text against every rule, resolve overlaps, and scrub detected spans."""

from __future__ import annotations

from dataclasses import dataclass, field

from .mask import mask_value, replace_value
from .rules import RULES


@dataclass(frozen=True)
class Detected:
    """One detected span. ``value`` is the raw match and must never reach a report."""

    rule: str
    severity: str
    start: int
    end: int
    value: str = field(repr=False)
    priority: int = field(default=0, repr=False)

    @property
    def preview(self) -> str:
        return mask_value(self.rule, self.value)


def detect(text: str) -> list[Detected]:
    """Return non-overlapping detections ordered by position.

    When candidates overlap, the one that starts first wins; at the same start, the longer match,
    then the higher-priority rule. This keeps a card number from also being reported as a phone
    number and stops the generic secret rule from duplicating a specific API-key match.
    """
    if not text:
        return []
    candidates: list[Detected] = []
    for rule in RULES:
        for pattern in rule.patterns:
            for match in pattern.regex.finditer(text):
                value = match.group("value")
                if not value:
                    continue
                if pattern.validator is not None and not pattern.validator(value):
                    continue
                start, end = match.span("value")
                candidates.append(
                    Detected(
                        rule=rule.name,
                        severity=rule.severity,
                        start=start,
                        end=end,
                        value=value,
                        priority=rule.priority,
                    )
                )
    candidates.sort(key=lambda d: (d.start, -(d.end - d.start), -d.priority, d.rule))
    accepted: list[Detected] = []
    last_end = -1
    for candidate in candidates:
        if candidate.start >= last_end:
            accepted.append(candidate)
            last_end = candidate.end
    return accepted


def scrub_text(text: str, *, mode: str = "mask", salt: str = "") -> tuple[str, list[Detected]]:
    """Replace every detected span in ``text`` and return ``(scrubbed_text, detections)``."""
    detections = detect(text)
    if not detections:
        return text, []
    parts: list[str] = []
    cursor = 0
    for item in detections:
        parts.append(text[cursor : item.start])
        parts.append(replace_value(item.rule, item.value, mode=mode, salt=salt))
        cursor = item.end
    parts.append(text[cursor:])
    return "".join(parts), detections
