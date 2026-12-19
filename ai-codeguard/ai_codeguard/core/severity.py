"""Severity normalization utilities without fabricating ratings."""

from __future__ import annotations

from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Standardized finding severities."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"
    UNKNOWN = "UNKNOWN"


SEVERITY_ORDER: dict[Severity, int] = {
    Severity.CRITICAL: 5,
    Severity.HIGH: 4,
    Severity.MEDIUM: 3,
    Severity.LOW: 2,
    Severity.INFO: 1,
    Severity.UNKNOWN: 0,
}

_LABEL_MAP: dict[str, Severity] = {
    "critical": Severity.CRITICAL,
    "crit": Severity.CRITICAL,
    "high": Severity.HIGH,
    "error": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "moderate": Severity.MEDIUM,
    "med": Severity.MEDIUM,
    "warning": Severity.MEDIUM,
    "warn": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
    "informational": Severity.INFO,
    "note": Severity.INFO,
    "unknown": Severity.UNKNOWN,
}


def normalize_severity(raw_value: Any) -> Severity:
    """Normalize a scanner-provided severity string or CVSS score.

    Returns Severity.UNKNOWN whenever a trustworthy value is absent.
    Never invents severity ratings.
    """
    if raw_value is None:
        return Severity.UNKNOWN

    if isinstance(raw_value, Severity):
        return raw_value

    text = str(raw_value).strip()
    if not text:
        return Severity.UNKNOWN

    lowered = text.lower()
    if lowered in _LABEL_MAP:
        return _LABEL_MAP[lowered]

    # Accept numeric CVSS base scores only when explicitly provided.
    try:
        score = float(text)
    except ValueError:
        return Severity.UNKNOWN

    if score < 0.0 or score > 10.0:
        return Severity.UNKNOWN
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    if score > 0.0:
        return Severity.LOW
    return Severity.INFO


def meets_threshold(severity: Severity, threshold: Severity) -> bool:
    """Return True if finding severity meets or exceeds the configured threshold.

    UNKNOWN findings are never silently suppressed when threshold is UNKNOWN.
    """
    return SEVERITY_ORDER.get(severity, 0) >= SEVERITY_ORDER.get(threshold, 0)
