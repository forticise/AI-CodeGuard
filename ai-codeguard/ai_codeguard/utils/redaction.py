"""Redaction utilities ensuring raw secrets never appear in output or reports."""

from __future__ import annotations

import re

REDACTED_PLACEHOLDER = "[REDACTED]"

# Used strictly to redact already-detected values or sensitive lines in logs/errors.
# This is NOT a secret-detection scanner replacement for Gitleaks.
_ASSIGNMENT_RE = re.compile(
    r"(?i)((?:api[_-]?key|secret|token|password|passwd|pwd|credential|auth(?:orization)?|client[_-]?secret|access[_-]?key|private[_-]?key)\s*[:=]\s*)(['\"]?)([^\s'\",;}{]+)(\2)"
)
_BEARER_RE = re.compile(r"(?i)(bearer\s+)([A-Za-z0-9\-._~+/]+=*)")
_PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)
_KNOWN_TOKEN_SHAPES_RE = re.compile(
    r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}\b"
    r"|\bgithub_pat_[A-Za-z0-9_]{20,}\b"
    r"|\bAKIA[0-9A-Z]{16}\b"
    r"|\bASIA[0-9A-Z]{16}\b"
    r"|\bAIza[0-9A-Za-z\-_]{20,}\b"
    r"|\bsk-(?:proj-|live-|test-)?[A-Za-z0-9\-_]{16,}\b"
    r"|\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"
)


def mask_secret_value(value: str | None) -> str:
    """Return a masked representation that never reveals the complete secret.

    Short secrets are fully replaced. Longer values retain at most 2 prefix and
    2 suffix characters so developers can distinguish findings without leaking
    usable credentials.
    """
    if not value:
        return REDACTED_PLACEHOLDER
    cleaned = value.strip()
    if len(cleaned) <= 8:
        return REDACTED_PLACEHOLDER
    if len(cleaned) <= 14:
        return f"{cleaned[:1]}***[REDACTED]***{cleaned[-1:]}"
    return f"{cleaned[:2]}***[REDACTED len={len(cleaned)}]***{cleaned[-2:]}"


def redact_text(text: str | None, known_secrets: list[str] | None = None) -> str:
    """Redact known secret substrings and sensitive patterns from free-form text."""
    if not text:
        return ""

    result = text

    if known_secrets:
        for secret in sorted(set(known_secrets), key=len, reverse=True):
            if secret and len(secret.strip()) >= 3:
                result = result.replace(secret, REDACTED_PLACEHOLDER)
                stripped = secret.strip()
                if stripped != secret:
                    result = result.replace(stripped, REDACTED_PLACEHOLDER)

    result = _PRIVATE_KEY_BLOCK_RE.sub(
        "-----BEGIN PRIVATE KEY-----\n[REDACTED]\n-----END PRIVATE KEY-----",
        result,
    )
    result = _BEARER_RE.sub(rf"\1{REDACTED_PLACEHOLDER}", result)
    result = _ASSIGNMENT_RE.sub(rf"\1\2{REDACTED_PLACEHOLDER}\4", result)
    result = _KNOWN_TOKEN_SHAPES_RE.sub(REDACTED_PLACEHOLDER, result)
    return result


def redact_evidence(
    raw_line: str | None,
    secret_value: str | None = None,
    max_length: int = 180,
) -> str:
    """Produce a safe, truncated, redacted evidence snippet for reporting."""
    secrets = [secret_value] if secret_value else None
    if raw_line:
        redacted = redact_text(raw_line, known_secrets=secrets)
        redacted = " ".join(redacted.splitlines()).strip()
        if secret_value and secret_value in raw_line:
            redacted = redacted.replace(secret_value, mask_secret_value(secret_value))
    elif secret_value:
        redacted = mask_secret_value(secret_value)
    else:
        return REDACTED_PLACEHOLDER

    if len(redacted) > max_length:
        return redacted[: max_length - 3] + "..."
    return redacted


def contains_unredacted_secret(text: str, secret_value: str) -> bool:
    """Helper used by tests and AI guards to confirm a raw secret is absent."""
    if not secret_value or len(secret_value.strip()) < 4:
        return False
    return secret_value in text or secret_value.strip() in text
