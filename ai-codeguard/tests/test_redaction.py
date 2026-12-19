"""Unit tests for secret redaction and AI privacy boundaries."""

from __future__ import annotations

import unittest

from ai_codeguard.ai.explanations import build_prompt_for_finding
from ai_codeguard.core.models import SecurityFinding
from ai_codeguard.core.severity import Severity
from ai_codeguard.utils.redaction import (
    REDACTED_PLACEHOLDER,
    contains_unredacted_secret,
    mask_secret_value,
    redact_evidence,
    redact_text,
)


class RedactionTests(unittest.TestCase):
    def test_mask_short_secret_fully_redacts(self) -> None:
        self.assertEqual(mask_secret_value("abc123"), REDACTED_PLACEHOLDER)
        self.assertEqual(mask_secret_value(""), REDACTED_PLACEHOLDER)
        self.assertEqual(mask_secret_value(None), REDACTED_PLACEHOLDER)

    def test_mask_long_secret_hides_middle(self) -> None:
        # Clearly synthetic placeholder string (not a real credential).
        synthetic = "SYNTHETIC_TEST_VALUE_000123456789"
        masked = mask_secret_value(synthetic)
        self.assertNotIn(synthetic, masked)
        self.assertIn("REDACTED", masked)

    def test_redact_assignment_and_bearer_patterns(self) -> None:
        raw = "password = 'synthetic-demo-password-99'\nAuthorization: Bearer synthetic.token.value"
        redacted = redact_text(raw)
        self.assertNotIn("synthetic-demo-password-99", redacted)
        self.assertNotIn("synthetic.token.value", redacted)
        self.assertIn(REDACTED_PLACEHOLDER, redacted)

    def test_redact_known_secret_in_evidence(self) -> None:
        synthetic_secret = "FAKE_EXAMPLE_SECRET_DO_NOT_USE_7788"
        raw_line = f'const key = "{synthetic_secret}";'
        ev = redact_evidence(raw_line, secret_value=synthetic_secret)
        self.assertFalse(contains_unredacted_secret(ev, synthetic_secret))

    def test_redact_private_key_block(self) -> None:
        synthetic_pem = (
            "-----BEGIN RSA PRIVATE KEY-----\n"
            "SYNTHETICKEYDATA1234567890\n"
            "-----END RSA PRIVATE KEY-----"
        )
        redacted = redact_text(synthetic_pem)
        self.assertNotIn("SYNTHETICKEYDATA1234567890", redacted)
        self.assertIn(REDACTED_PLACEHOLDER, redacted)

    def test_ai_prompt_excludes_raw_secret(self) -> None:
        synthetic = "SYNTHETIC_TOKEN_PLACEHOLDER_XYZ123"
        finding = SecurityFinding(
            id="secrets-abc123",
            scanner="secrets",
            rule_id="generic-api-key",
            title=f"Exposed secret {synthetic}",
            description=f"Found password={synthetic} in sample config.",
            severity=Severity.UNKNOWN,
            redacted_evidence=f"api_key={synthetic}",
        )
        prompt = build_prompt_for_finding(finding)
        self.assertFalse(contains_unredacted_secret(prompt, synthetic))


if __name__ == "__main__":
    unittest.main()
