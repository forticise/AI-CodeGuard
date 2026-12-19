"""Unit tests for ScanEngine, configuration validation, paths, and reporters."""

from __future__ import annotations

from pathlib import Path
import json
import tempfile
import unittest

from ai_codeguard.core.config import CodeGuardConfig, parse_yaml_text, validate_config_dict
from ai_codeguard.core.engine import ScanEngine
from ai_codeguard.core.exceptions import ConfigError, PathSecurityError
from ai_codeguard.core.models import (
    CheckStatus,
    NO_ISSUES_STATEMENT,
    OverallStatus,
    ScannerExecutionResult,
    SecurityFinding,
)
from ai_codeguard.core.severity import Severity
from ai_codeguard.reporters.html_report import render_html_report
from ai_codeguard.reporters.json_report import render_json_report
from ai_codeguard.reporters.terminal import render_terminal_report
from ai_codeguard.scanners.base import BaseScanner
from ai_codeguard.utils.filesystem import sanitize_display_path, validate_scan_target


class _StubScanner(BaseScanner):
    def __init__(self, name: str, result: ScannerExecutionResult) -> None:
        self.name = name
        self.display_name = f"Stub {name}"
        self.binary_name = name
        self.install_hint = ""
        self._result = result

    def scan(self, target: Path, config: CodeGuardConfig) -> ScannerExecutionResult:
        return self._result


class EngineAndConfigTests(unittest.TestCase):
    def test_no_issues_uses_honest_statement(self) -> None:
        engine = ScanEngine(
            scanners=[
                _StubScanner(
                    "secrets",
                    ScannerExecutionResult(
                        scanner="secrets",
                        display_name="Secrets",
                        status=CheckStatus.PASSED,
                        scanner_version="8.21.2",
                    ),
                )
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            report = engine.run(tmp, CodeGuardConfig(), enabled_modules={"secrets": True, "dependencies": False, "sast": False})
            self.assertEqual(report.overall_status, OverallStatus.NO_ISSUES_DETECTED)
            self.assertEqual(report.summary_statement, NO_ISSUES_STATEMENT)
            self.assertNotIn("completely secure", report.summary_statement.lower())

    def test_incomplete_module_marks_report_incomplete(self) -> None:
        engine = ScanEngine(
            scanners=[
                _StubScanner(
                    "secrets",
                    ScannerExecutionResult(
                        scanner="secrets",
                        display_name="Secrets",
                        status=CheckStatus.INCOMPLETE,
                        errors=["Missing binary"],
                    ),
                ),
                _StubScanner(
                    "dependencies",
                    ScannerExecutionResult(
                        scanner="dependencies",
                        display_name="Dependencies",
                        status=CheckStatus.PASSED,
                    ),
                ),
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            report = engine.run(tmp, CodeGuardConfig(), enabled_modules={"secrets": True, "dependencies": True, "sast": False})
            self.assertEqual(report.overall_status, OverallStatus.INCOMPLETE)
            self.assertEqual(report.checks_incomplete, ["secrets"])
            self.assertEqual(report.checks_passed, ["dependencies"])

    def test_findings_escape_html_and_include_csp(self) -> None:
        xss_probe = "<script>alert(1)</script>"
        engine = ScanEngine(
            scanners=[
                _StubScanner(
                    "sast",
                    ScannerExecutionResult(
                        scanner="sast",
                        display_name="SAST",
                        status=CheckStatus.FAILED,
                        findings=[
                            SecurityFinding(
                                id="sast-1",
                                scanner="sast",
                                rule_id="xss-test",
                                title=xss_probe,
                                description=f"Untrusted text {xss_probe}",
                                severity=Severity.HIGH,
                                file_path="src/evil.js",
                                line_number=3,
                                vulnerability_reference="javascript:alert(1)",
                                redacted_evidence=xss_probe,
                            )
                        ],
                    ),
                )
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            report = engine.run(tmp, CodeGuardConfig(), enabled_modules={"sast": True})
            html = render_html_report(report)
            self.assertIn("Content-Security-Policy", html)
            self.assertNotIn("<script>alert(1)</script>", html)
            self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html)
            self.assertNotIn("javascript:alert(1)", html)

            parsed_json = json.loads(render_json_report(report))
            self.assertEqual(parsed_json["total_findings"], 1)

            term = render_terminal_report(report)
            self.assertIn("FORTICISE AI CODEGUARD", term)
            self.assertIn("REVIEW_REQUIRED", term)

    def test_config_rejects_inline_credentials(self) -> None:
        raw = parse_yaml_text("version: 1\nai:\n  enabled: false\n  api_key: nope\n")
        with self.assertRaises(ConfigError):
            validate_config_dict(raw)

    def test_config_rejects_send_full_source(self) -> None:
        raw = parse_yaml_text("version: 1\nai:\n  send_full_source: true\n")
        with self.assertRaises(ConfigError):
            validate_config_dict(raw)

    def test_config_rejects_invalid_timeout_and_format(self) -> None:
        with self.assertRaises(ConfigError):
            validate_config_dict({"version": 1, "timeouts": {"secrets": 0}})
        with self.assertRaises(ConfigError):
            validate_config_dict({"version": 1, "output": {"format": "xml"}})

    def test_valid_example_config_parses(self) -> None:
        example_path = Path(__file__).resolve().parent.parent / "examples" / "codeguard.example.yaml"
        cfg = validate_config_dict(parse_yaml_text(example_path.read_text(encoding="utf-8")))
        self.assertEqual(cfg.version, 1)
        self.assertFalse(cfg.ai.enabled)
        self.assertFalse(cfg.ai.send_full_source)

    def test_untrusted_path_and_control_chars(self) -> None:
        with self.assertRaises(PathSecurityError):
            validate_scan_target("bad\x00path")
        with self.assertRaises(PathSecurityError):
            validate_scan_target("/definitely/nonexistent/path/for/codeguard")
        cleaned = sanitize_display_path("src/file\x1b[31m.py")
        self.assertNotIn("\x1b", cleaned)


if __name__ == "__main__":
    unittest.main()
