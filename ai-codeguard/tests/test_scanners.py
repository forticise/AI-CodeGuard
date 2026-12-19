"""Unit tests for Gitleaks, OSV-Scanner, and Semgrep scanner adapters."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch
import json
import tempfile
import unittest

from ai_codeguard.core.config import CodeGuardConfig
from ai_codeguard.core.exceptions import ScannerOutputError, ScannerTimeoutError
from ai_codeguard.core.models import CheckStatus
from ai_codeguard.core.severity import Severity
from ai_codeguard.scanners.dependencies import OSVScanner, parse_osv_json
from ai_codeguard.scanners.sast import SemgrepSASTScanner, parse_semgrep_json
from ai_codeguard.scanners.secrets import GitleaksScanner, parse_gitleaks_json
from ai_codeguard.utils.redaction import contains_unredacted_secret
from ai_codeguard.utils.subprocess_runner import CommandResult


class ScannerTests(unittest.TestCase):
    def test_parse_gitleaks_redacts_secret(self) -> None:
        synthetic_secret = "FAKE_CREDENTIAL_FIXTURE_987654321"
        payload = json.dumps(
            [
                {
                    "RuleID": "generic-api-key",
                    "Description": f"Matched value {synthetic_secret}",
                    "Match": f'token = "{synthetic_secret}"',
                    "Secret": synthetic_secret,
                    "File": "/tmp/project/config.py",
                    "StartLine": 14,
                    "Entropy": 4.2,
                }
            ]
        )
        findings = parse_gitleaks_json(payload, target_root=Path("/tmp/project"))
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.scanner, "secrets")
        self.assertEqual(f.file_path, "config.py")
        self.assertEqual(f.line_number, 14)
        self.assertEqual(f.severity, Severity.UNKNOWN)
        self.assertFalse(contains_unredacted_secret(json.dumps(f.to_dict()), synthetic_secret))

    def test_parse_gitleaks_malformed_raises(self) -> None:
        with self.assertRaises(ScannerOutputError):
            parse_gitleaks_json("{not valid json", target_root=Path("/tmp/project"))

    def test_parse_osv_json_extracts_authoritative_fields(self) -> None:
        payload = json.dumps(
            {
                "results": [
                    {
                        "source": {"path": "/tmp/project/package-lock.json", "type": "lockfile"},
                        "packages": [
                            {
                                "package": {"name": "example-pkg", "version": "1.0.0", "ecosystem": "npm"},
                                "groups": [{"ids": ["GHSA-test-0001"], "max_severity": "7.5"}],
                                "vulnerabilities": [
                                    {
                                        "id": "GHSA-test-0001",
                                        "aliases": ["CVE-2099-0001"],
                                        "summary": "Synthetic test vulnerability record.",
                                        "affected": [
                                            {
                                                "package": {"name": "example-pkg", "ecosystem": "npm"},
                                                "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.2.3"}]}],
                                            }
                                        ],
                                        "references": [{"url": "https://osv.dev/vulnerability/GHSA-test-0001"}],
                                    }
                                ],
                            }
                        ],
                    }
                ]
            }
        )
        findings = parse_osv_json(payload, target_root=Path("/tmp/project"))
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.rule_id, "GHSA-test-0001")
        self.assertEqual(f.package_name, "example-pkg")
        self.assertEqual(f.installed_version, "1.0.0")
        self.assertEqual(f.fixed_version, "1.2.3")
        self.assertEqual(f.severity, Severity.HIGH)
        self.assertEqual(f.vulnerability_reference, "https://osv.dev/vulnerability/GHSA-test-0001")

    def test_parse_osv_json_unknown_severity_not_invented(self) -> None:
        payload = json.dumps(
            {
                "results": [
                    {
                        "source": {"path": "/tmp/project/requirements.txt"},
                        "packages": [
                            {
                                "package": {"name": "demo-lib", "version": "0.1.0", "ecosystem": "PyPI"},
                                "vulnerabilities": [{"id": "PYSEC-2099-99", "summary": "No severity supplied."}],
                            }
                        ],
                    }
                ]
            }
        )
        findings = parse_osv_json(payload, target_root=Path("/tmp/project"))
        self.assertEqual(findings[0].severity, Severity.UNKNOWN)

    def test_parse_osv_malformed_raises(self) -> None:
        with self.assertRaises(ScannerOutputError):
            parse_osv_json("[]", target_root=Path("/tmp/project"))

    def test_parse_semgrep_json(self) -> None:
        payload = json.dumps(
            {
                "results": [
                    {
                        "check_id": "custom.python.no-eval",
                        "path": "/tmp/project/app.py",
                        "start": {"line": 8},
                        "extra": {
                            "message": "Avoid eval on untrusted input.",
                            "severity": "WARNING",
                            "lines": "eval(user_input)",
                            "metadata": {"confidence": "high", "cwe": "CWE-95"},
                        },
                    }
                ]
            }
        )
        findings = parse_semgrep_json(payload, target_root=Path("/tmp/project"))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, Severity.MEDIUM)
        self.assertEqual(findings[0].confidence, "HIGH")
        self.assertEqual(findings[0].file_path, "app.py")

    def test_missing_binaries_report_incomplete(self) -> None:
        cfg = CodeGuardConfig()
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp)
            with patch("ai_codeguard.scanners.base.find_binary", return_value=None):
                for scanner in (GitleaksScanner(), OSVScanner(), SemgrepSASTScanner()):
                    res = scanner.scan(target, cfg)
                    self.assertEqual(res.status, CheckStatus.INCOMPLETE)
                    self.assertTrue(res.errors)
                    self.assertIsNotNone(res.install_hint)

    def test_osv_timeout_handled_gracefully(self) -> None:
        cfg = CodeGuardConfig()
        scanner = OSVScanner()
        with tempfile.TemporaryDirectory() as tmp:
            with (
                patch.object(scanner, "locate_binary", return_value="/usr/bin/osv-scanner"),
                patch.object(scanner, "get_version", return_value="1.9.1"),
                patch(
                    "ai_codeguard.scanners.dependencies.run_safe_command",
                    side_effect=ScannerTimeoutError("Command timed out after 180s: osv-scanner"),
                ),
            ):
                res = scanner.scan(Path(tmp), cfg)
                self.assertEqual(res.status, CheckStatus.INCOMPLETE)
                self.assertIn("timed out", res.errors[0].lower())

    def test_osv_unexpected_exit_code_handled(self) -> None:
        cfg = CodeGuardConfig()
        scanner = OSVScanner()
        with tempfile.TemporaryDirectory() as tmp:
            with (
                patch.object(scanner, "locate_binary", return_value="/usr/bin/osv-scanner"),
                patch.object(scanner, "get_version", return_value="1.9.1"),
                patch(
                    "ai_codeguard.scanners.dependencies.run_safe_command",
                    return_value=CommandResult(
                        args=("osv-scanner",),
                        returncode=2,
                        stdout="",
                        stderr="connection refused to api.osv.dev",
                        duration_ms=25,
                    ),
                ),
            ):
                res = scanner.scan(Path(tmp), cfg)
                self.assertEqual(res.status, CheckStatus.INCOMPLETE)
                self.assertIn("network connectivity", res.errors[0].lower())

    def test_semgrep_requires_explicit_local_rules(self) -> None:
        cfg = CodeGuardConfig()
        scanner = SemgrepSASTScanner()
        with tempfile.TemporaryDirectory() as tmp:
            with (
                patch.object(scanner, "locate_binary", return_value="/usr/bin/semgrep"),
                patch.object(scanner, "get_version", return_value="1.90.0"),
            ):
                res = scanner.scan(Path(tmp), cfg)
                self.assertEqual(res.status, CheckStatus.INCOMPLETE)
                self.assertIn("licensing", res.errors[0].lower())


if __name__ == "__main__":
    unittest.main()
