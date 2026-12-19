"""Gitleaks secret-detection scanner adapter.

Invokes the real `gitleaks` binary safely via subprocess argument arrays.
Does NOT implement a weak custom regex replacement for Gitleaks.
All matched secrets and sensitive lines are redacted before returning findings.
"""

from __future__ import annotations

from pathlib import Path
import json
import os
import re
import tempfile

from ai_codeguard.core.config import CodeGuardConfig
from ai_codeguard.core.exceptions import (
    ScannerNotFoundError,
    ScannerOutputError,
    ScannerTimeoutError,
)
from ai_codeguard.core.models import (
    CheckStatus,
    ScannerExecutionResult,
    SecurityFinding,
    make_finding_id,
)
from ai_codeguard.core.severity import Severity
from ai_codeguard.scanners.base import BaseScanner
from ai_codeguard.utils.filesystem import is_git_repository, sanitize_display_path
from ai_codeguard.utils.redaction import redact_evidence, redact_text
from ai_codeguard.utils.subprocess_runner import run_safe_command

GITLEAKS_INSTALL_HINT = (
    "Install Gitleaks: macOS `brew install gitleaks`, "
    "Linux/Windows releases at https://github.com/gitleaks/gitleaks/releases "
    "or `winget install Gitleaks.Gitleaks`."
)


def _build_allowlist_toml(excludes: list[str]) -> str:
    """Create a temporary Gitleaks config extending the default rules with path excludes."""
    patterns: list[str] = []
    for entry in excludes:
        cleaned = entry.strip().replace("\\", "/").strip("/")
        if not cleaned:
            continue
        escaped = re.escape(cleaned)
        patterns.append(f"'''(^|/){escaped}(/|$)'''")
    if not patterns:
        return "[extend]\nuseDefault = true\n"
    joined = ",\n    ".join(patterns)
    return (
        "[extend]\n"
        "useDefault = true\n\n"
        "[allowlist]\n"
        'description = "AI CodeGuard configured exclusions"\n'
        "paths = [\n"
        f"    {joined}\n"
        "]\n"
    )


def parse_gitleaks_json(raw_json: str, target_root: Path) -> list[SecurityFinding]:
    """Parse and strictly redact Gitleaks JSON report output."""
    stripped = raw_json.strip()
    if not stripped or stripped == "null":
        return []
    try:
        payload = json.loads(stripped)
    except json.JSONDecodeError as exc:
        raise ScannerOutputError(f"Malformed Gitleaks JSON output: {exc}") from exc

    if payload is None:
        return []
    if not isinstance(payload, list):
        raise ScannerOutputError("Expected Gitleaks JSON report to be a list of findings.")

    findings: list[SecurityFinding] = []
    for entry in payload:
        if not isinstance(entry, dict):
            continue
        rule_id = str(entry.get("RuleID") or entry.get("Rule") or "gitleaks-finding")
        description = str(
            entry.get("Description")
            or f"Potential credential detected by Gitleaks rule '{rule_id}'."
        )
        raw_secret = entry.get("Secret")
        raw_match = entry.get("Match")
        raw_line = raw_match if isinstance(raw_match, str) else None
        secret_str = raw_secret if isinstance(raw_secret, str) else None

        # Never preserve raw secrets or unredacted matches anywhere in findings.
        evidence = redact_evidence(raw_line, secret_value=secret_str)
        safe_description = redact_text(
            description, known_secrets=[secret_str] if secret_str else None
        )

        file_path = sanitize_display_path(entry.get("File"), base_dir=target_root)
        raw_line_num = entry.get("StartLine")
        line_number = raw_line_num if isinstance(raw_line_num, int) and raw_line_num > 0 else None

        commit_val = entry.get("Commit")
        safe_meta: dict[str, object] = {}
        if isinstance(commit_val, str) and commit_val.strip():
            safe_meta["commit"] = commit_val.strip()[:40]
        if isinstance(entry.get("Tags"), list):
            safe_meta["tags"] = [str(t)[:64] for t in entry["Tags"][:10]]
        if isinstance(entry.get("Entropy"), (int, float)):
            safe_meta["entropy"] = round(float(entry["Entropy"]), 3)

        finding_id = make_finding_id(
            scanner="secrets",
            rule_id=rule_id,
            file_path=file_path or None,
            line_number=line_number,
        )

        findings.append(
            SecurityFinding(
                id=finding_id,
                scanner="secrets",
                rule_id=rule_id,
                title=f"Exposed secret ({rule_id})",
                description=safe_description,
                # Gitleaks does not emit standardized severity ratings; leave UNKNOWN
                # rather than fabricating scores unless rule metadata supplies one.
                severity=Severity.UNKNOWN,
                confidence=None,
                file_path=file_path or None,
                line_number=line_number,
                remediation=(
                    "Revoke and rotate the exposed credential immediately, remove it "
                    "from source code (and Git history if committed), and load it from "
                    "a secret manager or environment variable."
                ),
                redacted_evidence=evidence,
                raw_metadata=safe_meta,
            )
        )
    return findings


class GitleaksScanner(BaseScanner):
    """Secret detection module powered by Gitleaks."""

    name = "secrets"
    display_name = "Secret Detection (Gitleaks)"
    binary_name = "gitleaks"
    install_hint = GITLEAKS_INSTALL_HINT

    def version_args(self) -> list[str]:
        return ["version"]

    def scan(self, target: Path, config: CodeGuardConfig) -> ScannerExecutionResult:
        binary = self.locate_binary()
        if not binary:
            return ScannerExecutionResult(
                scanner=self.name,
                display_name=self.display_name,
                status=CheckStatus.INCOMPLETE,
                errors=[
                    "Gitleaks binary ('gitleaks') is not installed or not on PATH. "
                    "Secret detection was not executed."
                ],
                install_hint=self.install_hint,
            )

        version = self.get_version(binary)
        timeout = config.timeouts.secrets

        tmp_report_fd, tmp_report_path = tempfile.mkstemp(
            prefix="codeguard-gitleaks-", suffix=".json"
        )
        os.close(tmp_report_fd)
        tmp_config_path: str | None = None

        try:
            args = [binary, "detect"]
            # Scan Git history if target is a Git repo; otherwise scan directory files.
            if not (target.is_dir() and is_git_repository(target)):
                args.append("--no-git")

            args.extend(
                [
                    "--source",
                    str(target),
                    "--report-format",
                    "json",
                    "--report-path",
                    tmp_report_path,
                    "--redact",
                    "--exit-code",
                    "1",
                    "--no-banner",
                ]
            )

            if config.exclude:
                cfg_fd, tmp_config_path = tempfile.mkstemp(
                    prefix="codeguard-gitleaks-cfg-", suffix=".toml"
                )
                os.close(cfg_fd)
                Path(tmp_config_path).write_text(
                    _build_allowlist_toml(config.exclude), encoding="utf-8"
                )
                args.extend(["--config", tmp_config_path])

            result = run_safe_command(args, timeout=timeout)

            # Gitleaks returns 0 (clean) or 1 (findings detected when --exit-code 1).
            if result.returncode not in (0, 1):
                err_text = redact_text(result.stderr.strip() or result.stdout.strip())
                return ScannerExecutionResult(
                    scanner=self.name,
                    display_name=self.display_name,
                    status=CheckStatus.INCOMPLETE,
                    scanner_version=version,
                    binary_path=binary,
                    errors=[
                        f"Gitleaks exited unexpectedly with code {result.returncode}: "
                        f"{err_text[:400] or 'no error output'}"
                    ],
                    duration_ms=result.duration_ms,
                )

            report_file = Path(tmp_report_path)
            raw_json = report_file.read_text(encoding="utf-8", errors="replace") if report_file.exists() else ""
            findings = parse_gitleaks_json(raw_json, target_root=target if target.is_dir() else target.parent)

            status = CheckStatus.FAILED if findings else CheckStatus.PASSED
            warnings: list[str] = []
            if result.truncated:
                warnings.append("Gitleaks output exceeded the maximum buffer cap and was truncated.")

            return ScannerExecutionResult(
                scanner=self.name,
                display_name=self.display_name,
                status=status,
                scanner_version=version,
                binary_path=binary,
                findings=findings,
                warnings=warnings,
                duration_ms=result.duration_ms,
            )

        except ScannerNotFoundError as exc:
            return ScannerExecutionResult(
                scanner=self.name,
                display_name=self.display_name,
                status=CheckStatus.INCOMPLETE,
                errors=[str(exc)],
                install_hint=self.install_hint,
            )
        except ScannerTimeoutError as exc:
            return ScannerExecutionResult(
                scanner=self.name,
                display_name=self.display_name,
                status=CheckStatus.INCOMPLETE,
                scanner_version=version,
                binary_path=binary,
                errors=[str(exc)],
            )
        except ScannerOutputError as exc:
            return ScannerExecutionResult(
                scanner=self.name,
                display_name=self.display_name,
                status=CheckStatus.INCOMPLETE,
                scanner_version=version,
                binary_path=binary,
                errors=[redact_text(str(exc))],
            )
        finally:
            for path_str in (tmp_report_path, tmp_config_path):
                if path_str:
                    try:
                        Path(path_str).unlink(missing_ok=True)
                    except OSError:
                        pass
