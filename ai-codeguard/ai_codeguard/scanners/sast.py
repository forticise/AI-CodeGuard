"""Modular static security analysis (SAST) adapter.

LICENSING NOTICE:
Semgrep's CLI engine is LGPL-2.1, while the hosted Semgrep Registry ruleset
carries restrictive commercial/competing-service terms. AI CodeGuard therefore
does NOT bundle or redistribute Semgrep Registry rules. Users explicitly supply
local rule directories or files (e.g., Apache-2.0/MIT community rules or
internal custom rules) via `.codeguard.yaml` (`scanners.sast_rules_paths`).
"""

from __future__ import annotations

from pathlib import Path
import json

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
from ai_codeguard.core.severity import normalize_severity
from ai_codeguard.scanners.base import BaseScanner
from ai_codeguard.utils.filesystem import sanitize_display_path
from ai_codeguard.utils.redaction import redact_evidence, redact_text
from ai_codeguard.utils.subprocess_runner import run_safe_command

SEMGREP_INSTALL_HINT = (
    "Install Semgrep CLI (LGPL-2.1): `pip install semgrep` or `brew install semgrep`. "
    "Provide legally compatible local rules via `scanners.sast_rules_paths` in `.codeguard.yaml`."
)


def parse_semgrep_json(raw_json: str, target_root: Path) -> list[SecurityFinding]:
    """Parse Semgrep JSON output into normalized SecurityFinding objects."""
    stripped = raw_json.strip()
    if not stripped:
        return []
    try:
        payload = json.loads(stripped)
    except json.JSONDecodeError as exc:
        raise ScannerOutputError(f"Malformed Semgrep JSON output: {exc}") from exc

    if not isinstance(payload, dict):
        raise ScannerOutputError("Expected Semgrep JSON output to be an object.")

    results = payload.get("results")
    if results is None:
        return []
    if not isinstance(results, list):
        raise ScannerOutputError("Expected Semgrep 'results' field to be a list.")

    findings: list[SecurityFinding] = []
    for entry in results:
        if not isinstance(entry, dict):
            continue
        rule_id = str(entry.get("check_id") or "semgrep-finding")
        extra = entry.get("extra") if isinstance(entry.get("extra"), dict) else {}
        message = str(extra.get("message") or f"Static analysis match for rule '{rule_id}'.")
        severity = normalize_severity(extra.get("severity"))
        metadata = extra.get("metadata") if isinstance(extra.get("metadata"), dict) else {}
        confidence = (
            str(metadata["confidence"]).upper()
            if isinstance(metadata.get("confidence"), str) and metadata["confidence"].strip()
            else None
        )
        raw_lines = extra.get("lines")
        evidence = redact_evidence(raw_lines if isinstance(raw_lines, str) else None)
        file_path = sanitize_display_path(entry.get("path"), base_dir=target_root)
        start = entry.get("start") if isinstance(entry.get("start"), dict) else {}
        raw_line_num = start.get("line")
        line_number = raw_line_num if isinstance(raw_line_num, int) and raw_line_num > 0 else None

        references = metadata.get("references")
        vuln_ref = None
        if isinstance(references, list):
            for ref in references:
                if isinstance(ref, str) and ref.startswith(("https://", "http://")):
                    vuln_ref = ref
                    break

        fix_hint = extra.get("fix")
        remediation = (
            f"Consider the suggested pattern adjustment for '{rule_id}' and review surrounding logic."
            if isinstance(fix_hint, str) and fix_hint.strip()
            else "Review the flagged code path and apply input validation, encoding, or safer API alternatives as appropriate."
        )

        safe_meta: dict[str, object] = {}
        if isinstance(metadata.get("cwe"), (str, list)):
            safe_meta["cwe"] = metadata["cwe"]
        if isinstance(metadata.get("owasp"), (str, list)):
            safe_meta["owasp"] = metadata["owasp"]

        finding_id = make_finding_id(
            scanner="sast",
            rule_id=rule_id,
            file_path=file_path or None,
            line_number=line_number,
        )

        findings.append(
            SecurityFinding(
                id=finding_id,
                scanner="sast",
                rule_id=rule_id,
                title=f"Static check: {rule_id.split('.')[-1]}",
                description=redact_text(message),
                severity=severity,
                confidence=confidence,
                file_path=file_path or None,
                line_number=line_number,
                vulnerability_reference=vuln_ref,
                remediation=remediation,
                redacted_evidence=evidence,
                raw_metadata=safe_meta,
            )
        )
    return findings


class SemgrepSASTScanner(BaseScanner):
    """Licensing-safe static analysis adapter invoking local Semgrep rules."""

    name = "sast"
    display_name = "Static Security Analysis (Semgrep adapter)"
    binary_name = "semgrep"
    install_hint = SEMGREP_INSTALL_HINT

    def _resolve_rule_paths(self, target: Path, config: CodeGuardConfig) -> list[str]:
        """Resolve only explicitly configured local rule files/directories."""
        resolved: list[str] = []
        base_dir = target if target.is_dir() else target.parent
        for entry in config.scanners.sast_rules_paths:
            candidate = Path(entry)
            if not candidate.is_absolute():
                candidate = base_dir / candidate
            resolved_path = candidate.resolve(strict=False)
            if resolved_path.exists():
                resolved.append(str(resolved_path))
        return resolved

    def scan(self, target: Path, config: CodeGuardConfig) -> ScannerExecutionResult:
        binary = self.locate_binary()
        if not binary:
            return ScannerExecutionResult(
                scanner=self.name,
                display_name=self.display_name,
                status=CheckStatus.INCOMPLETE,
                errors=[
                    "Semgrep binary ('semgrep') is not installed or not on PATH. "
                    "Static security analysis was not executed."
                ],
                install_hint=self.install_hint,
            )

        version = self.get_version(binary)
        rule_paths = self._resolve_rule_paths(target, config)
        if not rule_paths:
            return ScannerExecutionResult(
                scanner=self.name,
                display_name=self.display_name,
                status=CheckStatus.INCOMPLETE,
                scanner_version=version,
                binary_path=binary,
                errors=[
                    "No local SAST rule paths configured or found. For licensing compliance, "
                    "AI CodeGuard does not bundle Semgrep Registry rules. Configure "
                    "`scanners.sast_rules_paths` in `.codeguard.yaml` with legally compatible local rules."
                ],
                install_hint=self.install_hint,
            )

        timeout = config.timeouts.sast
        args = [binary, "scan", "--json", "--quiet", "--metrics=off"]
        for rule_path in rule_paths:
            args.extend(["--config", rule_path])
        for excl in config.exclude:
            args.extend(["--exclude", excl])
        args.append(str(target))

        try:
            result = run_safe_command(args, timeout=timeout)
            # Semgrep returns 0 (no findings or findings without --error) or 1 (findings with --error).
            if result.returncode not in (0, 1):
                err_msg = redact_text(result.stderr.strip() or result.stdout.strip())
                return ScannerExecutionResult(
                    scanner=self.name,
                    display_name=self.display_name,
                    status=CheckStatus.INCOMPLETE,
                    scanner_version=version,
                    binary_path=binary,
                    errors=[
                        f"Semgrep exited with code {result.returncode}: "
                        f"{err_msg[:400] or 'no error output'}"
                    ],
                    duration_ms=result.duration_ms,
                )

            findings = parse_semgrep_json(
                result.stdout, target_root=target if target.is_dir() else target.parent
            )
            status = CheckStatus.FAILED if findings else CheckStatus.PASSED
            warnings: list[str] = []
            if result.truncated:
                warnings.append("Semgrep output exceeded the maximum buffer cap and was truncated.")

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
