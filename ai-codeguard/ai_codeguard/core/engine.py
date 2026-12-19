"""Scan orchestration engine coordinating configured security modules."""

from __future__ import annotations

from pathlib import Path
from typing import Sequence

from ai_codeguard.core.config import CodeGuardConfig
from ai_codeguard.core.models import (
    CheckStatus,
    INCOMPLETE_STATEMENT,
    NO_ISSUES_STATEMENT,
    OverallStatus,
    REVIEW_REQUIRED_STATEMENT,
    ScanReport,
    ScannerExecutionResult,
    SecurityFinding,
)
from ai_codeguard.core.severity import Severity, meets_threshold, normalize_severity
from ai_codeguard.scanners.base import BaseScanner
from ai_codeguard.scanners.dependencies import OSVScanner
from ai_codeguard.scanners.sast import SemgrepSASTScanner
from ai_codeguard.scanners.secrets import GitleaksScanner
from ai_codeguard.utils.filesystem import validate_scan_target


def default_scanners() -> list[BaseScanner]:
    return [GitleaksScanner(), OSVScanner(), SemgrepSASTScanner()]


def _severity_key(finding: SecurityFinding) -> str:
    sev = normalize_severity(finding.severity)
    return sev.value


class ScanEngine:
    """Runs selected scanners and aggregates normalized, honest results."""

    def __init__(self, scanners: Sequence[BaseScanner] | None = None) -> None:
        self.scanners: list[BaseScanner] = list(scanners) if scanners is not None else default_scanners()

    def run(
        self,
        target: str | Path,
        config: CodeGuardConfig,
        *,
        enabled_modules: dict[str, bool] | None = None,
    ) -> ScanReport:
        resolved_target = validate_scan_target(target)
        project_name = resolved_target.name or str(resolved_target)

        module_flags = {
            "secrets": config.scanners.secrets,
            "dependencies": config.scanners.dependencies,
            "sast": config.scanners.sast,
        }
        if enabled_modules:
            module_flags.update(enabled_modules)

        module_results: list[ScannerExecutionResult] = []
        all_findings: list[SecurityFinding] = []
        scanner_versions: dict[str, str | None] = {}
        checks_performed: list[str] = []
        checks_passed: list[str] = []
        checks_failed: list[str] = []
        checks_not_performed: list[str] = []
        checks_incomplete: list[str] = []
        all_errors: list[str] = []

        for scanner in self.scanners:
            is_enabled = module_flags.get(scanner.name, False)
            if not is_enabled:
                checks_not_performed.append(scanner.name)
                module_results.append(
                    ScannerExecutionResult(
                        scanner=scanner.name,
                        display_name=scanner.display_name,
                        status=CheckStatus.NOT_PERFORMED,
                        scanner_version=None,
                    )
                )
                continue

            checks_performed.append(scanner.name)
            try:
                result = scanner.scan(resolved_target, config)
            except Exception as exc:  # Defensive isolation per module
                result = ScannerExecutionResult(
                    scanner=scanner.name,
                    display_name=scanner.display_name,
                    status=CheckStatus.INCOMPLETE,
                    errors=[f"Unhandled error in {scanner.name}: {exc}"],
                )

            scanner_versions[scanner.name] = result.scanner_version
            module_results.append(result)
            all_findings.extend(result.findings)
            all_errors.extend(result.errors)

            status_val = result.status.value if isinstance(result.status, CheckStatus) else str(result.status)
            if status_val == CheckStatus.PASSED.value:
                checks_passed.append(scanner.name)
            elif status_val == CheckStatus.FAILED.value:
                checks_failed.append(scanner.name)
            elif status_val == CheckStatus.INCOMPLETE.value:
                checks_incomplete.append(scanner.name)
            else:
                checks_not_performed.append(scanner.name)

        counts: dict[str, int] = {sev.value: 0 for sev in Severity}
        threshold_exceeded = False
        for finding in all_findings:
            key = _severity_key(finding)
            counts[key] = counts.get(key, 0) + 1
            if meets_threshold(normalize_severity(finding.severity), config.severity_threshold):
                threshold_exceeded = True

        if all_findings:
            overall = OverallStatus.REVIEW_REQUIRED
            summary = REVIEW_REQUIRED_STATEMENT
        elif checks_incomplete or not checks_performed:
            overall = OverallStatus.INCOMPLETE
            summary = INCOMPLETE_STATEMENT
        else:
            overall = OverallStatus.NO_ISSUES_DETECTED
            summary = NO_ISSUES_STATEMENT

        return ScanReport(
            project_name=project_name,
            target_path=str(resolved_target),
            overall_status=overall,
            summary_statement=summary,
            scanner_versions=scanner_versions,
            checks_performed=checks_performed,
            checks_passed=checks_passed,
            checks_failed=checks_failed,
            checks_not_performed=checks_not_performed,
            checks_incomplete=checks_incomplete,
            total_findings=len(all_findings),
            findings_by_severity=counts,
            module_results=module_results,
            findings=all_findings,
            errors=all_errors,
            threshold_exceeded=threshold_exceeded,
        )
