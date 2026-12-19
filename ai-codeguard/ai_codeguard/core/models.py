"""Structured finding and scan-report data models.

Uses Pydantic when installed, with a strict stdlib fallback implementing the
same validation contract so the tool remains runnable in minimal Python 3.11+
environments.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any
import hashlib

from ai_codeguard import __brand__, __product__, __version__
from ai_codeguard.core.severity import Severity, normalize_severity

try:
    from pydantic import BaseModel, ConfigDict, Field, field_validator  # type: ignore

    HAS_PYDANTIC = True
except ImportError:  # pragma: no cover - exercised in stdlib-only runtimes
    HAS_PYDANTIC = False


class CheckStatus(str, Enum):
    """Explicit outcome state for every security module."""

    PASSED = "passed"
    FAILED = "failed"
    NOT_PERFORMED = "not_performed"
    INCOMPLETE = "incomplete"


class OverallStatus(str, Enum):
    """Aggregate report outcome.

    Never emits a claim that code is completely secure.
    """

    NO_ISSUES_DETECTED = "NO_ISSUES_DETECTED"
    REVIEW_REQUIRED = "REVIEW_REQUIRED"
    INCOMPLETE = "INCOMPLETE"


NO_ISSUES_STATEMENT = "No issues detected by the enabled checks."
INCOMPLETE_STATEMENT = (
    "One or more enabled checks could not complete. Results are partial."
)
REVIEW_REQUIRED_STATEMENT = (
    "Potential security issues were detected and require developer review."
)


def make_finding_id(
    scanner: str,
    rule_id: str,
    file_path: str | None = None,
    line_number: int | None = None,
    package_name: str | None = None,
    installed_version: str | None = None,
) -> str:
    """Create a deterministic, non-sensitive identifier for a finding."""
    parts = [
        scanner,
        rule_id,
        file_path or "",
        str(line_number or ""),
        package_name or "",
        installed_version or "",
    ]
    digest = hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:12]
    return f"{scanner}-{digest}"


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


if HAS_PYDANTIC:

    class SecurityFinding(BaseModel):
        """Common normalized finding model returned by all scanners."""

        model_config = ConfigDict(extra="forbid", use_enum_values=True)

        id: str
        scanner: str
        rule_id: str
        title: str
        description: str
        severity: Severity = Severity.UNKNOWN
        confidence: str | None = None
        file_path: str | None = None
        line_number: int | None = None
        package_name: str | None = None
        installed_version: str | None = None
        fixed_version: str | None = None
        vulnerability_reference: str | None = None
        remediation: str = "Review the finding and apply the recommended fix."
        redacted_evidence: str | None = None
        raw_metadata: dict[str, Any] = Field(default_factory=dict)

        @field_validator("severity", mode="before")
        @classmethod
        def _normalize_sev(cls, value: Any) -> Severity:
            return normalize_severity(value)

        @field_validator("line_number")
        @classmethod
        def _validate_line(cls, value: int | None) -> int | None:
            if value is not None and value < 1:
                return None
            return value

        def to_dict(self) -> dict[str, Any]:
            return self.model_dump(mode="json")

    class ScannerExecutionResult(BaseModel):
        """Execution summary for a single security module."""

        model_config = ConfigDict(extra="forbid", use_enum_values=True)

        scanner: str
        display_name: str
        status: CheckStatus
        scanner_version: str | None = None
        binary_path: str | None = None
        findings: list[SecurityFinding] = Field(default_factory=list)
        errors: list[str] = Field(default_factory=list)
        warnings: list[str] = Field(default_factory=list)
        duration_ms: int = 0
        install_hint: str | None = None

        def to_dict(self) -> dict[str, Any]:
            return self.model_dump(mode="json")

    class ScanReport(BaseModel):
        """Top-level report emitted by AI CodeGuard."""

        model_config = ConfigDict(extra="forbid", use_enum_values=True)

        tool_name: str = __product__
        brand: str = __brand__
        tool_version: str = __version__
        project_name: str
        target_path: str
        scan_date: str = Field(default_factory=_utc_now_iso)
        overall_status: OverallStatus
        summary_statement: str
        scanner_versions: dict[str, str | None] = Field(default_factory=dict)
        checks_performed: list[str] = Field(default_factory=list)
        checks_passed: list[str] = Field(default_factory=list)
        checks_failed: list[str] = Field(default_factory=list)
        checks_not_performed: list[str] = Field(default_factory=list)
        checks_incomplete: list[str] = Field(default_factory=list)
        total_findings: int = 0
        findings_by_severity: dict[str, int] = Field(default_factory=dict)
        module_results: list[ScannerExecutionResult] = Field(default_factory=list)
        findings: list[SecurityFinding] = Field(default_factory=list)
        errors: list[str] = Field(default_factory=list)
        threshold_exceeded: bool = False

        def to_dict(self) -> dict[str, Any]:
            return self.model_dump(mode="json")

else:

    @dataclass
    class SecurityFinding:  # type: ignore[no-redef]
        """Common normalized finding model returned by all scanners."""

        id: str
        scanner: str
        rule_id: str
        title: str
        description: str
        severity: Severity = Severity.UNKNOWN
        confidence: str | None = None
        file_path: str | None = None
        line_number: int | None = None
        package_name: str | None = None
        installed_version: str | None = None
        fixed_version: str | None = None
        vulnerability_reference: str | None = None
        remediation: str = "Review the finding and apply the recommended fix."
        redacted_evidence: str | None = None
        raw_metadata: dict[str, Any] = field(default_factory=dict)

        def __post_init__(self) -> None:
            self.severity = normalize_severity(self.severity)
            if self.line_number is not None and self.line_number < 1:
                self.line_number = None

        def to_dict(self) -> dict[str, Any]:
            data = asdict(self)
            data["severity"] = (
                self.severity.value
                if isinstance(self.severity, Enum)
                else str(self.severity)
            )
            return data

    @dataclass
    class ScannerExecutionResult:  # type: ignore[no-redef]
        """Execution summary for a single security module."""

        scanner: str
        display_name: str
        status: CheckStatus
        scanner_version: str | None = None
        binary_path: str | None = None
        findings: list[SecurityFinding] = field(default_factory=list)
        errors: list[str] = field(default_factory=list)
        warnings: list[str] = field(default_factory=list)
        duration_ms: int = 0
        install_hint: str | None = None

        def __post_init__(self) -> None:
            if not isinstance(self.status, CheckStatus):
                self.status = CheckStatus(str(self.status))

        def to_dict(self) -> dict[str, Any]:
            data = asdict(self)
            data["status"] = (
                self.status.value
                if isinstance(self.status, Enum)
                else str(self.status)
            )
            data["findings"] = [f.to_dict() for f in self.findings]
            return data

    @dataclass
    class ScanReport:  # type: ignore[no-redef]
        """Top-level report emitted by AI CodeGuard."""

        project_name: str
        target_path: str
        overall_status: OverallStatus
        summary_statement: str
        tool_name: str = __product__
        brand: str = __brand__
        tool_version: str = __version__
        scan_date: str = field(default_factory=_utc_now_iso)
        scanner_versions: dict[str, str | None] = field(default_factory=dict)
        checks_performed: list[str] = field(default_factory=list)
        checks_passed: list[str] = field(default_factory=list)
        checks_failed: list[str] = field(default_factory=list)
        checks_not_performed: list[str] = field(default_factory=list)
        checks_incomplete: list[str] = field(default_factory=list)
        total_findings: int = 0
        findings_by_severity: dict[str, int] = field(default_factory=dict)
        module_results: list[ScannerExecutionResult] = field(default_factory=list)
        findings: list[SecurityFinding] = field(default_factory=list)
        errors: list[str] = field(default_factory=list)
        threshold_exceeded: bool = False

        def __post_init__(self) -> None:
            if not isinstance(self.overall_status, OverallStatus):
                self.overall_status = OverallStatus(str(self.overall_status))

        def to_dict(self) -> dict[str, Any]:
            data = asdict(self)
            data["overall_status"] = (
                self.overall_status.value
                if isinstance(self.overall_status, Enum)
                else str(self.overall_status)
            )
            data["module_results"] = [m.to_dict() for m in self.module_results]
            data["findings"] = [f.to_dict() for f in self.findings]
            return data
