"""Provider-independent interface for optional AI explanations.

Core scanning never depends on an AI provider or API key.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any

from ai_codeguard.core.config import AIConfig
from ai_codeguard.core.exceptions import AIProviderError
from ai_codeguard.core.models import SecurityFinding
from ai_codeguard.utils.redaction import redact_text


@dataclass(frozen=True)
class FindingExplanationContext:
    """Minimal, strictly redacted finding context permitted for AI requests.

    Never includes complete source files or raw credentials.
    """

    scanner: str
    rule_id: str
    title: str
    description: str
    severity: str
    package_name: str | None
    installed_version: str | None
    fixed_version: str | None
    vulnerability_reference: str | None
    redacted_evidence: str | None

    def to_payload(self) -> dict[str, Any]:
        return {
            "scanner": self.scanner,
            "rule_id": self.rule_id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity,
            "package_name": self.package_name,
            "installed_version": self.installed_version,
            "fixed_version": self.fixed_version,
            "vulnerability_reference": self.vulnerability_reference,
            "redacted_evidence": self.redacted_evidence,
        }


def build_minimal_context(finding: SecurityFinding) -> FindingExplanationContext:
    """Build a minimal, redacted context object from a verified finding."""
    sev = finding.severity.value if hasattr(finding.severity, "value") else str(finding.severity)
    if finding.scanner == "secrets":
        # Never forward arbitrary raw strings from secret-scanner titles to AI providers.
        safe_title = f"Exposed secret ({finding.rule_id})"
        safe_ev = (
            redact_text(finding.redacted_evidence)
            if finding.redacted_evidence
            else None
        )
        if safe_ev and "REDACTED" not in safe_ev:
            safe_ev = "[REDACTED]"
    else:
        safe_title = redact_text(finding.title)
        safe_ev = redact_text(finding.redacted_evidence) if finding.redacted_evidence else None

    return FindingExplanationContext(
        scanner=finding.scanner,
        rule_id=finding.rule_id,
        title=safe_title,
        description=redact_text(finding.description),
        severity=sev,
        package_name=finding.package_name,
        installed_version=finding.installed_version,
        fixed_version=finding.fixed_version,
        vulnerability_reference=finding.vulnerability_reference,
        redacted_evidence=safe_ev,
    )


class AIExplanationProvider(ABC):
    """Abstract provider interface for explaining verified scanner findings."""

    name: str

    @abstractmethod
    def explain(self, context: FindingExplanationContext) -> str:
        """Return a beginner-friendly explanation for a verified finding."""


class DisabledAIProvider(AIExplanationProvider):
    """Default no-op provider ensuring zero external network calls."""

    name = "none"

    def explain(self, context: FindingExplanationContext) -> str:
        raise AIProviderError(
            "AI explanations are disabled. Enable and configure an AI provider "
            "explicitly in `.codeguard.yaml` to request explanations."
        )


def resolve_ai_provider(config: AIConfig) -> AIExplanationProvider:
    """Resolve the configured AI provider safely without bundling paid keys."""
    if not config.enabled or config.provider in ("none", "disabled"):
        return DisabledAIProvider()
    raise AIProviderError(
        f"AI provider '{config.provider}' requires explicit adapter registration and "
        "runtime credentials supplied via environment variables. "
        "Core security scanning works without an AI provider."
    )
