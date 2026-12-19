"""Deterministic fallback explanations and safe orchestration for AI explanations."""

from __future__ import annotations

from ai_codeguard.ai.provider import (
    AIExplanationProvider,
    build_minimal_context,
)
from ai_codeguard.core.models import SecurityFinding


def build_prompt_for_finding(finding: SecurityFinding) -> str:
    """Construct a privacy-preserving prompt using only redacted finding context."""
    ctx = build_minimal_context(finding)
    lines = [
        "Explain this verified security finding for a developer in clear, plain language.",
        "Cover: (1) why it matters, (2) potential impact, (3) remediation steps.",
        "Do NOT invent additional vulnerabilities or assume unshown code.",
        "",
        f"Scanner: {ctx.scanner}",
        f"Rule ID: {ctx.rule_id}",
        f"Severity: {ctx.severity}",
        f"Title: {ctx.title}",
        f"Description: {ctx.description}",
    ]
    if ctx.package_name:
        pkg = ctx.package_name
        if ctx.installed_version:
            pkg += f"@{ctx.installed_version}"
        lines.append(f"Package: {pkg}")
    if ctx.fixed_version:
        lines.append(f"Fixed version: {ctx.fixed_version}")
    if ctx.vulnerability_reference:
        lines.append(f"Reference: {ctx.vulnerability_reference}")
    if ctx.redacted_evidence:
        lines.append(f"Redacted evidence: {ctx.redacted_evidence}")
    return "\n".join(lines)


def explain_finding(finding: SecurityFinding, provider: AIExplanationProvider) -> str:
    """Invoke the supplied provider using only minimal redacted context."""
    context = build_minimal_context(finding)
    return provider.explain(context)
