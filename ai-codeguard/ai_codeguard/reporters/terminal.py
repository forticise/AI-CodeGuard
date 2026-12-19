"""Terminal report presentation using Rich when available, with clean stdlib fallback."""

from __future__ import annotations

from io import StringIO

from ai_codeguard.core.models import CheckStatus, OverallStatus, ScanReport

try:
    from rich.console import Console  # type: ignore
    from rich.table import Table  # type: ignore

    HAS_RICH = True
except ImportError:  # pragma: no cover - stdlib fallback
    HAS_RICH = False


_STATUS_LABELS: dict[str, str] = {
    CheckStatus.PASSED.value: "PASSED",
    CheckStatus.FAILED.value: "FINDINGS",
    CheckStatus.INCOMPLETE.value: "INCOMPLETE",
    CheckStatus.NOT_PERFORMED.value: "NOT RUN",
}


def render_terminal_report(report: ScanReport, *, use_color: bool = False) -> str:
    """Render a readable terminal summary using only real scanner output."""
    if HAS_RICH and use_color:  # pragma: no cover
        buf = StringIO()
        console = Console(file=buf, force_terminal=True, width=92)
        console.print("[bold]FORTICISE AI CODEGUARD[/bold]")
        console.print("Developer Security Scanner")
        console.print(f"Project: {report.project_name}")
        console.print(f"Scan date: {report.scan_date}\n")

        table = Table(show_header=True, header_style="bold")
        table.add_column("#", justify="right", width=3)
        table.add_column("Module")
        table.add_column("Status")
        table.add_column("Version")
        table.add_column("Findings", justify="right")

        for idx, mod in enumerate(report.module_results, start=1):
            st = mod.status.value if isinstance(mod.status, CheckStatus) else str(mod.status)
            table.add_row(
                str(idx),
                mod.display_name,
                _STATUS_LABELS.get(st, st.upper()),
                mod.scanner_version or "—",
                str(len(mod.findings)),
            )
        console.print(table)
        console.print(f"\nOverall result: [bold]{report.overall_status.value if isinstance(report.overall_status, OverallStatus) else report.overall_status}[/bold]")
        console.print(report.summary_statement)
        return buf.getvalue()

    lines: list[str] = [
        "FORTICISE AI CODEGUARD",
        "Developer Security Scanner",
        f"Project: {report.project_name}",
        f"Scan date: {report.scan_date}",
        "",
    ]

    for idx, mod in enumerate(report.module_results, start=1):
        st = mod.status.value if isinstance(mod.status, CheckStatus) else str(mod.status)
        label = _STATUS_LABELS.get(st, st.upper())
        ver = f" ({mod.scanner_version})" if mod.scanner_version else ""
        lines.append(f"[{idx}] {mod.display_name}{ver} - {label} ({len(mod.findings)} findings)")
        for err in mod.errors:
            lines.append(f"    Error: {err}")
        for warn in mod.warnings:
            lines.append(f"    Note: {warn}")
        if mod.install_hint and st == CheckStatus.INCOMPLETE.value:
            lines.append(f"    Setup: {mod.install_hint}")

    by_scanner = {"secrets": 0, "dependencies": 0, "sast": 0}
    for finding in report.findings:
        if finding.scanner in by_scanner:
            by_scanner[finding.scanner] += 1

    overall_val = (
        report.overall_status.value
        if isinstance(report.overall_status, OverallStatus)
        else str(report.overall_status)
    )

    lines.extend(
        [
            "",
            "Scan Summary:",
            f"  Secrets detected: {by_scanner['secrets']}",
            f"  Dependency vulnerabilities: {by_scanner['dependencies']}",
            f"  Static findings: {by_scanner['sast']}",
            f"  Total findings: {report.total_findings}",
            f"  Checks passed: {', '.join(report.checks_passed) or 'none'}",
            f"  Checks failed: {', '.join(report.checks_failed) or 'none'}",
            f"  Checks incomplete: {', '.join(report.checks_incomplete) or 'none'}",
            f"  Checks not performed: {', '.join(report.checks_not_performed) or 'none'}",
            f"Overall result: {overall_val}",
            report.summary_statement,
        ]
    )

    if report.findings:
        lines.append("")
        lines.append("Findings:")
        for finding in report.findings:
            loc = finding.file_path or "—"
            if finding.line_number:
                loc = f"{loc}:{finding.line_number}"
            sev_val = finding.severity.value if hasattr(finding.severity, "value") else str(finding.severity)
            lines.append(f"  - [{sev_val}] {finding.title} ({loc})")
            if finding.redacted_evidence:
                lines.append(f"    Evidence: {finding.redacted_evidence}")
            if finding.fixed_version:
                lines.append(f"    Fixed in: {finding.fixed_version}")
            if finding.vulnerability_reference:
                lines.append(f"    Reference: {finding.vulnerability_reference}")
            lines.append(f"    Remediation: {finding.remediation}")

    return "\n".join(lines) + "\n"
