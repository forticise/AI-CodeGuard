"""Command-line interface for Forticise AI CodeGuard.

Uses Typer when installed and falls back cleanly to Python's stdlib argparse so
the documented CLI commands run identically in minimal environments.
"""

from __future__ import annotations

from pathlib import Path
from typing import Sequence
import argparse
import sys

from ai_codeguard import __brand__, __product__, __version__
from ai_codeguard.core.config import load_config
from ai_codeguard.core.engine import ScanEngine
from ai_codeguard.core.exceptions import CodeGuardError
from ai_codeguard.core.models import OverallStatus, ScanReport
from ai_codeguard.reporters.html_report import render_html_report, write_html_report
from ai_codeguard.reporters.json_report import render_json_report, write_json_report
from ai_codeguard.reporters.terminal import render_terminal_report
from ai_codeguard.utils.filesystem import validate_output_path

try:
    import typer  # type: ignore

    HAS_TYPER = True
except ImportError:  # pragma: no cover - stdlib fallback
    HAS_TYPER = False


def _execute_scan(
    target: str,
    *,
    secrets: bool = False,
    dependencies: bool = False,
    sast: bool = False,
    output_format: str | None = None,
    output: str | None = None,
    config_path: str | None = None,
) -> int:
    target_path = Path(target).expanduser().resolve(strict=False)
    config = load_config(config_path=config_path, project_dir=target_path if target_path.is_dir() else target_path.parent)

    # If any individual module flag is passed, run only the explicitly selected modules.
    if secrets or dependencies or sast:
        enabled_modules = {
            "secrets": secrets,
            "dependencies": dependencies,
            "sast": sast,
        }
    else:
        enabled_modules = None

    fmt = (output_format or config.output.format or "terminal").strip().lower()
    if fmt not in {"terminal", "json", "html"}:
        print(f"Error: unsupported format '{fmt}'. Choose terminal, json, or html.", file=sys.stderr)
        return 2

    engine = ScanEngine()
    report = engine.run(target_path, config, enabled_modules=enabled_modules)

    if output:
        out_path = validate_output_path(output)
        if fmt == "json":
            write_json_report(report, out_path)
            print(f"JSON report written to {out_path}")
        elif fmt == "html":
            write_html_report(report, out_path)
            print(f"HTML report written to {out_path}")
        else:
            out_path.write_text(render_terminal_report(report, use_color=False), encoding="utf-8")
            print(f"Report written to {out_path}")
    else:
        if fmt == "json":
            print(render_json_report(report))
        elif fmt == "html":
            print(render_html_report(report))
        else:
            print(render_terminal_report(report, use_color=sys.stdout.isatty()), end="")

    return _exit_code_for_report(report)


def _exit_code_for_report(report: ScanReport) -> int:
    """Exit codes: 0 = no issues detected, 1 = findings detected, 2 = incomplete checks."""
    status = report.overall_status
    val = status.value if isinstance(status, OverallStatus) else str(status)
    if val == OverallStatus.REVIEW_REQUIRED.value:
        return 1
    if val == OverallStatus.INCOMPLETE.value:
        return 2
    return 0


def _build_argparse() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ai-codeguard",
        description=f"{__brand__} {__product__} - Automated developer security scanner.",
    )
    parser.add_argument(
        "--version",
        action="store_true",
        help="Display version and exit.",
    )
    subparsers = parser.add_subparsers(dest="command")

    scan_parser = subparsers.add_parser(
        "scan",
        help="Run security checks against a project directory or file.",
    )
    scan_parser.add_argument("target", nargs="?", default=".", help="Path to scan (default: .)")
    scan_parser.add_argument("--secrets", action="store_true", help="Run secret detection (Gitleaks).")
    scan_parser.add_argument("--dependencies", action="store_true", help="Run dependency scanning (OSV-Scanner).")
    scan_parser.add_argument("--sast", action="store_true", help="Run static security analysis (Semgrep adapter).")
    scan_parser.add_argument(
        "--format",
        dest="output_format",
        choices=["terminal", "json", "html"],
        default=None,
        help="Output format (terminal, json, or html).",
    )
    scan_parser.add_argument("--output", "-o", default=None, help="Write report output to file path.")
    scan_parser.add_argument("--config", "-c", default=None, help="Path to .codeguard.yaml configuration file.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args_list = list(argv) if argv is not None else sys.argv[1:]

    parser = _build_argparse()
    parsed = parser.parse_args(args_list)

    if parsed.version:
        print(f"{__brand__} {__product__} {__version__}")
        return 0

    if parsed.command == "scan":
        try:
            return _execute_scan(
                parsed.target,
                secrets=parsed.secrets,
                dependencies=parsed.dependencies,
                sast=parsed.sast,
                output_format=parsed.output_format,
                output=parsed.output,
                config_path=parsed.config,
            )
        except CodeGuardError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

    parser.print_help()
    return 0


if HAS_TYPER:  # pragma: no cover - active when typer is installed
    typer_app = typer.Typer(
        name="ai-codeguard",
        help=f"{__brand__} {__product__} - Automated developer security scanner.",
        no_args_is_help=True,
    )

    def _version_callback(value: bool) -> None:
        if value:
            typer.echo(f"{__brand__} {__product__} {__version__}")
            raise typer.Exit()

    @typer_app.callback()
    def _root_callback(
        version: bool = typer.Option(
            False,
            "--version",
            callback=_version_callback,
            is_eager=True,
            help="Display version and exit.",
        ),
    ) -> None:
        return None

    @typer_app.command("scan")
    def scan_command(
        target: str = typer.Argument(".", help="Path to scan."),
        secrets: bool = typer.Option(False, "--secrets", help="Run secret detection (Gitleaks)."),
        dependencies: bool = typer.Option(False, "--dependencies", help="Run dependency scanning (OSV-Scanner)."),
        sast: bool = typer.Option(False, "--sast", help="Run static security analysis (Semgrep adapter)."),
        output_format: str | None = typer.Option(None, "--format", help="Output format: terminal, json, html."),
        output: str | None = typer.Option(None, "--output", "-o", help="Write report output to file path."),
        config: str | None = typer.Option(None, "--config", "-c", help="Path to .codeguard.yaml file."),
    ) -> None:
        try:
            code = _execute_scan(
                target,
                secrets=secrets,
                dependencies=dependencies,
                sast=sast,
                output_format=output_format,
                output=output,
                config_path=config,
            )
        except CodeGuardError as exc:
            typer.echo(f"Error: {exc}", err=True)
            raise typer.Exit(code=2)
        raise typer.Exit(code=code)
