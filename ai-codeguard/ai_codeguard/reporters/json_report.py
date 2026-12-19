"""Machine-readable JSON report generator."""

from __future__ import annotations

from pathlib import Path
import json

from ai_codeguard.core.models import ScanReport
from ai_codeguard.utils.filesystem import safe_write_text


def render_json_report(report: ScanReport, *, indent: int = 2) -> str:
    """Serialize a ScanReport to clean UTF-8 JSON."""
    return json.dumps(report.to_dict(), indent=indent, ensure_ascii=False)


def write_json_report(report: ScanReport, output_path: Path) -> None:
    """Persist a JSON report atomically with restrictive permissions."""
    safe_write_text(output_path, render_json_report(report) + "\n")
