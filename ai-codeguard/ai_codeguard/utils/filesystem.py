"""Safe filesystem and path-handling utilities."""

from __future__ import annotations

from pathlib import Path
import os
import re

from ai_codeguard.core.exceptions import PathSecurityError

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")


def sanitize_display_path(raw_path: str | None, base_dir: Path | None = None) -> str:
    """Normalize a reported file path for safe display without control chars."""
    if not raw_path:
        return ""
    cleaned = _CONTROL_CHAR_RE.sub("", str(raw_path))
    if base_dir is not None:
        try:
            candidate = Path(cleaned)
            if candidate.is_absolute():
                resolved = candidate.resolve(strict=False)
                base_resolved = base_dir.resolve(strict=False)
                rel = resolved.relative_to(base_resolved)
                return rel.as_posix()
        except ValueError:
            pass
    return cleaned.replace("\\", "/")


def validate_scan_target(target: str | Path) -> Path:
    """Resolve and validate a scan target path.

    Rejects null bytes and missing paths. Accepts both directories and single
    files, though directory scanning is the primary workflow.
    """
    raw = str(target)
    if "\x00" in raw:
        raise PathSecurityError("Scan target contains invalid null byte.")
    if not raw.strip():
        raise PathSecurityError("Scan target cannot be empty.")

    resolved = Path(raw).expanduser().resolve(strict=False)
    if not resolved.exists():
        raise PathSecurityError(f"Scan target does not exist: {raw}")
    if not (resolved.is_dir() or resolved.is_file()):
        raise PathSecurityError(f"Scan target is not a regular file or directory: {raw}")
    return resolved


def validate_output_path(output_path: str | Path, allowed_base: Path | None = None) -> Path:
    """Validate a report output file path and prevent invalid characters."""
    raw = str(output_path)
    if "\x00" in raw:
        raise PathSecurityError("Output path contains invalid null byte.")
    if not raw.strip():
        raise PathSecurityError("Output path cannot be empty.")

    resolved = Path(raw).expanduser().resolve(strict=False)
    if allowed_base is not None:
        base_resolved = allowed_base.resolve(strict=False)
        try:
            resolved.relative_to(base_resolved)
        except ValueError as exc:
            raise PathSecurityError(
                f"Output path must reside inside {base_resolved}."
            ) from exc

    if resolved.exists() and resolved.is_dir():
        raise PathSecurityError(f"Output path points to a directory: {resolved}")
    return resolved


def safe_write_text(path: Path, content: str) -> None:
    """Write text atomically to parent-created path with restrictive permissions."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    try:
        tmp_path.write_text(content, encoding="utf-8")
        try:
            os.chmod(tmp_path, 0o600)
        except OSError:
            pass
        tmp_path.replace(path)
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def is_git_repository(path: Path) -> bool:
    """Return True if path resides inside a Git repository."""
    current = path if path.is_dir() else path.parent
    for candidate in (current, *current.parents):
        if (candidate / ".git").exists():
            return True
    return False
