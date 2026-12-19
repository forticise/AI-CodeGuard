"""Safe subprocess execution wrapper without shell invocation."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import shutil
import subprocess
import time

from ai_codeguard.core.exceptions import (
    ScannerError,
    ScannerNotFoundError,
    ScannerTimeoutError,
)
from ai_codeguard.utils.redaction import redact_text

DEFAULT_MAX_OUTPUT_BYTES = 16 * 1024 * 1024  # 16 MiB cap


@dataclass(frozen=True)
class CommandResult:
    """Captured result from executing an external binary."""

    args: tuple[str, ...]
    returncode: int
    stdout: str
    stderr: str
    duration_ms: int
    truncated: bool = False


def find_binary(name: str) -> str | None:
    """Locate an executable on PATH safely without shell expansion."""
    return shutil.which(name)


def run_safe_command(
    args: list[str],
    *,
    cwd: Path | None = None,
    timeout: int = 120,
    env: dict[str, str] | None = None,
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
) -> CommandResult:
    """Execute an external command safely via argument array (shell=False).

    - Never invokes a shell.
    - Enforces a positive timeout.
    - Caps stdout/stderr retained in memory.
    - Redacts sensitive patterns from any error messages raised.
    """
    if not args or not all(isinstance(a, str) for a in args):
        raise ScannerError("Command arguments must be a non-empty list of strings.")
    if any("\x00" in a for a in args):
        raise ScannerError("Command argument contains an invalid null byte.")
    if timeout < 1:
        raise ScannerError("Scanner timeout must be at least 1 second.")

    start = time.monotonic()
    try:
        completed = subprocess.run(
            args,
            cwd=str(cwd) if cwd is not None else None,
            env=env,
            shell=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=False,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError as exc:
        raise ScannerNotFoundError(
            f"Scanner binary not found: {args[0]}"
        ) from exc
    except subprocess.TimeoutExpired as exc:
        raise ScannerTimeoutError(
            f"Command timed out after {timeout}s: {Path(args[0]).name}"
        ) from exc
    except OSError as exc:
        raise ScannerError(
            f"Failed to execute {Path(args[0]).name}: {redact_text(str(exc))}"
        ) from exc

    duration_ms = int((time.monotonic() - start) * 1000)
    raw_stdout = completed.stdout or b""
    raw_stderr = completed.stderr or b""
    truncated = False

    if len(raw_stdout) > max_output_bytes:
        raw_stdout = raw_stdout[:max_output_bytes]
        truncated = True
    if len(raw_stderr) > max_output_bytes:
        raw_stderr = raw_stderr[:max_output_bytes]
        truncated = True

    return CommandResult(
        args=tuple(args),
        returncode=completed.returncode,
        stdout=raw_stdout.decode("utf-8", errors="replace"),
        stderr=raw_stderr.decode("utf-8", errors="replace"),
        duration_ms=duration_ms,
        truncated=truncated,
    )
