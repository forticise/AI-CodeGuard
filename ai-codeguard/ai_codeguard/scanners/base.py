"""Abstract base interface for AI CodeGuard security scanner modules."""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path
import re

from ai_codeguard.core.config import CodeGuardConfig
from ai_codeguard.core.models import ScannerExecutionResult
from ai_codeguard.utils.subprocess_runner import find_binary, run_safe_command


class BaseScanner(ABC):
    """Contract implemented by every AI CodeGuard scanner integration."""

    name: str
    display_name: str
    binary_name: str
    install_hint: str

    def locate_binary(self) -> str | None:
        return find_binary(self.binary_name)

    def get_version(self, binary_path: str | None = None, timeout: int = 10) -> str | None:
        """Query the installed binary version safely, returning None on failure."""
        resolved = binary_path or self.locate_binary()
        if not resolved:
            return None
        try:
            res = run_safe_command([resolved, *self.version_args()], timeout=timeout)
            output = (res.stdout or res.stderr).strip()
            if not output:
                return None
            first_line = output.splitlines()[0].strip()
            match = re.search(r"v?\d+\.\d+(?:\.\d+)?(?:-[A-Za-z0-9.]+)?", first_line)
            return match.group(0) if match else first_line[:64]
        except Exception:
            return None

    def version_args(self) -> list[str]:
        return ["--version"]

    @abstractmethod
    def scan(self, target: Path, config: CodeGuardConfig) -> ScannerExecutionResult:
        """Execute the scanner against target and return normalized results."""
