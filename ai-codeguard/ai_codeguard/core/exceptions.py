"""Custom exception hierarchy for AI CodeGuard."""


class CodeGuardError(Exception):
    """Base exception for AI CodeGuard errors."""


class ConfigError(CodeGuardError):
    """Raised when configuration loading or validation fails."""


class ScannerError(CodeGuardError):
    """Raised when an external scanner encounters an operational error."""


class ScannerNotFoundError(ScannerError):
    """Raised when a required external scanner binary is not installed."""


class ScannerTimeoutError(ScannerError):
    """Raised when a scanner exceeds its configured timeout."""


class ScannerOutputError(ScannerError):
    """Raised when scanner output cannot be parsed safely."""


class PathSecurityError(CodeGuardError):
    """Raised when a target path fails safety validation."""


class AIProviderError(CodeGuardError):
    """Raised when an optional AI explanation provider fails or is misconfigured."""
