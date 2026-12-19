"""Project configuration loader and validator (.codeguard.yaml).

Uses PyYAML when installed, with a strict safe stdlib YAML-subset parser so
configurations remain usable even without optional dependencies. Rejects inline
credentials and unsafe defaults.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
import re

from ai_codeguard.core.exceptions import ConfigError
from ai_codeguard.core.severity import Severity, normalize_severity

try:
    import yaml  # type: ignore

    HAS_PYYAML = True
except ImportError:  # pragma: no cover - stdlib fallback path
    HAS_PYYAML = False

DEFAULT_EXCLUDES: list[str] = [
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "dist",
    "build",
    "__pycache__",
]

SUPPORTED_FORMATS = {"terminal", "json", "html"}
SUPPORTED_AI_PROVIDERS = {"none", "disabled", "openai", "anthropic", "gemini", "ollama", "custom"}

# Prevent users from accidentally committing credentials inside .codeguard.yaml.
_FORBIDDEN_CONFIG_KEYS = {
    "api_key",
    "apikey",
    "token",
    "secret",
    "password",
    "access_token",
    "private_key",
    "client_secret",
    "credentials",
}


@dataclass
class ScannersConfig:
    secrets: bool = True
    dependencies: bool = True
    sast: bool = True
    sast_rules_paths: list[str] = field(default_factory=list)


@dataclass
class OutputConfig:
    format: str = "terminal"
    directory: str = "./codeguard-reports"


@dataclass
class TimeoutsConfig:
    secrets: int = 120
    dependencies: int = 180
    sast: int = 180


@dataclass
class AIConfig:
    enabled: bool = False
    provider: str = "none"
    model: str | None = None
    endpoint: str | None = None
    api_key_env: str | None = None
    send_full_source: bool = False


@dataclass
class CodeGuardConfig:
    version: int = 1
    scanners: ScannersConfig = field(default_factory=ScannersConfig)
    exclude: list[str] = field(default_factory=lambda: list(DEFAULT_EXCLUDES))
    output: OutputConfig = field(default_factory=OutputConfig)
    severity_threshold: Severity = Severity.LOW
    timeouts: TimeoutsConfig = field(default_factory=TimeoutsConfig)
    ai: AIConfig = field(default_factory=AIConfig)

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "scanners": {
                "secrets": self.scanners.secrets,
                "dependencies": self.scanners.dependencies,
                "sast": self.scanners.sast,
                "sast_rules_paths": list(self.scanners.sast_rules_paths),
            },
            "exclude": list(self.exclude),
            "output": {
                "format": self.output.format,
                "directory": self.output.directory,
            },
            "severity_threshold": self.severity_threshold.value,
            "timeouts": {
                "secrets": self.timeouts.secrets,
                "dependencies": self.timeouts.dependencies,
                "sast": self.timeouts.sast,
            },
            "ai": {
                "enabled": self.ai.enabled,
                "provider": self.ai.provider,
                "model": self.ai.model,
                "endpoint": self.ai.endpoint,
                "api_key_env": self.ai.api_key_env,
                "send_full_source": self.ai.send_full_source,
            },
        }


def _strip_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            return line[:idx]
    return line


def _parse_scalar(raw: str) -> Any:
    val = raw.strip()
    if val == "" or val.lower() in {"null", "none", "~"}:
        return None
    if val.lower() == "true":
        return True
    if val.lower() == "false":
        return False
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(item) for item in inner.split(",")]
    if (val.startswith('"') and val.endswith('"')) or (
        val.startswith("'") and val.endswith("'")
    ):
        return val[1:-1]
    if re.fullmatch(r"-?\d+", val):
        return int(val)
    if re.fullmatch(r"-?\d+\.\d+", val):
        return float(val)
    return val


def _parse_simple_yaml(text: str) -> dict[str, Any]:
    """Minimal safe YAML parser supporting nested mappings and string lists."""
    root: dict[str, Any] = {}
    stack: list[tuple[int, Any]] = [(-1, root)]

    lines = text.splitlines()
    for line_no, raw_line in enumerate(lines, start=1):
        stripped_comment = _strip_comment(raw_line)
        if not stripped_comment.strip():
            continue
        indent = len(stripped_comment) - len(stripped_comment.lstrip(" "))
        if "\t" in stripped_comment[:indent]:
            raise ConfigError(f"Tabs are not allowed for YAML indentation (line {line_no}).")
        content = stripped_comment.strip()

        while len(stack) > 1 and indent <= stack[-1][0]:
            stack.pop()

        parent = stack[-1][1]

        if content.startswith("- "):
            if not isinstance(parent, list):
                raise ConfigError(f"Unexpected list item at line {line_no}.")
            parent.append(_parse_scalar(content[2:]))
            continue

        if ":" not in content:
            raise ConfigError(f"Invalid YAML syntax at line {line_no}: expected 'key: value'.")

        key, rest = content.split(":", 1)
        key = key.strip()
        if not key:
            raise ConfigError(f"Empty YAML key at line {line_no}.")
        if not isinstance(parent, dict):
            raise ConfigError(f"Unexpected mapping entry at line {line_no}.")

        rest_stripped = rest.strip()
        if rest_stripped == "":
            # Look ahead to determine whether the nested value is a list or mapping.
            next_container: Any = {}
            for look in lines[line_no:]:
                look_clean = _strip_comment(look)
                if not look_clean.strip():
                    continue
                if look_clean.strip().startswith("- "):
                    next_container = []
                break
            parent[key] = next_container
            stack.append((indent, next_container))
        else:
            parent[key] = _parse_scalar(rest_stripped)

    return root


def parse_yaml_text(text: str) -> dict[str, Any]:
    """Parse YAML safely using PyYAML if available, else the stdlib subset."""
    if HAS_PYYAML:
        try:
            loaded = yaml.safe_load(text)
        except Exception as exc:  # pragma: no cover
            raise ConfigError(f"Invalid YAML configuration: {exc}") from exc
    else:
        loaded = _parse_simple_yaml(text)

    if loaded is None:
        return {}
    if not isinstance(loaded, dict):
        raise ConfigError("Configuration root must be a YAML mapping/object.")
    return loaded


def _check_forbidden_keys(data: Any, path: str = "") -> None:
    if isinstance(data, dict):
        for key, value in data.items():
            lowered = str(key).strip().lower()
            full_path = f"{path}.{key}" if path else str(key)
            if lowered in _FORBIDDEN_CONFIG_KEYS:
                raise ConfigError(
                    f"Refusing inline credential field '{full_path}' in configuration. "
                    "Use environment variable names (e.g. ai.api_key_env) instead."
                )
            _check_forbidden_keys(value, full_path)
    elif isinstance(data, list):
        for idx, item in enumerate(data):
            _check_forbidden_keys(item, f"{path}[{idx}]")


def _as_bool(value: Any, field_name: str) -> bool:
    if isinstance(value, bool):
        return value
    raise ConfigError(f"Configuration field '{field_name}' must be a boolean.")


def _as_timeout(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(f"Configuration field '{field_name}' must be an integer.")
    if value < 1 or value > 3600:
        raise ConfigError(
            f"Configuration field '{field_name}' must be between 1 and 3600 seconds."
        )
    return value


def _as_str_list(value: Any, field_name: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ConfigError(f"Configuration field '{field_name}' must be a list of strings.")
    cleaned: list[str] = []
    for item in value:
        if "\x00" in item:
            raise ConfigError(f"Configuration field '{field_name}' contains a null byte.")
        stripped = item.strip()
        if stripped:
            cleaned.append(stripped)
    return cleaned


def validate_config_dict(raw: dict[str, Any]) -> CodeGuardConfig:
    """Validate raw configuration mapping into a strongly-typed CodeGuardConfig."""
    _check_forbidden_keys(raw)

    allowed_top = {
        "version",
        "scanners",
        "exclude",
        "output",
        "severity_threshold",
        "timeouts",
        "ai",
    }
    unknown = set(raw.keys()) - allowed_top
    if unknown:
        raise ConfigError(f"Unknown configuration section(s): {', '.join(sorted(unknown))}")

    config = CodeGuardConfig()

    if "version" in raw:
        ver = raw["version"]
        if isinstance(ver, bool) or not isinstance(ver, int) or ver != 1:
            raise ConfigError("Unsupported configuration version; expected version: 1.")
        config.version = ver

    if "scanners" in raw:
        scanners_raw = raw["scanners"]
        if not isinstance(scanners_raw, dict):
            raise ConfigError("'scanners' section must be a mapping.")
        for key in ("secrets", "dependencies", "sast"):
            if key in scanners_raw:
                setattr(config.scanners, key, _as_bool(scanners_raw[key], f"scanners.{key}"))
        if "sast_rules_paths" in scanners_raw:
            config.scanners.sast_rules_paths = _as_str_list(
                scanners_raw["sast_rules_paths"], "scanners.sast_rules_paths"
            )
        extra_s = set(scanners_raw.keys()) - {
            "secrets",
            "dependencies",
            "sast",
            "sast_rules_paths",
        }
        if extra_s:
            raise ConfigError(f"Unknown scanners key(s): {', '.join(sorted(extra_s))}")

    if "exclude" in raw:
        config.exclude = _as_str_list(raw["exclude"], "exclude")

    if "output" in raw:
        output_raw = raw["output"]
        if not isinstance(output_raw, dict):
            raise ConfigError("'output' section must be a mapping.")
        if "format" in output_raw:
            fmt = str(output_raw["format"]).strip().lower()
            if fmt not in SUPPORTED_FORMATS:
                raise ConfigError(
                    f"Unsupported output.format '{fmt}'. Choose from: {', '.join(sorted(SUPPORTED_FORMATS))}."
                )
            config.output.format = fmt
        if "directory" in output_raw:
            directory = output_raw["directory"]
            if not isinstance(directory, str) or not directory.strip() or "\x00" in directory:
                raise ConfigError("'output.directory' must be a non-empty valid path string.")
            config.output.directory = directory.strip()

    if "severity_threshold" in raw:
        sev = normalize_severity(raw["severity_threshold"])
        if sev == Severity.UNKNOWN and str(raw["severity_threshold"]).strip().lower() != "unknown":
            raise ConfigError(
                f"Invalid severity_threshold '{raw['severity_threshold']}'. "
                "Use CRITICAL, HIGH, MEDIUM, LOW, INFO, or UNKNOWN."
            )
        config.severity_threshold = sev

    if "timeouts" in raw:
        timeouts_raw = raw["timeouts"]
        if not isinstance(timeouts_raw, dict):
            raise ConfigError("'timeouts' section must be a mapping.")
        for key in ("secrets", "dependencies", "sast"):
            if key in timeouts_raw:
                setattr(config.timeouts, key, _as_timeout(timeouts_raw[key], f"timeouts.{key}"))

    if "ai" in raw:
        ai_raw = raw["ai"]
        if not isinstance(ai_raw, dict):
            raise ConfigError("'ai' section must be a mapping.")
        if "enabled" in ai_raw:
            config.ai.enabled = _as_bool(ai_raw["enabled"], "ai.enabled")
        if "provider" in ai_raw:
            prov = str(ai_raw["provider"]).strip().lower()
            if prov not in SUPPORTED_AI_PROVIDERS:
                raise ConfigError(
                    f"Unsupported ai.provider '{prov}'. Choose from: {', '.join(sorted(SUPPORTED_AI_PROVIDERS))}."
                )
            config.ai.provider = prov
        if "model" in ai_raw and ai_raw["model"] is not None:
            config.ai.model = str(ai_raw["model"]).strip()
        if "endpoint" in ai_raw and ai_raw["endpoint"] is not None:
            config.ai.endpoint = str(ai_raw["endpoint"]).strip()
        if "api_key_env" in ai_raw and ai_raw["api_key_env"] is not None:
            env_name = str(ai_raw["api_key_env"]).strip()
            if not re.fullmatch(r"[A-Z][A-Z0-9_]*", env_name):
                raise ConfigError(
                    "ai.api_key_env must be an uppercase environment variable name (e.g. OPENAI_API_KEY)."
                )
            config.ai.api_key_env = env_name
        if "send_full_source" in ai_raw:
            send_full = _as_bool(ai_raw["send_full_source"], "ai.send_full_source")
            if send_full:
                raise ConfigError(
                    "ai.send_full_source cannot be true by default in AI CodeGuard v0.1; "
                    "only redacted minimal finding context is permitted."
                )
            config.ai.send_full_source = False

    return config


def load_config(config_path: str | Path | None = None, project_dir: Path | None = None) -> CodeGuardConfig:
    """Load configuration from an explicit path or auto-discovered .codeguard.yaml."""
    if config_path is not None:
        path = Path(config_path).expanduser().resolve(strict=False)
        if not path.exists() or not path.is_file():
            raise ConfigError(f"Configuration file not found: {config_path}")
        text = path.read_text(encoding="utf-8")
        return validate_config_dict(parse_yaml_text(text))

    if project_dir is not None and project_dir.is_dir():
        for name in (".codeguard.yaml", ".codeguard.yml"):
            candidate = project_dir / name
            if candidate.exists() and candidate.is_file():
                text = candidate.read_text(encoding="utf-8")
                return validate_config_dict(parse_yaml_text(text))

    return CodeGuardConfig()
