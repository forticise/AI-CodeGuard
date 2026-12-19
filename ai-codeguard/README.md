# Forticise AI CodeGuard

AI CodeGuard is a free developer security project by Forticise.

It provides a lightweight, modular command-line scanner that coordinates established open-source security engines—**Gitleaks** for secret detection, **OSV-Scanner** for dependency vulnerabilities, and a licensing-safe **Semgrep** adapter for local static analysis rules—into a single normalized, redacted report.

> **Important:** Core scanning works without any AI API key. Optional AI explanations are disabled by default and never receive raw secrets or full source files.

## What It Does

- Detects exposed credentials and API keys via **Gitleaks** (never printing raw secrets).
- Identifies known vulnerable dependencies across supported lockfiles (npm, Python, and other ecosystems supported by your installed **OSV-Scanner**).
- Runs user-supplied, legally compatible local static analysis rules through a modular **Semgrep** adapter.
- Emits normalized findings in terminal, JSON, and standalone CSP-hardened HTML formats.
- Clearly separates **passed**, **failed**, **incomplete**, and **not performed** checks—never claiming a project is completely secure when no issues are returned.

## Key Capabilities

- Safe subprocess execution (`shell=False`, timeouts, output buffer caps, temp-file cleanup).
- Automatic secret redaction across terminal output, JSON reports, HTML reports, and optional AI contexts.
- Strict `.codeguard.yaml` validation that rejects inline credentials and full source sharing.
- Provider-independent optional AI explanation interface (disabled by default).
- Runs with `typer`, `rich`, `pydantic`, and `PyYAML` when installed, with a Python 3.11+ standard-library fallback for minimal environments.

## Installation

1. Install Python 3.11 or newer.
2. Install AI CodeGuard:

```bash
git clone https://github.com/forticise/ai-codeguard.git
cd ai-codeguard
pip install -e ".[dev]"
```

3. Install the external scanner binaries you plan to run (see [docs/installation.md](docs/installation.md) for Windows, macOS, and Linux instructions):
   - **Gitleaks** (`gitleaks`)
   - **OSV-Scanner** (`osv-scanner`)
   - **Semgrep CLI** (`semgrep`, optional; requires explicit local rule paths)

## Quick Start

```bash
ai-codeguard --version
ai-codeguard scan .
```

## CLI Commands

```bash
ai-codeguard --help
ai-codeguard --version
ai-codeguard scan .
ai-codeguard scan . --secrets
ai-codeguard scan . --dependencies
ai-codeguard scan . --sast
ai-codeguard scan . --format json --output report.json
ai-codeguard scan . --format html --output report.html
ai-codeguard scan . --config .codeguard.yaml
```

Exit codes:
- `0` — All enabled checks completed and no issues were detected.
- `1` — One or more findings were detected (`REVIEW_REQUIRED`).
- `2` — One or more enabled checks could not complete, or invalid usage/configuration occurred (`INCOMPLETE`).

## Configuration

Copy `examples/codeguard.example.yaml` to `.codeguard.yaml` at your repository root. See [docs/configuration.md](docs/configuration.md) for all supported keys and validation rules.

Never place API keys, tokens, or passwords directly in `.codeguard.yaml`.

## GitHub Actions Integration

An example workflow is provided in `.github/workflows/security.yml`. It uses `pull_request` (not `pull_request_target`), minimal `contents: read` permissions, SHA-pinned actions, `persist-credentials: false`, and artifact upload for redacted JSON reports. See [docs/security.md](docs/security.md) for guidance on forked pull requests.

## Report Examples

When no issues are detected by enabled checks, AI CodeGuard explicitly states:

> `No issues detected by the enabled checks.`

When a scanner binary is missing, times out, or fails to run, that module is marked `INCOMPLETE` and never silently reported as passed.

## Supported Platforms

- Linux (x64, arm64)
- macOS (Intel, Apple Silicon)
- Windows (10/11 via Python 3.11+ and Windows scanner binaries)

## Limitations

- Version 0.1 does not bundle Semgrep Registry rules due to commercial/redistribution licensing terms; users must provide local compatible rules in `.codeguard.yaml`.
- Gitleaks does not output standardized CVSS severities; secret findings therefore retain `UNKNOWN` severity rather than fabricated ratings.
- Static analysis coverage is strictly limited to the rules explicitly provided by the user.
- This project has not undergone a third-party security audit or certification.

## Roadmap

- Additional open-source scanner adapters (e.g., Trivy, Bandit, Ruff security rules).
- Expanded language presets with verified permissive licenses.
- IDE integrations (VS Code / Cursor) and optional GitHub App.
- Optional pluggable AI explanation providers.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## Security Vulnerability Reporting

See [SECURITY.md](SECURITY.md) for responsible disclosure instructions.

## License

Apache License 2.0. See [LICENSE](LICENSE). External scanner binaries and user-supplied rulesets remain under their own respective licenses.
