# Changelog

All notable changes to Forticise AI CodeGuard are documented in this file.

## [0.1.0] - 2026-12-19

### Added
- Modular Python 3.11+ package structure (`core`, `scanners`, `reporters`, `utils`, `ai`).
- Real subprocess adapters for Gitleaks (`secrets`), OSV-Scanner (`dependencies`), and a licensing-safe Semgrep (`sast`) adapter requiring explicit local rules.
- Normalized finding and report data models with honest `passed` / `failed` / `incomplete` / `not_performed` states.
- Secret redaction utilities across terminal output, JSON reports, HTML reports, and optional AI contexts.
- Standalone CSP-hardened HTML report generator and machine-readable JSON reporter.
- Safe `.codeguard.yaml` loader rejecting inline credentials and full source sharing.
- Provider-independent optional AI explanation interface (disabled by default).
- GitHub Actions workflow examples with minimal permissions and SHA-pinned actions.
- Automated unit test suite covering CLI, engine, redaction, config validation, scanners, and reporters.
