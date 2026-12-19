# Installation Guide

AI CodeGuard requires **Python 3.11+** and delegates actual scanning to external open-source binaries.

## 1. Install AI CodeGuard

```bash
pip install -e ".[dev]"
```

Verify installation:

```bash
ai-codeguard --version
```

## 2. Install External Scanners

### Gitleaks (Secret Detection)
- **macOS:** `brew install gitleaks`
- **Windows:** `winget install Gitleaks.Gitleaks`
- **Linux:** Download the release archive from `https://github.com/gitleaks/gitleaks/releases`, verify its SHA-256 checksum, extract `gitleaks`, and move it to `/usr/local/bin/`.
- **Verify:** `gitleaks version`

### OSV-Scanner (Dependency Vulnerabilities)
- **macOS:** `brew install osv-scanner`
- **Windows / Linux (Go):** `go install github.com/google/osv-scanner/v2/cmd/osv-scanner@latest`
- **Prebuilt binaries:** Download from `https://github.com/google/osv-scanner/releases` and verify checksums.
- **Verify:** `osv-scanner --version`

### Semgrep CLI (Optional Static Analysis Adapter)
- **macOS:** `brew install semgrep`
- **Python (Linux / macOS / Windows):** `pip install semgrep`
- **Verify:** `semgrep --version`

Note: Semgrep's CLI is LGPL-2.1, while hosted Semgrep Registry rules carry separate commercial restrictions. AI CodeGuard requires you to point `scanners.sast_rules_paths` in `.codeguard.yaml` at legally compatible local rules.

## Troubleshooting

- If a module reports `INCOMPLETE` saying a binary was not found, verify the binary is on your shell `PATH`.
- On corporate networks, OSV-Scanner requires access to `https://api.osv.dev` unless configured with a local offline database.
