# Configuration Reference

Place `.codeguard.yaml` (or `.codeguard.yml`) in the root of your repository, or pass `--config path/to/file.yaml`.

See `examples/codeguard.example.yaml` for a starter file.

## Supported Keys

- `version`: Must be `1`.
- `scanners.secrets`: Enable or disable Gitleaks (`true`/`false`).
- `scanners.dependencies`: Enable or disable OSV-Scanner (`true`/`false`).
- `scanners.sast`: Enable or disable the Semgrep adapter (`true`/`false`).
- `scanners.sast_rules_paths`: List of local rule files or directories supplied by you.
- `exclude`: List of path names or segments to exclude from scanning.
- `output.format`: Default format (`terminal`, `json`, or `html`).
- `output.directory`: Default report directory.
- `severity_threshold`: Minimum severity threshold (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`, `UNKNOWN`).
- `timeouts.secrets`, `timeouts.dependencies`, `timeouts.sast`: Integer seconds between `1` and `3600`.
- `ai.enabled`: Must stay `false` unless you explicitly register a provider.
- `ai.api_key_env`: Environment variable name only (e.g. `OPENAI_API_KEY`). Inline credentials are rejected.
- `ai.send_full_source`: Must be `false` in v0.1.
