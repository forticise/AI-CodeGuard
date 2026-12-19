# Usage Guide

## Common Commands

Run all configured checks:

```bash
ai-codeguard scan .
```

Run a single module:

```bash
ai-codeguard scan . --secrets
ai-codeguard scan . --dependencies
ai-codeguard scan . --sast
```

Generate machine-readable JSON or standalone HTML reports:

```bash
ai-codeguard scan . --format json --output report.json
ai-codeguard scan . --format html --output report.html
```

Use an explicit configuration file:

```bash
ai-codeguard scan . --config .codeguard.yaml
```

## Interpreting Results

- `NO_ISSUES_DETECTED`: All enabled checks completed and returned zero findings. Exact statement: *"No issues detected by the enabled checks."*
- `REVIEW_REQUIRED`: One or more findings were reported and require developer triage.
- `INCOMPLETE`: At least one enabled module could not finish (for example, missing binary, timeout, or network failure).
