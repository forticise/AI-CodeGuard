# Security Architecture & Licensing Notes

## Subprocess Safety

All external scanners are executed via Python's `subprocess.run(args, shell=False, ...)` with explicit timeouts, output size caps, and temporary-file cleanup in `finally` blocks.

## Secret Redaction

AI CodeGuard masks matched values returned by Gitleaks and applies secondary pattern redaction to error output and evidence snippets. Complete raw secrets are never intentionally emitted to terminal output, JSON reports, HTML reports, or AI prompts.

## Forked Pull Request Safety

In `.github/workflows/security.yml`:
- Trigger with `pull_request` (never `pull_request_target`).
- Request minimal `permissions: contents: read`.
- Disable persisted checkout credentials (`persist-credentials: false`).
- Pin third-party GitHub Actions to reviewed immutable commit SHAs.
- Do not pass privileged repository secrets into PR scan jobs running untrusted repository content.

## SAST Ruleset Licensing

Semgrep CLI is distributed under LGPL-2.1, whereas the hosted Semgrep Registry ruleset restricts redistribution and certain competing/commercial uses. AI CodeGuard deliberately bundles **no** Semgrep Registry rules. Supply only rules you are licensed to use (e.g., Apache-2.0, MIT, or internal proprietary rules).
