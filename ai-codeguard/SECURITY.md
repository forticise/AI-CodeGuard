# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in AI CodeGuard, please report it privately to Forticise before opening a public issue:

- Email: `security@forticise.example` (replace with your active security contact before publishing to GitHub)
- Include: affected version, reproduction steps, impact summary, and suggested fix if known.

Do not include real production credentials or sensitive customer data in bug reports.

## Security Boundaries of v0.1

- External scanner binaries are invoked with `shell=False`, explicit timeouts, and capped memory buffers.
- Secrets detected by Gitleaks are redacted in terminal, JSON, HTML, and optional AI contexts.
- HTML reports escape all untrusted content and include a strict Content-Security-Policy meta tag.
- `.codeguard.yaml` rejects inline credentials and disallows sending full source files to AI providers.
- AI CodeGuard v0.1 has not received a formal third-party audit or certification.
