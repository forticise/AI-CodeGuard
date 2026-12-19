# Contributing to AI CodeGuard

Thank you for contributing to Forticise AI CodeGuard.

## Guidelines

1. **No fake scanners or simulated findings.** Every implemented check must invoke a real engine or clearly report `INCOMPLETE`.
2. **Respect licensing.** Do not commit rulesets or dependencies whose licenses forbid Apache-2.0 redistribution or commercial use.
3. **Never commit real credentials.** Use clearly synthetic fixtures in tests.
4. **Safe subprocess execution.** Always use argument arrays (`shell=False`), timeouts, and output caps.
5. **Preserve redaction.** Verify all new outputs and error messages redact secrets.

## Local Development

```bash
python3 -m pip install -e ".[dev]"
pytest -v
# or stdlib fallback:
python3 -m unittest discover -s tests -v
```
