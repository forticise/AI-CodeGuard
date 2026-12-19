"""Entry point module for `ai-codeguard` console script."""

from __future__ import annotations

import sys

from ai_codeguard.cli import HAS_TYPER, main

if HAS_TYPER:  # pragma: no cover
    from ai_codeguard.cli import typer_app


def run() -> None:
    if HAS_TYPER:
        typer_app()
    else:
        sys.exit(main())


if __name__ == "__main__":
    run()
