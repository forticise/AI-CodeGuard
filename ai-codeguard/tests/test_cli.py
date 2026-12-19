"""Unit tests for the AI CodeGuard CLI."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch
import json
import tempfile
import unittest

from ai_codeguard import __version__
from ai_codeguard.cli import main


class CLITests(unittest.TestCase):
    def test_version_flag(self) -> None:
        buf = StringIO()
        with redirect_stdout(buf):
            code = main(["--version"])
        self.assertEqual(code, 0)
        self.assertIn(__version__, buf.getvalue())

    def test_help_flag(self) -> None:
        buf = StringIO()
        with self.assertRaises(SystemExit) as ctx:
            with redirect_stdout(buf):
                main(["--help"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn("scan", buf.getvalue())

    def test_scan_json_and_html_output_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            json_out = tmp_path / "report.json"
            html_out = tmp_path / "report.html"
            with patch("ai_codeguard.scanners.base.find_binary", return_value=None):
                out_buf = StringIO()
                with redirect_stdout(out_buf):
                    code_json = main(["scan", tmp, "--secrets", "--format", "json", "--output", str(json_out)])
                self.assertEqual(code_json, 2)  # incomplete because gitleaks missing
                data = json.loads(json_out.read_text(encoding="utf-8"))
                self.assertEqual(data["checks_incomplete"], ["secrets"])
                self.assertEqual(set(data["checks_not_performed"]), {"dependencies", "sast"})

                with redirect_stdout(StringIO()):
                    code_html = main(["scan", tmp, "--dependencies", "--format", "html", "--output", str(html_out)])
                self.assertEqual(code_html, 2)
                html = html_out.read_text(encoding="utf-8")
                self.assertIn("Content-Security-Policy", html)
                self.assertIn("INCOMPLETE", html)

    def test_scan_missing_target_returns_error_code(self) -> None:
        err_buf = StringIO()
        with redirect_stderr(err_buf):
            code = main(["scan", "/nonexistent/codeguard/target"])
        self.assertEqual(code, 2)
        self.assertIn("does not exist", err_buf.getvalue())


if __name__ == "__main__":
    unittest.main()
