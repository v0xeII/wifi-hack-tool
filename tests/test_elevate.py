"""How the elevated relaunch re-runs the app.

The reported failure: started from a checkout with ``uv run wifi-tool``, the
relaunch handed ``python.exe`` the console-script launcher
(``.venv\\Scripts\\wifi-tool``) as if it were a Python file, and the elevated
terminal died with "can't open file ... No such file or directory" -- on every
computer, before the UI ever appeared. These pin the three shapes argv[0] can
have, so that regression cannot come back silently.
"""
from __future__ import annotations

import sys
import unittest
from unittest.mock import patch

from wifi_tool import assets

LAUNCHER = r"C:\project\.venv\Scripts\wifi-tool"
SCRIPT = r"C:\project\main.py"
APP_EXE = r"C:\project\dist\wifi-tool.exe"
PYTHON = r"C:\project\.venv\Scripts\python.exe"


class RelaunchCommandTests(unittest.TestCase):
    def command(self, argv0: str, *, frozen: bool = False, extra: list[str] | None = None) -> list[str]:
        argv = [argv0, *(extra or [])]
        with patch.object(sys, "argv", argv), \
                patch.object(sys, "executable", APP_EXE if frozen else PYTHON), \
                patch.object(sys, "frozen", frozen, create=True):
            return assets._relaunch_command()

    def test_console_script_launcher_is_addressed_by_module_name(self):
        """The exact reported case: argv[0] is not a .py file."""
        self.assertEqual(self.command(LAUNCHER, extra=["--no-welcome"]),
                         [PYTHON, "-m", "wifi_tool", "--no-welcome"])

    def test_a_python_script_is_relaunched_as_that_script(self):
        self.assertEqual(self.command(SCRIPT, extra=["--no-elevate"]),
                         [PYTHON, SCRIPT, "--no-elevate"])

    def test_a_frozen_build_relaunches_its_own_executable(self):
        self.assertEqual(self.command(APP_EXE, frozen=True, extra=["--auto"]),
                         [APP_EXE, "--auto"])


if __name__ == "__main__":
    unittest.main()
