"""Run the UI contracts that match the current three-screen app.

    uv run python -m tests.run_ui_tests

The older screen-level modules are still in the repository -- they describe the
screens that are no longer mounted -- but they are not part of this run. What
is here covers the three pages, the shared chrome, the board/stick plumbing and
the UI-independent pieces that the app still uses.
"""
from __future__ import annotations

import os
import unittest

os.environ["WIFI_TOOL_NO_BOARD"] = "1"

MODULES = ("tests.test_board_captures", "tests.test_board_port", "tests.test_elevate",
           "tests.test_navigation", "tests.test_pages", "tests.test_capture_delete",
           "tests.test_cracking", "tests.test_regressions", "tests.test_npcap",
           "tests.test_stick_modem", "tests.test_wep")


def suite() -> unittest.TestSuite:
    return unittest.defaultTestLoader.loadTestsFromNames(MODULES)


if __name__ == "__main__":
    result = unittest.TextTestRunner(verbosity=2).run(suite())
    raise SystemExit(0 if result.wasSuccessful() else 1)
