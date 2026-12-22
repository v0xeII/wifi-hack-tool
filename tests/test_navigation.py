"""The navigation contract: exactly three screens, and every view under one.

The tab row in the header is the whole navigation surface. These tests pin the
two halves of that promise: the list of pages never grows by accident (a new
phase must be assigned to one of them), and a blocking step keeps the keys to
itself instead of being abandoned through a tab.
"""
from __future__ import annotations

import unittest
from unittest.mock import patch

from wifi_tool.ui import controller, forms, navigation, state


class PageModelTests(unittest.TestCase):
    def setUp(self):
        state.reset()
        self.addCleanup(state.reset)

    def test_there_are_exactly_three_pages(self):
        self.assertEqual(navigation.PAGES, ("home", "network", "settings"))
        self.assertEqual(set(navigation.PAGE_LABELS), set(navigation.PAGES))

    def test_every_screen_belongs_to_a_page(self):
        for phase in navigation.PAGE_OF:
            with self.subTest(phase=phase):
                self.assertIn(navigation.page_of(phase), navigation.PAGES)
        self.assertEqual(navigation.page_of("finder"), "network")
        self.assertEqual(navigation.page_of("spectrum"), "home")

    def test_file_picker_stays_on_the_page_that_opened_it(self):
        state.phase.set("file_picker")
        state.picker_origin.set("audit")
        self.assertEqual(navigation.current_page(), "network")
        state.picker_origin.set("crack_form")
        self.assertEqual(navigation.current_page(), "settings")

    def test_a_tab_does_not_leave_a_running_operation(self):
        state.phase.set("crack")
        with patch.object(controller, "go_to_scan") as go, \
                patch.object(controller, "open_audit") as audit, \
                patch.object(forms, "open_form") as form:
            for page in navigation.PAGES:
                controller.open_page(page)
        go.assert_not_called()
        audit.assert_not_called()
        form.assert_not_called()


if __name__ == "__main__":
    unittest.main()
