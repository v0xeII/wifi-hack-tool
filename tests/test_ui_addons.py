"""Tests for additive TUI enhancements: filters, loot view, channel column, result export/copy."""
from __future__ import annotations

import os
import tempfile
import unittest
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

os.environ["WIFI_TOOL_NO_BOARD"] = "1"

from opentui.structs import display_width
from opentui.testing import test_render

from wifi_tool import settings
from wifi_tool.models import CrackResult, Network
from wifi_tool.ui import controller, dialogs, navigation, state
from wifi_tool.ui.app import App
from wifi_tool.ui.pages.home import filters, loot_view, page as home_page
from wifi_tool.ui.pages.network import result as result_view
from tests.ui_helpers import native_input

NET_24 = Network("Alpha24", "aa:bb:cc:dd:ee:01", 6, 80, "WPA2-Personal", "CCMP")
NET_5G = Network("Beta5G", "aa:bb:cc:dd:ee:02", 36, 95, "WPA2-Personal", "CCMP")
NET_OPEN = Network("CafeOpen", "aa:bb:cc:dd:ee:03", 1, 50, "Open", "")
NET_WEP = Network("OldWEP", "aa:bb:cc:dd:ee:04", 11, 65, "WEP", "WEP")


@dataclass
class _FakeLootEntry:
    ssid: str
    bssid: str
    password: str
    method: str = "словарь"
    capture_path: str = ""
    timestamp: str = "2026-01-01T00:00:00Z"
    verified: bool = True
    source: str = "loot"


class FilterLogicTests(unittest.TestCase):
    def test_cycle_sort_and_filter_wrap_cleanly(self):
        mode = "signal"
        seen_sorts = []
        for _ in filters.SORT_MODES:
            mode = filters.cycle_sort(mode)
            seen_sorts.append(mode)
        self.assertEqual(set(seen_sorts), set(filters.SORT_MODES))
        self.assertEqual(mode, "signal")

        fmode = "all"
        seen_filters = []
        for _ in filters.FILTER_MODES:
            fmode = filters.cycle_filter(fmode)
            seen_filters.append(fmode)
        self.assertEqual(set(seen_filters), set(filters.FILTER_MODES))
        self.assertEqual(fmode, "all")

    def test_sort_modes_order_correctly(self):
        items = list(enumerate([NET_OPEN, NET_24, NET_5G, NET_WEP]))
        live = {
            NET_OPEN.bssid.replace(":", "").lower(): 4,
            NET_24.bssid.replace(":", "").lower(): 1,
        }
        by_signal = [n.ssid for _, n in filters.apply(items, sort_mode="signal")]
        self.assertEqual(by_signal, ["Beta5G", "Alpha24", "OldWEP", "CafeOpen"])

        by_clients = [n.ssid for _, n in filters.apply(items, sort_mode="clients", live_clients=live)]
        self.assertEqual(by_clients[:2], ["CafeOpen", "Alpha24"])

        by_channel = [n.ssid for _, n in filters.apply(items, sort_mode="channel")]
        self.assertEqual(by_channel, ["CafeOpen", "Alpha24", "OldWEP", "Beta5G"])

        by_crackable = [n.ssid for _, n in filters.apply(items, sort_mode="crackable")]
        self.assertEqual(by_crackable, ["Beta5G", "Alpha24", "OldWEP", "CafeOpen"])

        by_ssid = [n.ssid for _, n in filters.apply(items, sort_mode="ssid")]
        self.assertEqual(by_ssid, ["Alpha24", "Beta5G", "CafeOpen", "OldWEP"])

    def test_filter_modes_and_badge(self):
        items = list(enumerate([NET_24, NET_5G, NET_OPEN, NET_WEP]))
        live = {NET_24.bssid.replace(":", "").lower(): 2}

        only_24 = [n.ssid for _, n in filters.apply(items, filter_mode="2.4ghz")]
        self.assertNotIn("Beta5G", only_24)
        self.assertIn("Alpha24", only_24)

        only_crack = [n.ssid for _, n in filters.apply(items, filter_mode="crackable")]
        self.assertNotIn("CafeOpen", only_crack)
        self.assertIn("OldWEP", only_crack)

        only_clients = [n.ssid for _, n in filters.apply(items, filter_mode="clients", live_clients=live)]
        self.assertEqual(only_clients, ["Alpha24"])

        self.assertEqual(filters.active_badge("signal", "all"), "")
        self.assertIn("2.4 ГГц", filters.active_badge("channel", "2.4ghz"))
        self.assertIn("↓канал", filters.active_badge("channel", "2.4ghz"))


class UIAddonsTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        controller.stop_ticking()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        env = patch.dict(os.environ, {settings.first_run.ENV_STATE_DIR: self.tmp.name})
        env.start()
        self.addCleanup(env.stop)
        settings.forget()
        state.reset()
        self.addCleanup(state.reset)
        self.addCleanup(controller.stop_ticking)
        self.addCleanup(dialogs.clear)
        self.addCleanup(settings.forget)
        spawn = patch.object(controller, "_spawn", side_effect=lambda coro: coro.close())
        spawn.start()
        self.addCleanup(spawn.stop)

    async def render(self, width: int = 80, height: int = 24):
        view = await test_render(App, {"width": width, "height": height})
        view.render_frame()
        native = native_input(view)
        self.addCleanup(view.destroy)
        self.addCleanup(native.stop)
        return view, native

    def feed(self, view, native, raw: str) -> None:
        native.feed(raw)
        view.render_frame()

    async def test_home_channel_column_and_sort_filter_hotkeys(self):
        state.networks.set([NET_OPEN, NET_24, NET_5G])
        state.selected.set(0)
        view, native = await self.render(80, 24)
        frame = view.capture_char_frame()
        self.assertIn("Кан.", frame)
        self.assertIn("36", frame)

        # Press O to cycle sort (signal -> clients -> channel)
        self.feed(view, native, "o")
        self.assertEqual(state.sort_mode.peek(), "clients")
        self.assertIn("↓клиенты", view.capture_char_frame())

        # Press F to cycle filter (all -> 2.4ghz)
        self.feed(view, native, "f")
        self.assertEqual(state.filter_mode.peek(), "2.4ghz")
        filtered_frame = view.capture_char_frame()
        self.assertIn("2.4 ГГц", filtered_frame)
        self.assertNotIn("Beta5G", filtered_frame)
        self.assertIn("Alpha24", filtered_frame)

    async def test_home_menu_contains_loot_board_and_last_result_with_settings_first(self):
        state.networks.set([NET_24])
        state.board.set("COM5 CH9102")
        state.last_result.set(CrackResult(network=NET_24, success=True, password="secret", method="словарь"))
        actions = home_page.home_actions()
        labels = [a.label for a in actions]
        self.assertEqual(labels[0], "Настройки")
        self.assertIn("Найденные ключи", labels)
        self.assertIn("Захваты с платы", labels)
        self.assertIn("Последний результат", labels)
        self.assertEqual(labels[-1], "Выход")

    async def test_loot_view_navigation_copy_export_and_sizes(self):
        entry = _FakeLootEntry(ssid="HomeWiFi", bssid="aa:bb:cc:dd:ee:ff", password="MyPassword123")
        fake_loot = SimpleNamespace(load_entries=lambda include_potfile=True: [entry])
        copied: list[str] = []
        exported: list[tuple] = []

        def _fake_copy(text: str):
            copied.append(text)
            return True, "ok"

        def _fake_export(entries, out_path, fmt="md", redact=False):
            exported.append((list(entries), Path(out_path), fmt, redact))
            return Path(out_path)

        fake_exporter = SimpleNamespace(copy_to_clipboard=_fake_copy, export_loot=_fake_export)

        with patch.object(loot_view, "_loot_module", return_value=fake_loot), \
                patch.object(loot_view, "_exporter_module", return_value=fake_exporter), \
                patch.object(loot_view, "_count_local_captures", return_value=3):
            state.networks.set([NET_24])
            view, native = await self.render(80, 24)
            self.feed(view, native, "l")
            self.assertEqual(state.phase.peek(), "loot")
            self.assertEqual(navigation.current_page(), "home")
            frame = view.capture_char_frame()
            self.assertIn("Главная · найденные ключи", frame.splitlines()[0])
            self.assertIn("HomeWiFi", frame)
            self.assertIn("локальных захватов: 3", frame)
            self.assertNotIn("MyPassword123", frame)

            # Reveal password with P
            self.feed(view, native, "p")
            self.assertIn("MyPassword123", view.capture_char_frame())

            # Copy with C
            self.feed(view, native, "c")
            self.assertEqual(copied, ["MyPassword123"])
            self.assertIn("скопирован", view.capture_char_frame())

            # Export with E
            self.feed(view, native, "e")
            self.assertEqual(len(exported), 1)
            self.assertEqual(exported[0][1].name, "loot-report.md")
            self.assertIn("Экспортировано", view.capture_char_frame())

            # Fits all sizes cleanly
            for width, height in ((44, 16), (80, 24), (120, 40)):
                v, _ = await self.render(width, height)
                lines = v.capture_char_frame().splitlines()
                self.assertLessEqual(len(lines), height)
                self.assertTrue(all(display_width(line) <= width for line in lines))
                v.destroy()

            # Esc returns to scan
            self.feed(view, native, "\x1b")
            self.assertEqual(state.phase.peek(), "scan")

    async def test_result_copy_export_and_controller_hooks(self):
        copied: list[str] = []
        exported: list[Path] = []
        recorded: list[CrackResult] = []

        fake_exporter = SimpleNamespace(
            copy_to_clipboard=lambda text: (copied.append(text) or True, "ok"),
            export_result=lambda res, out_path, fmt="md", redact=False: (exported.append(Path(out_path)) or Path(out_path)),
        )
        fake_loot = SimpleNamespace(record_result=lambda res: recorded.append(res))

        state.control_focus.set({"network_result": "action:export"})
        res = CrackResult(network=NET_24, success=True, password="pw123456",
                          method="словарь", elapsed=3.2, log=["готово"])

        with patch("wifi_tool.loot.record_result", side_effect=recorded.append):
            controller._show_completed_result(res)
        self.assertEqual(len(recorded), 1)
        self.assertNotIn("network_result", state.control_focus.peek())
        self.assertEqual(state.phase.peek(), "result")

        with patch.object(result_view, "_exporter_module", return_value=fake_exporter):
            view, native = await self.render(90, 24)
            labels = [a.label for a in result_view.result_actions()]
            self.assertIn("Копировать пароль", labels)
            self.assertIn("Экспорт отчёта", labels)

            self.feed(view, native, "c")
            self.assertEqual(copied, ["pw123456"])
            self.assertIn("Пароль скопирован", view.capture_char_frame())

            with patch.object(Path, "mkdir"):
                self.feed(view, native, "e")
            self.assertEqual(len(exported), 1)
            self.assertIn("Отчёт сохранён", view.capture_char_frame())

    async def test_real_loot_and_exporter_end_to_end(self):
        from wifi_tool import exporter, loot

        res = CrackResult(network=NET_24, success=True, password="RealPassword99",
                          method="словарь", elapsed=2.5, log=["ok"], verified=True)
        controller._show_completed_result(res)
        entries = loot.load_entries(include_potfile=False)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0].ssid, NET_24.ssid)
        self.assertEqual(entries[0].password, "RealPassword99")

        out_loot = Path(self.tmp.name) / "loot-report.md"
        state.loot_entries.set(entries)
        loot_view._export_all(out_path=out_loot)
        self.assertTrue(out_loot.is_file())
        self.assertIn("RealPassword99", out_loot.read_text(encoding="utf-8"))

        out_res = Path(self.tmp.name) / "report.md"
        result_view._export_report(out_path=out_res)
        self.assertTrue(out_res.is_file())
        self.assertIn("RealPassword99", out_res.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
