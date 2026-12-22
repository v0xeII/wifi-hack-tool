"""The three-screen contract, as a user meets it.

Exactly three pages are ever mounted: Главная (full-height network list, live
search, popup menu for Settings/Refresh/Exit, conditional right-side nRF24
panel), Сеть (overview, run, result, finder, targets, file picker) and
Настройки (4 inline tabs switched smoothly with arrow keys — zero F-key
clutter, zero floating setting popups, zero blocking render-thread I/O).
"""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

os.environ["WIFI_TOOL_NO_BOARD"] = "1"

from opentui.structs import display_width
from opentui.testing import test_render

from wifi_tool import bruce, cracker, flasher, installer, pipeline, settings
from wifi_tool.models import CrackResult, Network
from wifi_tool.ui import controller, dialogs, forms, navigation, state
from wifi_tool.ui.app import App
from .ui_helpers import FIXTURE, native_input

NETWORK = Network("Home Wi-Fi", "aa:bb:cc:dd:ee:ff", 6, 80, "WPA2-Personal", "CCMP")
NETWORK_OPEN = Network("CafeFree", "11:22:33:44:55:66", 11, 55, "Open", "")
SIZES = ((44, 16), (52, 18), (60, 20), (80, 24), (120, 40))
SAMPLE_LEVELS = [10, 20, 40, 80, 30, 50, 15, 25, 35, 45, 55, 65, 20]


class PageTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        controller.stop_ticking()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        env = patch.dict(os.environ, {settings.first_run.ENV_STATE_DIR: self.tmp.name})
        env.start()
        self.addCleanup(env.stop)
        settings.forget()
        state.reset()
        state.readiness.set(None)
        state.adapter.set(None)
        state.npcap_info.set(None)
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

    # -- Главная -----------------------------------------------------------

    async def test_home_menu_popup_replaces_bottom_buttons(self):
        state.networks.set([NETWORK, NETWORK_OPEN])
        state.selected.set(0)
        view, native = await self.render()
        frame = view.capture_char_frame()
        self.assertIn(NETWORK.label, frame)
        self.assertIn("Открытая", frame)
        self.assertIn("/ Поиск", frame)
        self.assertIn("[Меню]", frame)
        # Bottom button rows are gone.
        self.assertNotIn("    Настройки", frame)
        self.assertNotIn("    Выход", frame)
        # Live search filters inline.
        self.feed(view, native, "/")
        self.feed(view, native, "Cafe")
        filtered = view.capture_char_frame()
        self.assertIn("CafeFree", filtered)
        self.assertNotIn("Home Wi-Fi", filtered)
        # Return to list, then open Menu popup with Tab/Esc.
        self.feed(view, native, "\x1b")
        self.feed(view, native, "\t")
        self.assertTrue(dialogs.active())
        menu = view.capture_char_frame()
        self.assertIn("Меню", menu)
        self.assertIn("Настройки", menu)
        self.assertIn("Обновить сети", menu)
        self.assertIn("Выход", menu)
        # Floating modal stays overlaid on top of the live Главная screen.
        self.assertIn("Главная", menu)
        self.assertIn("Сети (1) из 2", menu)
        self.assertIn("/ Поиск   Cafe", menu)
        # Enter activates Настройки (first item).
        self.feed(view, native, "\r")
        self.assertFalse(dialogs.active())
        self.assertEqual(state.phase.peek(), "crack_form")
        self.assertEqual(navigation.current_page(), "settings")

    async def test_home_hides_nrf24_when_absent_and_shows_on_right_when_present(self):
        state.networks.set([NETWORK, NETWORK_OPEN])
        state.nrf24_present.set(False)
        state.spectrum_levels.set(SAMPLE_LEVELS)
        view, _ = await self.render(80, 24)
        self.assertNotIn("nRF24", view.capture_char_frame())

        state.nrf24_present.set(True)
        state.spectrum_busiest.set(4)
        view.render_frame()
        frame = view.capture_char_frame()
        self.assertIn("nRF24 2.4 ГГц", frame)
        # Confirm it sits on the right half of the screen.
        nrf_line = next(line for line in frame.splitlines() if "nRF24 2.4 ГГц" in line)
        self.assertGreater(nrf_line.index("nRF24 2.4 ГГц"), 40)
        # Fits cleanly without wrapping or overflowing 80 columns.
        self.assertTrue(all(display_width(line) <= 80 for line in frame.splitlines()))

    async def test_enter_opens_the_network_and_left_or_escape_returns(self):
        state.networks.set([NETWORK])
        state.selected.set(0)
        view, native = await self.render()
        self.feed(view, native, "\r")
        self.assertEqual(state.phase.peek(), "audit")
        self.assertEqual(navigation.current_page(), "network")
        self.feed(view, native, "\x1b[D")  # Left arrow returns to Главная
        self.assertEqual(state.phase.peek(), "scan")
        self.assertEqual(navigation.current_page(), "home")
        self.feed(view, native, "\r")
        self.assertEqual(state.phase.peek(), "audit")
        self.feed(view, native, "\x1b")  # Escape also returns
        self.assertEqual(state.phase.peek(), "scan")

    async def test_spectrum_view_stays_inside_home(self):
        state.phase.set("spectrum")
        state.spectrum_levels.set(SAMPLE_LEVELS)
        state.spectrum_busiest.set(4)
        view, _ = await self.render()
        self.assertEqual(navigation.current_page(), "home")
        frame = view.capture_char_frame()
        self.assertIn("Главная · спектр 2.4 ГГц", frame.splitlines()[0])
        self.assertIn("канал  4", frame)

    async def test_live_clients_shown_on_home_and_network_overview(self):
        from datetime import datetime
        from wifi_tool.stations import StationInfo

        state.networks.set([NETWORK, NETWORK_OPEN])
        # Saved dump counts must NOT leak into Устр. or Цель when live_clients is empty.
        state.station_counts.set({
            NETWORK.bssid.replace(":", "").lower(): StationInfo(
                devices=9, randomised=0, captured_at=datetime.now(), has_hash=True,
            ),
        })
        view, _ = await self.render(90, 24)
        no_live_frame = view.capture_char_frame()
        net_line = next(line for line in no_live_frame.splitlines() if NETWORK.label in line)
        self.assertRegex(net_line, r"WPA2\s+—\s*│")

        state.live_clients.set({
            NETWORK.bssid.replace(":", "").lower(): 5,
            NETWORK_OPEN.bssid.replace(":", "").lower(): 0,
        })
        view.render_frame()
        frame = view.capture_char_frame()
        net_line = next(line for line in frame.splitlines() if NETWORK.label in line)
        open_line = next(line for line in frame.splitlines() if NETWORK_OPEN.label in line)
        self.assertRegex(net_line, r"WPA2\s+5\s*│")
        self.assertRegex(open_line, r"Открытая\s+0\s*│")

        state.phase.set("audit")
        state.audit_network.set(NETWORK)
        view.render_frame()
        overview_frame = view.capture_char_frame()
        self.assertIn("Активных клиентов: 5", overview_frame)
        self.assertNotIn("в захвате", overview_frame)

    async def test_home_shows_refresh_spinner_and_progress(self):
        state.networks.set([NETWORK])
        state.scanning.set(True)
        state.tick.set(1)
        view, _ = await self.render(80, 24)
        scan_frame = view.capture_char_frame()
        self.assertIn("/ Обновление сетей", scan_frame)
        # Single top indicator only: no duplicate spinner in border title or header context.
        self.assertIn("╭─ Сети (1) ─", scan_frame)

        state.scanning.set(False)
        state.live_clients_scanning.set("2/4")
        state.tick.set(2)
        view.render_frame()
        clients_frame = view.capture_char_frame()
        self.assertIn("Устройства 2/4", clients_frame)
        self.assertIn("50.0%", clients_frame)
        self.assertIn("╭─ Сети (1) ─", clients_frame)
        self.assertNotIn("клиенты", clients_frame.splitlines()[1])

        state.live_clients_scanning.set(False)
        view.render_frame()
        idle_frame = view.capture_char_frame()
        self.assertNotIn("Обновление сетей", idle_frame)
        self.assertNotIn("Устройства 2/4", idle_frame)

    async def test_wep_network_offers_stick_and_file_wep_actions(self):
        wep_net = Network("OldWEP", "00:14:d1:b7:30:0b", 1, 60, "WEP", "WEP")
        state.phase.set("audit")
        state.audit_network.set(wep_net)
        state.audit_has_key.set(False)
        state.board.set("COM5 CH9102")
        state.board_caps.set(bruce.BoardCapabilities(
            status="ready", device="M5StickC Plus2", api_version=2,
            caps=("scan", "clients", "wep", "capture", "find", "spectrum", "deauth", "deauthap"),
        ))
        view, _ = await self.render(90, 24)
        frame = view.capture_char_frame()
        self.assertIn("Захват + подбор WEP (стик)", frame)
        self.assertIn("Подбор WEP по файлу", frame)

    async def test_finder_shows_progress_bar_while_scanning(self):
        import time

        state.phase.set("finder")
        state.audit_network.set(NETWORK)
        state.finder_channel.set(6)
        state.finder_scanning.set(True)
        state.finder_scan_started.set(time.monotonic() - 4.0)
        state.tick.set(1)
        view, _ = await self.render(80, 24)
        frame = view.capture_char_frame()
        self.assertIn("Канал 6", frame)
        self.assertIn("%", frame)

    async def test_settings_params_uses_rounded_frame_and_section_dividers(self):
        controller.open_settings("params")
        view, _ = await self.render(80, 28)
        frame = view.capture_char_frame()
        self.assertIn("╭─ Параметры ", frame)
        self.assertIn("── Данные и захват ", frame)
        self.assertIn("── Подбор пароля ", frame)
        self.assertIn("── Интерфейс ", frame)
        self.assertNotIn("F1 →", frame)

    # -- Сеть --------------------------------------------------------------

    async def test_network_screen_shows_every_fact_action_and_inline_details(self):
        state.phase.set("audit")
        state.audit_network.set(NETWORK)
        state.audit_has_key.set(False)
        state.readiness.set(pipeline.Readiness(
            admin=True, hashcat=FIXTURE,
            backend=SimpleNamespace(needs_channel=False, exe=Path("tshark.exe")),
            iface=SimpleNamespace(index=1, name="fixture")))
        view, native = await self.render()
        frame = view.capture_char_frame()
        for fact in (NETWORK.label, NETWORK.bssid, "канал 6", "WPA2-Personal",
                     "Ключ Windows", "80%"):
            self.assertIn(fact, frame)
        self.assertIn("Цель", frame)
        self.assertIn("Пентест", frame)
        for action in ("Пеленг цели (RSSI)", "Подбор по файлу", "Параметры", "Подробности", "К сетям"):
            self.assertIn(action, frame)
        # Key I toggles inline details without opening a dialog.
        self.feed(view, native, "i")
        self.assertFalse(dialogs.active())
        self.assertIn("Права администратора", view.capture_char_frame())
        self.feed(view, native, "i")
        self.assertFalse(state.network_details_open.peek())
        # Key S opens Settings -> params for this network.
        self.feed(view, native, "s")
        self.assertEqual(state.phase.peek(), "crack_form")
        self.assertEqual(navigation.current_page(), "settings")

    async def test_network_pentest_panel_adapts_to_stick_and_open_network(self):
        state.phase.set("audit")
        state.audit_network.set(NETWORK)
        state.audit_has_key.set(False)
        state.board.set("COM5 CH9102")
        state.board_caps.set(bruce.BoardCapabilities(
            status="ready", device="M5StickC Plus2", api_version=2,
            caps=("scan", "capture", "find", "spectrum", "deauth", "deauthap"),
        ))
        state.readiness.set(pipeline.Readiness(admin=True, hashcat=FIXTURE))
        view, native = await self.render(90, 24)
        frame = view.capture_char_frame()
        self.assertIn("Пентест", frame)
        self.assertIn("Захват + подбор (стик)", frame)
        self.assertIn("Deauth клиентов (10 с)", frame)
        self.assertNotIn("Захват адаптером", frame)
        # Order: stick attack first [1], deauth second [2].
        self.assertLess(frame.index("Захват + подбор (стик)"), frame.index("Deauth клиентов (10 с)"))
        # Digit hotkey [1] triggers the first pentest action.
        with patch.object(controller, "start_board_capture") as start_cap:
            self.feed(view, native, "1")
            start_cap.assert_called_once()
        # Open network hides password cracking completely.
        state.audit_network.set(NETWORK_OPEN)
        view.render_frame()
        open_frame = view.capture_char_frame()
        self.assertIn("Открытая сеть", open_frame)
        self.assertNotIn("Захват + подбор", open_frame)
        self.assertNotIn("Подбор по файлу", open_frame)
        self.assertIn("Пеленг цели (RSSI)", open_frame)
        self.assertIn("Deauth клиентов (10 с)", open_frame)

    async def test_run_and_result_stay_on_the_network_screen(self):
        state.phase.set("crack")
        state.cracking_network.set(NETWORK)
        state.audit_network.set(NETWORK)
        controller.begin_run("capture", "convert", "crack")
        controller._on_phase("crack")
        controller._on_status(cracker.HashStatus(progress=42.5, candidates="1000",
                                                 speed="684 kH/s", eta="1м 20с"))
        state.log.set([f"fixture line {i}" for i in range(10)])
        view, _ = await self.render()
        frame = view.capture_char_frame()
        self.assertEqual(navigation.current_page(), "network")
        self.assertIn("Сеть · выполнение", frame.splitlines()[0])
        self.assertIn("fixture line 9", frame)

        state.audit_network.set(None)
        state.cracking_network.set(None)
        state.result.set(CrackResult(network=NETWORK, success=True, password="pass",
                                     method="словарь", elapsed=5, log=["done line"]))
        state.phase.set("result")
        view.render_frame()
        frame = view.capture_char_frame()
        self.assertEqual(navigation.current_page(), "network")
        self.assertIn("Сеть · результат", frame.splitlines()[0])
        self.assertIn(NETWORK.label, frame)
        self.assertIn("done line", frame)

    async def test_run_view_redraws_when_the_pipeline_publishes(self):
        state.phase.set("crack")
        state.cracking_network.set(NETWORK)
        state.audit_network.set(NETWORK)
        controller.begin_run("capture", "convert", "crack")
        controller._on_phase("crack")
        view, _ = await self.render()
        self.assertIn("Остановить", view.capture_char_frame())
        state.progress.set(55.0)
        state.progress_known.set(True)
        view.render_frame()
        self.assertIn("55.0%", view.capture_char_frame())

    async def test_finder_stays_inside_network_screen(self):
        state.phase.set("finder")
        state.audit_network.set(NETWORK)
        state.finder_channel.set(6)
        state.finder_devices.set([SimpleNamespace(mac="aa:11:22:33:44:55", rssi=-58, frames=12)])
        view, _ = await self.render()
        self.assertEqual(navigation.current_page(), "network")
        frame = view.capture_char_frame()
        self.assertIn("Сеть · пеленг цели", frame.splitlines()[0])
        self.assertIn("aa:11:22:33:44:55", frame)

    # -- Настройки ---------------------------------------------------------

    async def test_settings_arrow_key_tab_navigation_and_inline_params(self):
        controller.open_settings("params")
        state.deps_rows.set(controller._compute_deps_rows(
            pipeline.Readiness(admin=True),
            {"installed": True, "dot11": False, "version": "1.83"},
        ))
        state.stick_ports.set([
            bruce.BoardInfo(port="COM5", description="CH9102", vid=0x1A86, pid=0x55D4,
                            known=True, label="CH9102 (M5StickC Plus 2)")
        ])
        view, native = await self.render(80, 30)
        frame = view.capture_char_frame()
        # No F-key clutter in tab bar.
        self.assertNotIn("[F1]", frame)
        self.assertNotIn("[F2]", frame)
        self.assertNotIn("[F3]", frame)
        for text in ("Параметры", "Зависимости", "Стик", "Справка",
                     "Сканирование", "Источник", "Захват, сек", "Плата, сек",
                     "Deauth", "Метод", "Лимит, сек", "Звук поиска", "Пароль сразу"):
            self.assertIn(text, frame)

        # Right arrow moves smoothly through tabs: params -> deps -> stick -> help.
        self.feed(view, native, "\x1b[C")
        self.assertEqual(state.settings_tab.peek(), "deps")
        self.assertIn("Npcap (raw 802.11)", view.capture_char_frame())
        self.feed(view, native, "\x1b[C")
        self.assertEqual(state.settings_tab.peek(), "stick")
        self.assertIn("COM5", view.capture_char_frame())
        self.feed(view, native, "\x1b[C")
        self.assertEqual(state.settings_tab.peek(), "help")
        self.assertIn("Данные для запуска", view.capture_char_frame())
        # Left arrow goes back to stick, Down enters body, Up at top returns to tabs.
        self.feed(view, native, "\x1b[D")
        self.assertEqual(state.settings_tab.peek(), "stick")
        self.feed(view, native, "\x1b[B")
        self.assertEqual(state.settings_focus.peek(), "body")
        self.feed(view, native, "\x1b[A")
        self.assertEqual(state.settings_focus.peek(), "tabs")
        # Return to params, enter body, cycle scan_source & deauth inline (no popup).
        self.feed(view, native, "\x1b[D")
        self.feed(view, native, "\x1b[D")
        self.assertEqual(state.settings_tab.peek(), "params")
        self.feed(view, native, "\x1b[B")
        self.assertEqual(state.settings_focus.peek(), "body")
        forms.focus(next(i for i, (k, _, _) in enumerate(forms.fields()) if k == "scan_source"))
        view.render_frame()
        self.feed(view, native, "\x1b[C")
        self.assertFalse(dialogs.active())
        self.assertEqual(settings.scan_source(), "stick")
        forms.focus(next(i for i, (k, _, _) in enumerate(forms.fields()) if k == "deauth"))
        view.render_frame()
        self.feed(view, native, "\x1b[C")
        self.assertFalse(dialogs.active())
        self.assertTrue(settings.deauth())
        forms.reset_settings()
        self.assertFalse(settings.deauth())
        self.assertEqual(settings.scan_source(), "auto")
        # Escape leaves Настройки directly.
        self.feed(view, native, "\x1b")
        self.assertEqual(state.phase.peek(), "scan")

    async def test_stock_bruce_banner_on_home_and_flash_action_in_stick_wizard(self):
        state.networks.set([NETWORK])
        state.board.set("COM5 CH9102")
        state.board_caps.set(bruce.BoardCapabilities(status="stock_bruce", device="M5StickC Plus2"))
        state.firmware_path.set(Path("firmware.bin"))
        view, _ = await self.render(80, 24)
        self.assertIn("обычный Bruce", view.capture_char_frame())

        state.stick_ports.set([
            bruce.BoardInfo(port="COM5", description="CH9102", vid=0x1A86, pid=0x55D4,
                            known=True, label="CH9102 (M5StickC Plus 2)")
        ])
        forms.open_form()
        state.settings_tab.set("stick")
        view.render_frame()
        frame = view.capture_char_frame()
        self.assertIn("обычный Bruce", frame)
        self.assertIn("Прошить Bruce WiFi Toolkit", frame)

        with patch("wifi_tool.flasher.find_firmware", return_value=Path("firmware.bin")), \
                patch.object(Path, "stat", return_value=SimpleNamespace(st_size=200_000)):
            from wifi_tool.ui.pages.settings import stick_wizard
            stick_wizard._confirm_flash()
        dialog = dialogs.stack.peek()[-1]
        self.assertIn("COM5", dialog.title)
        labels = [item.label for item in dialog.items]
        cancel_idx = labels.index("Отмена")
        confirm_idx = labels.index("Прошить (только app 0x10000)")
        self.assertEqual(dialog.selected, cancel_idx)
        self.assertTrue(dialog.items[confirm_idx].danger)

    async def test_render_performs_no_blocking_io(self):
        """Render path must never call comports(), disk firmware scan, or installer checks."""
        def boom(*args, **kwargs):
            raise AssertionError("Blocking I/O called on render thread!")

        with patch.object(bruce, "all_ports", side_effect=boom), \
                patch.object(bruce, "find_boards", side_effect=boom), \
                patch.object(flasher, "find_firmware", side_effect=boom), \
                patch.object(installer, "is_installed", side_effect=boom):
            state.networks.set([NETWORK])
            view, _ = await self.render(80, 24)
            state.phase.set("audit")
            state.audit_network.set(NETWORK)
            view.render_frame()
            forms.open_form()
            for tab in ("params", "deps", "stick", "help"):
                state.settings_tab.set(tab)
                view.render_frame()

    async def test_file_picker_is_a_view_of_the_screen_that_opened_it(self):
        state.phase.set("file_picker")
        state.picker_origin.set("crack_form")
        state.file_directory.set(os.getcwd())
        state.file_entries.set([Path("capture.pcapng")])
        view, _ = await self.render()
        self.assertEqual(navigation.current_page(), "settings")
        self.assertIn("Файлы", view.capture_char_frame())
        state.picker_origin.set("audit")
        view.render_frame()
        self.assertEqual(navigation.current_page(), "network")

    # -- layout ------------------------------------------------------------

    async def test_all_three_pages_and_tabs_fit_every_size(self):
        cases = (
            ("home", lambda: state.networks.set([NETWORK, NETWORK_OPEN] * 4)),
            ("home-nrf24", lambda: (
                state.networks.set([NETWORK, NETWORK_OPEN] * 4),
                state.nrf24_present.set(True),
                state.spectrum_levels.set(SAMPLE_LEVELS),
                state.spectrum_busiest.set(4),
            )),
            ("home-spectrum", lambda: (
                state.phase.set("spectrum"),
                state.spectrum_levels.set(SAMPLE_LEVELS),
                state.spectrum_busiest.set(4),
            )),
            ("network-overview", lambda: (
                state.audit_network.set(NETWORK),
                state.phase.set("audit"),
            )),
            ("network-run", lambda: (
                state.cracking_network.set(NETWORK),
                state.phase.set("crack"),
                controller.begin_run("capture", "convert", "crack"),
                state.log.set(["line 1", "line 2", "line 3"]),
            )),
            ("network-result", lambda: (
                state.result.set(CrackResult(network=NETWORK, success=True, password="pass",
                                             method="словарь", elapsed=5, log=["done"])),
                state.phase.set("result"),
            )),
            ("network-finder", lambda: (
                state.audit_network.set(NETWORK),
                state.finder_channel.set(6),
                state.finder_devices.set([SimpleNamespace(mac="aa:11:22:33:44:55", rssi=-60, frames=4)]),
                state.phase.set("finder"),
            )),
            ("settings-params", lambda: (forms.open_form(), state.settings_tab.set("params"))),
            ("settings-deps", lambda: (forms.open_form(), state.settings_tab.set("deps"))),
            ("settings-stick", lambda: (
                forms.open_form(),
                state.stick_ports.set([bruce.BoardInfo("COM5", "CH9102", 0x1A86, 0x55D4, True, "CH9102")]),
                state.settings_tab.set("stick"),
            )),
            ("settings-help", lambda: (forms.open_form(), state.settings_tab.set("help"))),
        )
        for width, height in SIZES:
            for name, setup in cases:
                with self.subTest(width=width, height=height, view=name):
                    state.reset()
                    setup()
                    view, _ = await self.render(width, height)
                    lines = view.capture_char_frame().splitlines()
                    self.assertLessEqual(len(lines), height)
                    self.assertTrue(all(display_width(line) <= width for line in lines))
                    self.assertTrue(lines[-1].strip(), "footer is missing")
                    view.destroy()


if __name__ == "__main__":
    unittest.main()
