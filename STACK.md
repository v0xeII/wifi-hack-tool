# Стек проекта

Один проект, две платформы: Windows-приложение и прошивка Bruce на M5StickC Plus 2.

## Windows-приложение (эта папка)

| Что | Чем |
|---|---|
| Язык | Python 3.12+ (в окружении 3.13) |
| TUI | opentui 0.1.2 |
| Плата по USB | pyserial 3.5 |
| Архивы | py7zr 1.1.3 |
| Деаут (опционально) | scapy 2.8.0, extra `deauth` |
| Сборка exe | PyInstaller (группа `build`), `wifi-tool.spec` |
| Точка входа | `main.py` → `wifi_tool.cli.main`, консольный скрипт `wifi-tool` |
| Пакет | `wifi_tool/` (логика), `wifi_tool/ui/` (OpenTUI), `tests/` |
| ИИ-агент | `wifi_tool/agent.py` (`wifi-tool --agent`), `.opencode/agents/wifi-auditor.md`, `.opencode/commands/wifi-audit.md` |

Внешние бинарники (hashcat, wpawolf, 7zr) лежат в `assets/` и ставятся
`tools/setup.py`; в git они не попадают.

## ИИ-агент (OpenCode)

- CLI: `opencode` 2.5.1 (`npm install -g @opencode/cli`); проект использует
  формат V2 — `permissions` (не `permission`), действия `shell`/`subagent`.
- Агент: `.opencode/agents/wifi-auditor.md` (mode `primary`, `edit` запрещён,
  `shell` разрешён только для `uv run wifi-tool --agent*`, `uv sync*` и
  `tools/setup.py --check*`). Команда: `.opencode/commands/wifi-audit.md`
  (`/wifi-audit`).
- Headless-раннер: `uv run wifi-tool --agent --json` (или
  `uv run python -m wifi_tool.agent --json`). Сканирует сети, группирует по
  SSID, ищет готовый захват по BSSID в `captures/`, иначе живой захват +
  лестница; JSON в stdout, прогресс в stderr. Статусы: `found`, `unconfirmed`,
  `not_found`, `open`, `unsupported`, `error`, `scanned`.
- `tools/setup.py` проверяет `opencode` и файлы агента; `--opencode` ставит
  CLI через npm. `--check` ничего не качает.

## Прошивка (клоны в `firmware/` и `C:\Users\mxms1\PythonProjects\bruce-firmware`)

| Что | Чем |
|---|---|
| Основа | Bruce, AGPL-3.0, ветка `main` |
| Язык | C++ (Arduino-фреймворк ESP32) |
| Сборка | PlatformIO, env `m5stack-cplus2` |
| Плата | M5StickC Plus 2, ESP32-PICO-V3-02, 240 МГц |
| Память | 8 МБ flash, 2 МБ PSRAM, экран 240×135 |
| Wi-Fi | только 2,4 ГГц |
| Кнопки | 3: UP=35, DOWN=39, SELECT=37 (`HAS_3_BUTTONS`) |
| Динамик | пин 2, `_tone()` из `modules/others/audio.h` |
| Батарея | ADC на пине 38, топливного чипа нет |
| Разделы | `custom_8Mb.csv`: app 0x10000/0x4E0000, spiffs 0x4F0000/0x300000 |

Репозитории:

- Windows-приложение: `https://github.com/v0xeII/wifi-hack-tool` (origin, ветка master).
- Прошивка: `https://github.com/v0xeII/firmware` (форк, сейчас клонирован в `firmware/`),
  upstream — `https://github.com/BruceDevices/firmware`.

Ветки в `firmware/`:

- `wifi-toolkit` — рабочая: официальный Bruce (последняя версия) + модуль WiFi Toolkit.
- `main` — твой старый форк с правками захвата рукопожатия, сохранён как есть.

## Сборка

```powershell
# Windows-приложение
uv sync
uv run wifi-tool
uv run python tests\test_agent.py       # headless-аудит, без железа
uv run python tests\test_finder.py      # протокол поиска по звуку, без платы

# ИИ-агент OpenCode
opencode run --agent wifi-auditor "протестируй все доступные сети и дай SSID и пароли"
# или напрямую: uv run wifi-tool --agent --json

# Прошивка: сборка
C:\Users\mxms1\.platformio\penv\Scripts\pio.exe run -e m5stack-cplus2

# Прошивка: заливка (только app, COM5)
C:\Users\mxms1\.platformio\penv\Scripts\python.exe -m platformio pkg exec -p tool-esptoolpy -- `
  esptool --chip esp32 --port COM5 --baud 921600 --before default_reset --after hard_reset `
  write_flash --flash_mode keep --flash_freq keep --flash_size keep 0x10000 `
  firmware\.pio\build\m5stack-cplus2\firmware.bin
```

Важно про заливку:

- **Не заливать `Bruce-m5stack-cplus2.bin` целиком с 0x0**: в нём `boot_app0.bin`
  лежит по 0xE000, а по `custom_8Mb.csv` раздел `nvs` — 0x9000/0x6000
  (до 0xF000). Концовка NVS затирается, после чего Wi-Fi не поднимается
  (`esp_wifi_set_channel` → `ESP_FAIL`). Если так уже вышло — стереть NVS:
  `esptool ... erase_region 0x9000 0x6000`.
- `pio run -t upload` в этом окружении падает с `UnicodeEncodeError: cp1251`
  при выводе esptool (PlatformIO echo), процесс зависает на середине. Заливать
  esptool напрямую, как выше.
- После смены раскладки разделов/чистой платы заливать bootloader 0x1000,
  partitions 0x8000 и firmware 0x10000 по отдельности.
- LittleFS (`spiffs`, 0x4F0000) при заливке app не трогается: сохранённые
  настройки Bruce и файлы wifi_toolkit остаются.

## Правила разработки

- Существующая функциональность работает и не переписывается: только добавление.
- Новые компоненты прошивки живут в изолированных директориях и отключаются
  на этапе компиляции.
- Изменения в оригинальных файлах Bruce и wifi_tool минимальны (регистрация
  нового пункта/экрана), без переписывания.
