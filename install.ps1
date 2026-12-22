#requires -Version 5.1
<#
.SYNOPSIS
Удобный установщик и лаунчер для WiFi Tool (Windows).

.DESCRIPTION
Поддерживает интерактивное меню и флаги командной строки:
  -Full      Полная установка: uv, Python-пакеты, hashcat/wpawolf/7zr, словари, Npcap, доступ к местоположению, ярлык.
  -Quick     Быстрая установка без Npcap и без UAC (подходит для работы через стик M5StickC).
  -Check     Проверка окружения, инструментов, Npcap и подключённого стика (wtinfo).
  -Flash     Безопасная прошивка M5StickC Plus 2 (только раздел app 0x10000).
  -BuildExe  Сборка standalone wifi-tool.exe через PyInstaller.
  -Shortcut  Только создать ярлык "WiFi Tool.lnk" на Рабочем столе.
  -NoPause   Не ждать нажатия Enter в конце.
#>
[CmdletBinding()]
param(
    [switch]$Full,
    [switch]$Quick,
    [switch]$Check,
    [switch]$Flash,
    [switch]$BuildExe,
    [switch]$Shortcut,
    [switch]$NoPause
)

$ErrorActionPreference = 'Continue'
$ProjectRoot = $PSScriptRoot
if (-not $ProjectRoot) { $ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path }
Set-Location -LiteralPath $ProjectRoot

try { chcp 65001 | Out-Null } catch { }
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
try {
    [Console]::OutputEncoding = $Utf8NoBom
    $OutputEncoding = $Utf8NoBom
} catch { }
$env:PYTHONUTF8 = '1'
$env:PYTHONIOENCODING = 'utf-8'

function Write-Header([string]$Text) {
    Write-Host ""
    Write-Host "  $Text" -ForegroundColor Cyan
    Write-Host ("  " + ('─' * [Math]::Max(8, $Text.Length))) -ForegroundColor DarkGray
}

function Write-Ok([string]$Text) { Write-Host "  [OK] $Text" -ForegroundColor Green }
function Write-Warn([string]$Text) { Write-Host "  [!]  $Text" -ForegroundColor Yellow }
function Write-Err([string]$Text) { Write-Host "  [X]  $Text" -ForegroundColor Red }
function Write-Info([string]$Text) { Write-Host "  [..] $Text" -ForegroundColor Gray }

function Test-Admin {
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        return ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}

function Refresh-Path {
    $machine = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    $user = [Environment]::GetEnvironmentVariable('Path', 'User')
    $parts = @()
    if ($machine) { $parts += $machine }
    if ($user) { $parts += $user }
    $localBin = Join-Path $env:USERPROFILE '.local\bin'
    if (Test-Path $localBin) { $parts += $localBin }
    $cargoBin = Join-Path $env:USERPROFILE '.cargo\bin'
    if (Test-Path $cargoBin) { $parts += $cargoBin }
    $env:Path = ($parts | Where-Object { $_ }) -join ';'
}

function Ensure-Uv {
    Refresh-Path
    $uv = Get-Command uv -ErrorAction SilentlyContinue
    if ($uv) {
        Write-Ok "uv найден: $($uv.Source)"
        return $true
    }
    Write-Info "Устанавливаю uv…"
    try {
        irm https://astral.sh/uv/install.ps1 | iex
        Refresh-Path
        $uv = Get-Command uv -ErrorAction SilentlyContinue
        if ($uv) {
            Write-Ok "uv установлен: $($uv.Source)"
            return $true
        }
    } catch {
        Write-Err "Не удалось установить uv: $($_.Exception.Message)"
    }
    Write-Warn "Поставьте uv вручную: https://docs.astral.sh/uv/"
    return $false
}

function New-DesktopShortcut {
    try {
        $desktop = [Environment]::GetFolderPath('Desktop')
        if (-not $desktop) {
            Write-Warn "Не удалось определить папку Рабочего стола."
            return $false
        }
        $lnkPath = Join-Path $desktop 'WiFi Tool.lnk'
        $shell = New-Object -ComObject WScript.Shell
        $shortcut = $shell.CreateShortcut($lnkPath)
        $wt = Get-Command wt.exe -ErrorAction SilentlyContinue
        if ($wt) {
            $shortcut.TargetPath = $wt.Source
            $shortcut.Arguments = "-d `"$ProjectRoot`" uv run wifi-tool"
        } else {
            $shortcut.TargetPath = (Get-Command powershell.exe).Source
            $shortcut.Arguments = "-NoExit -Command `"Set-Location -LiteralPath '$ProjectRoot'; uv run wifi-tool`""
        }
        $shortcut.WorkingDirectory = $ProjectRoot
        $shortcut.Description = 'WiFi Tool — аудит Wi-Fi сетей'
        $shortcut.Save()
        Write-Ok "Создан ярлык: $lnkPath"
        return $true
    } catch {
        Write-Warn "Не удалось создать ярлык: $($_.Exception.Message)"
        return $false
    }
}

function Enable-LocationForNetsh {
    Write-Info "Проверяю службы WlanSvc и lfsvc (нужны для netsh на ПК)…"
    try {
        foreach ($svcName in @('WlanSvc', 'lfsvc')) {
            $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
            if ($svc -and $svc.Status -ne 'Running') {
                Start-Service -Name $svcName -ErrorAction SilentlyContinue
                Write-Ok "Служба $svcName запущена"
            }
        }
    } catch { }
    try {
        $base = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location'
        if (Test-Path $base) {
            Set-ItemProperty -Path $base -Name 'Value' -Value 'Allow' -ErrorAction SilentlyContinue
        }
        $nonPkg = Join-Path $base 'NonPackaged'
        if (Test-Path $nonPkg) {
            Set-ItemProperty -Path $nonPkg -Name 'Value' -Value 'Allow' -ErrorAction SilentlyContinue
        }
        Write-Ok "Доступ к расположению в реестре разрешён (на Win11 может также понадобиться тумблер в Параметрах)."
    } catch {
        Write-Warn "Не удалось обновить реестр расположения: $($_.Exception.Message)"
    }
}

function Invoke-Check {
    Write-Header "Проверка окружения и стика"
    Refresh-Path
    $uv = Get-Command uv -ErrorAction SilentlyContinue
    if ($uv) {
        Write-Ok "uv: $($uv.Source)"
    } else {
        Write-Err "uv не найден"
        return 1
    }

    @'
import sys
from wifi_tool import bruce, cracker, flasher, installer

print(f'  [OK] Python {sys.version.split()[0]}')
for mod in ('opentui', 'serial', 'py7zr'):
    try:
        __import__(mod)
        print(f'  [OK] пакет {mod}')
    except ImportError:
        print(f'  [X]  пакет {mod} не установлен')

hc = cracker.find_hashcat()
print(f'  [{"OK" if hc else "!"}]  hashcat: {hc or "не найден"}')
wls = installer.installed_wordlists()
print(f'  [{"OK" if wls else "!"}]  словари: {", ".join(wls.keys()) if wls else "нет"}')
npcap = installer.npcap_state()
if npcap.get('installed') and npcap.get('dot11'):
    print(f'  [OK] Npcap: {npcap.get("version") or "установлен"} (raw 802.11 OK)')
elif npcap.get('installed'):
    print('  [!]  Npcap: установлен без raw 802.11')
else:
    print('  [!]  Npcap: не установлен (не нужен, если работаете через стик)')

fw = flasher.find_firmware()
print(f'  [{"OK" if fw else "!"}]  образ прошивки: {fw or "не найден"}')

boards = bruce.find_boards()
if not boards:
    print('  [·]  стик M5StickC: не подключён')
else:
    info = boards[0]
    print(f'  [OK] стик найден: {info.port} ({info.label or info.description})')
    try:
        with bruce.Board(info).open(timeout=3.0) as b:
            caps = b.probe_capabilities(timeout=3.0)
            print(f'  [OK] прошивка стика: {caps.status}, api={caps.api_version}, caps={",".join(caps.caps)}')
    except Exception as exc:
        print(f'  [!]  не удалось опросить {info.port}: {exc}')
'@ | & uv run python - | Out-Host
    return $LASTEXITCODE
}

function Invoke-QuickInstall {
    Write-Header "Быстрая установка (без Npcap / без UAC)"
    if (-not (Ensure-Uv)) { return 1 }
    Write-Info "Устанавливаю Python-пакеты (uv sync --all-extras)…"
    & uv sync --all-extras | Out-Host
    if ($LASTEXITCODE -ne 0) {
        Write-Err "uv sync завершился с кодом $LASTEXITCODE"
        return $LASTEXITCODE
    }
    Write-Info "Загружаю hashcat, wpawolf, 7zr и словари…"
    & uv run python tools/setup.py | Out-Host
    New-DesktopShortcut | Out-Null
    Write-Ok "Быстрая установка завершена."
    return 0
}

function Invoke-FullInstall {
    Write-Header "Полная установка"
    if (-not (Test-Admin)) {
        Write-Info "Для Npcap и служб Windows нужны права администратора — запрашиваю UAC…"
        $argsList = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Full -NoPause"
        try {
            $proc = Start-Process -FilePath powershell.exe -Verb RunAs -ArgumentList $argsList -Wait -PassThru
            return $proc.ExitCode
        } catch {
            Write-Warn "UAC отклонён — выполняю быструю установку без Npcap."
            return Invoke-QuickInstall
        }
    }
    if (-not (Ensure-Uv)) { return 1 }
    Write-Info "Устанавливаю Python-пакеты (uv sync --all-extras)…"
    & uv sync --all-extras | Out-Host
    if ($LASTEXITCODE -ne 0) {
        Write-Err "uv sync завершился с кодом $LASTEXITCODE"
        return $LASTEXITCODE
    }
    Write-Info "Загружаю инструменты, словари и запускаю установщик Npcap…"
    & uv run python tools/setup.py --npcap | Out-Host
    Enable-LocationForNetsh
    New-DesktopShortcut | Out-Null
    Write-Ok "Полная установка завершена."
    return 0
}

function Invoke-FlashStick {
    Write-Header "Прошивка M5StickC Plus 2 (app-only 0x10000)"
    if (-not (Ensure-Uv)) { return 1 }
    @'
from wifi_tool import bruce, flasher

fw = flasher.find_firmware()
if fw is None:
    print('  [X]  firmware.bin не найден (assets/firmware или firmware/.pio/build/m5stack-cplus2/)')
    raise SystemExit(1)
boards = bruce.find_boards()
if not boards:
    print('  [X]  Стик M5StickC не найден на COM-портах. Подключите его по USB.')
    raise SystemExit(1)
port = boards[0].port
print(f'  [..] Прошиваю {fw.name} на {port} (только app 0x10000, NVS и захваты не трогаются)…')
res = flasher.flash_app(port, fw, on_log=print)
print(('  [OK] ' if res.ok else '  [X]  ') + res.message)
raise SystemExit(0 if res.ok else 1)
'@ | & uv run python - | Out-Host
    return $LASTEXITCODE
}

function Invoke-BuildExe {
    Write-Header "Сборка standalone wifi-tool.exe"
    if (-not (Ensure-Uv)) { return 1 }
    & uv sync --group build | Out-Host
    if ($LASTEXITCODE -ne 0) { return $LASTEXITCODE }
    & uv run pyinstaller wifi-tool.spec | Out-Host
    if ($LASTEXITCODE -eq 0) {
        Write-Ok "Собрано: $(Join-Path $ProjectRoot 'dist\wifi-tool.exe')"
    }
    return $LASTEXITCODE
}

function Offer-Launch {
    if ($NoPause) { return }
    $ans = Read-Host "`n  Запустить WiFi Tool сейчас? [Y/n]"
    if ($ans -eq '' -or $ans -match '^[YyДд]') {
        $wt = Get-Command wt.exe -ErrorAction SilentlyContinue
        if ($wt) {
            Start-Process $wt.Source -ArgumentList '-d', $ProjectRoot, 'uv', 'run', 'wifi-tool'
        } else {
            Start-Process powershell.exe -WorkingDirectory $ProjectRoot -ArgumentList '-NoExit', '-Command', 'uv run wifi-tool'
        }
    }
}

$exitCode = 0
if ($Check) {
    $exitCode = Invoke-Check
} elseif ($Quick) {
    $exitCode = Invoke-QuickInstall
    Offer-Launch
} elseif ($Full) {
    $exitCode = Invoke-FullInstall
    Offer-Launch
} elseif ($Flash) {
    $exitCode = Invoke-FlashStick
} elseif ($BuildExe) {
    $exitCode = Invoke-BuildExe
} elseif ($Shortcut) {
    New-DesktopShortcut | Out-Null
} else {
    Clear-Host
    Write-Host ""
    Write-Host "  ╔══════════════════════════════════════════════════╗" -ForegroundColor Blue
    Write-Host "  ║           WiFi Tool — Установщик                 ║" -ForegroundColor White
    Write-Host "  ╚══════════════════════════════════════════════════╝" -ForegroundColor Blue
    Write-Host ""
    Write-Host "  [1] Полная установка (рекомендуется)" -ForegroundColor White
    Write-Host "      uv, пакеты, hashcat, словари, Npcap, ярлык" -ForegroundColor DarkGray
    Write-Host "  [2] Быстрая установка (без Npcap / без админа)" -ForegroundColor White
    Write-Host "      идеально, если работаете через стик M5StickC" -ForegroundColor DarkGray
    Write-Host "  [3] Проверка окружения и стика" -ForegroundColor White
    Write-Host "  [4] Прошить стик M5StickC Plus 2 (WiFi Toolkit)" -ForegroundColor White
    Write-Host "  [5] Собрать standalone .exe" -ForegroundColor White
    Write-Host "  [0] Выход" -ForegroundColor DarkGray
    Write-Host ""
    $choice = Read-Host "  Выберите пункт (1)"
    if ($choice -eq '') { $choice = '1' }
    switch ($choice) {
        '1' { $exitCode = Invoke-FullInstall; Offer-Launch }
        '2' { $exitCode = Invoke-QuickInstall; Offer-Launch }
        '3' { $exitCode = Invoke-Check }
        '4' { $exitCode = Invoke-FlashStick }
        '5' { $exitCode = Invoke-BuildExe }
        '0' { exit 0 }
        default {
            Write-Warn "Неизвестный пункт: $choice"
            $exitCode = 1
        }
    }
}

if (-not $NoPause) {
    Write-Host ""
    Read-Host "  Нажмите Enter для выхода" | Out-Null
}
exit $exitCode
