#requires -Version 5.1
<#
.SYNOPSIS
Один скрипт: ставит и настраивает всё для wifi_tool и ИИ-агента OpenCode.

.DESCRIPTION
Что делает (по порядку):
  1. Ставит uv, если его нет; подтягивает Python-пакеты (uv sync --all-extras).
  2. Запускает tools/setup.py: hashcat, wpawolf, словари; при правах
     администратора доставляет Npcap с поддержкой raw 802.11.
  3. Ставит OpenCode CLI (npm install -g @opencode/cli), если его нет,
     и проверяет файлы агента .opencode/agents/wifi-auditor.md и
     .opencode/commands/wifi-audit.md.
  4. Настраивает Windows: разрешает классическим приложениям доступ к
     расположению (без него netsh не отдаёт список Wi-Fi сетей), включает
     службы lfsvc и WlanSvc, при необходимости включает Wi-Fi адаптер.
  5. Проверяет сканирование (netsh) и headless-аудит (wifi-tool --agent).

Запуск (обычный PowerShell):
   powershell -ExecutionPolicy Bypass -File .\setup.ps1

Скрипт сам запросит права администратора (UAC), потому что Npcap и часть
настроек Windows без них недоступны.

Ключи:
   -Check      только показать состояние, ничего не менять и не скачивать;
   -NoElevate  не запрашивать UAC; шаги, требующие админа, будут пропущены.
#>
[CmdletBinding()]
param(
    [switch]$Check,
    [switch]$NoElevate
)

$ErrorActionPreference = 'Continue'
$ProjectRoot = $PSScriptRoot
if (-not $ProjectRoot) { $ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path }
Set-Location -LiteralPath $ProjectRoot

try { chcp 65001 | Out-Null } catch { }
$script:Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
try {
    [Console]::OutputEncoding = $script:Utf8NoBom
    $OutputEncoding = $script:Utf8NoBom
} catch { }

$script:LogPath = Join-Path $ProjectRoot 'setup.log'
$script:Problems = New-Object System.Collections.Generic.List[string]

function Test-Admin {
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        return ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}

# Windows 11 держит доступ классических приложений к списку Wi-Fi за переключателем
# «Позволить классическим приложениям получать доступ к сведениям о местоположении».
# Значение ConsentStore\location\NonPackaged в реестре без UI-переключателя не
# срабатывает, поэтому щёлкаем тумблер в «Параметрах» через UI Automation.
# Запускать надо из обычного (не повышенного) процесса — так и делаем до UAC.
function Enable-LocationUi {
    try {
        Add-Type -AssemblyName UIAutomationClient
        Add-Type -AssemblyName UIAutomationTypes
    } catch { return -1 }
    $root = [System.Windows.Automation.AutomationElement]::RootElement
    $classicId = 'SystemSettings_CapabilityAccess_Location_ClassicGlobal_ToggleSwitch'
    function Find-LocationWindow {
        $wins = $root.FindAll([System.Windows.Automation.TreeScope]::Children, [System.Windows.Automation.Condition]::TrueCondition)
        foreach ($w in $wins) {
            if ($w.Current.ClassName -ne 'ApplicationFrameWindow') { continue }
            try {
                $cond = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::AutomationIdProperty, $classicId)
                if ($null -ne $w.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $cond)) { return $w }
            } catch { }
        }
        return $null
    }
    $win = Find-LocationWindow
    $opened = $false
    if ($null -eq $win) {
        try { Start-Process 'ms-settings:privacy-location' } catch { return -1 }
        $opened = $true
        $deadline = (Get-Date).AddSeconds(12)
        while ((Get-Date) -lt $deadline -and $null -eq $win) {
            Start-Sleep -Milliseconds 400
            $win = Find-LocationWindow
        }
    }
    if ($null -eq $win) { return -1 }
    $ids = @(
        'DialogToggle',
        'SystemSettings_CapabilityAccess_Location_UserGlobal_ToggleSwitch',
        $classicId
    )
    $changed = 0
    foreach ($id in $ids) {
        $cond = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::AutomationIdProperty, $id)
        $el = $win.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $cond)
        if ($null -eq $el) { continue }
        try {
            $pat = $el.GetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern)
            if ($null -ne $pat -and $pat.Current.ToggleState -ne [System.Windows.Automation.ToggleState]::On) {
                $pat.Toggle()
                Start-Sleep -Milliseconds 500
                $changed++
            }
        } catch { }
    }
    if ($opened) {
        try {
            $wp = $win.GetCurrentPattern([System.Windows.Automation.WindowPattern]::Pattern)
            $wp.Close()
        } catch { }
    }
    return $changed
}

# Само-перезапуск с UAC: дочерний процесс пишет setup.log, этот выводит его
# после завершения, чтобы весь лог остался в исходном окне.
if (-not $Check -and -not $NoElevate -and -not (Test-Admin)) {
    Write-Host 'Нужны права администратора (Npcap и настройки Windows).'
    $uiChanged = Enable-LocationUi
    if ($uiChanged -ge 0) { Write-Host 'Доступ к списку Wi-Fi в «Параметрах» проверен.' }
    $env:WT_SETUP_LOCATION_UI = '1'
    Write-Host 'Подтвердите запрос UAC в появившемся окне...'
    $psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $childArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"' + $PSCommandPath + '"'))
    try {
        $proc = Start-Process -FilePath $psExe -Verb RunAs -ArgumentList $childArgs -Wait -PassThru
    } catch {
        Write-Host 'Права администратора не выданы (UAC отклонён).'
        Write-Host 'Можно выполнить без них: powershell -ExecutionPolicy Bypass -File .\setup.ps1 -NoElevate'
        exit 1
    }
    if (Test-Path -LiteralPath $script:LogPath) {
        try { Get-Content -LiteralPath $script:LogPath -Encoding UTF8 | ForEach-Object { Write-Host $_ } } catch { }
    }
    if ($null -ne $proc) { exit $proc.ExitCode }
    exit 0
}

$isAdmin = Test-Admin
if (-not $Check -and $env:WT_SETUP_LOCATION_UI -ne '1') {
    $null = Enable-LocationUi
}
if (-not $Check) {
    try { [IO.File]::WriteAllText($script:LogPath, '', $script:Utf8NoBom) } catch { }
}

function Say {
    param([string]$Text = '')
    Write-Host $Text
    if (-not $Check) {
        try { [IO.File]::AppendAllText($script:LogPath, $Text + "`r`n", $script:Utf8NoBom) } catch { }
    }
}

function Ok([string]$Text) { Say ('  [OK] ' + $Text) }
function Note([string]$Text) { Say ('  [--] ' + $Text) }
function Bad([string]$Text) {
    Say ('  [!!] ' + $Text)
    $script:Problems.Add($Text) | Out-Null
}
function Rule([string]$Title) {
    Say ''
    Say $Title
    Say ('-' * $Title.Length)
}

function Update-EnvPath {
    try {
        $machine = [Environment]::GetEnvironmentVariable('Path', 'Machine')
        $user = [Environment]::GetEnvironmentVariable('Path', 'User')
        $parts = @($machine, $user) | Where-Object { $_ }
        if ($parts.Count -gt 0) { $env:Path = ($parts -join ';') }
    } catch { }
}

function Find-Tool {
    param([string]$Name, [string[]]$Fallbacks = @())
    foreach ($path in $Fallbacks) {
        if ($path -and (Test-Path -LiteralPath $path)) { return $path }
    }
    $cmd = Get-Command $Name -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($cmd) { return $cmd.Source }
    return $null
}

function Ensure-UserPath([string]$Dir) {
    if (-not $Dir) { return }
    $current = [Environment]::GetEnvironmentVariable('Path', 'User')
    if (-not $current) { $current = '' }
    $parts = @($current -split ';' | Where-Object { $_ })
    $already = $false
    foreach ($p in $parts) {
        if ($p.TrimEnd('\') -ieq $Dir.TrimEnd('\')) { $already = $true }
    }
    if (-not $already) {
        $newPath = (($parts + $Dir) -join ';')
        [Environment]::SetEnvironmentVariable('Path', $newPath, 'User')
        Note ('добавлено в PATH пользователя: ' + $Dir + ' (новые окна терминала увидят его)')
    }
}

function Set-RegString {
    param(
        [string]$Path,
        [string]$Name,
        [string]$Wanted,
        [string]$Label,
        [bool]$NeedsAdmin = $false
    )
    $exists = Test-Path -LiteralPath $Path
    if (-not $exists) {
        if ($Check -or ($NeedsAdmin -and -not $isAdmin)) {
            if ($NeedsAdmin -and -not $isAdmin) { Note ($Label + ': нужны права администратора'); return }
            Note ($Label + ': ключ отсутствует, нужно создать')
            return
        }
        try { New-Item -Path $Path -Force | Out-Null } catch {
            Bad ($Label + ': не удалось создать ключ (' + $_.Exception.Message + ')')
            return
        }
    }
    $old = $null
    try {
        $item = Get-ItemProperty -Path $Path -Name $Name -ErrorAction SilentlyContinue
        if ($null -ne $item) { $old = [string]$item.$Name }
    } catch { $old = $null }
    if ($old -eq $Wanted) {
        Ok ($Label + ': ' + $old)
        return
    }
    $shown = if ($null -eq $old -or $old -eq '') { '<не задано>' } else { $old }
    if ($Check) {
        Note ($Label + ': сейчас ' + $shown + ', нужно ' + $Wanted)
        return
    }
    if ($NeedsAdmin -and -not $isAdmin) {
        Note ($Label + ': нужно ' + $Wanted + ' (нужны права администратора)')
        return
    }
    try {
        if ($null -eq $old) {
            New-ItemProperty -Path $Path -Name $Name -Value $Wanted -PropertyType String -Force | Out-Null
        } else {
            Set-ItemProperty -Path $Path -Name $Name -Value $Wanted
        }
        Ok ($Label + ': ' + $shown + ' -> ' + $Wanted)
    } catch {
        Bad ($Label + ': не удалось записать (' + $_.Exception.Message + ')')
    }
}

Say 'wifi_tool — полная установка'
Say '========================================'
if ($Check) { Say 'Режим: только проверка, ничего не меняется' }
elseif ($isAdmin) { Say 'Режим: установка (права администратора есть)' }
else { Say 'Режим: установка без администратора (часть шагов будет пропущена)' }
Say ('Папка проекта: ' + $ProjectRoot)

# ---------------------------------------------------------------------------
Rule '1. Python-пакеты и uv'

$uv = Find-Tool 'uv' @(
    (Join-Path $env:USERPROFILE '.local\bin\uv.exe'),
    (Join-Path $env:LOCALAPPDATA 'Programs\Python\Python311\Scripts\uv.exe')
)
if (-not $uv -and -not $Check) {
    Note 'uv не найден — устанавливаю'
    $winget = Find-Tool 'winget' @()
    if ($winget) {
        & $winget install --id astral-sh.uv -e --silent --accept-source-agreements --accept-package-agreements | Out-Null
        Update-EnvPath
        $uv = Find-Tool 'uv' @(
            (Join-Path $env:USERPROFILE '.local\bin\uv.exe'),
            (Join-Path $env:LOCALAPPDATA 'Programs\Python\Python311\Scripts\uv.exe')
        )
    }
    if (-not $uv) {
        try {
            & (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe') -NoProfile -ExecutionPolicy Bypass -Command "irm https://astral.sh/uv/install.ps1 | iex" | Out-Null
        } catch { }
        Update-EnvPath
        $uv = Find-Tool 'uv' @(
            (Join-Path $env:USERPROFILE '.local\bin\uv.exe'),
            (Join-Path $env:LOCALAPPDATA 'Programs\Python\Python311\Scripts\uv.exe')
        )
    }
}

$uvReady = $false
if (-not $uv) {
    Bad 'uv не найден (поставьте: https://docs.astral.sh/uv/ или перезапустите скрипт после установки)'
} else {
    Ok ('uv: ' + $uv)
    if ($Check) {
        $depOut = & $uv run --no-sync python -c "import opentui, serial, py7zr; print('deps ok')" 2>&1
        if ($LASTEXITCODE -eq 0) {
            Ok ('Python-пакеты: ' + ($depOut | Out-String).Trim())
            $uvReady = $true
        } else {
            Say ('    ' + (($depOut | Out-String).Trim()))
            Bad 'Python-пакеты не установлены (нужно: uv sync --all-extras)'
        }
    } else {
        & $uv sync --all-extras
        if ($LASTEXITCODE -eq 0) {
            Ok 'uv sync --all-extras'
            $uvReady = $true
        } else {
            Bad ('uv sync завершился с кодом ' + $LASTEXITCODE)
        }
    }
}

# ---------------------------------------------------------------------------
Rule '2. Внешние программы, словари, Npcap'

if (-not $uvReady) {
    Note 'пропущено: нет готового Python-окружения'
} elseif ($Check) {
    & $uv run --no-sync python tools/setup.py --check
    if ($LASTEXITCODE -ne 0) { Note ('tools/setup.py --check вернул код ' + $LASTEXITCODE) }
} else {
    $setupArgs = @('run', 'python', 'tools/setup.py')
    if ($isAdmin) {
        $setupArgs += '--npcap'
    } else {
        Note 'Npcap ставится только с правами администратора — шаг будет пропущен'
    }
    & $uv @setupArgs
    if ($LASTEXITCODE -eq 0) {
        Ok 'hashcat, wpawolf, словари и Npcap проверены'
    } else {
        Bad ('tools/setup.py завершился с кодом ' + $LASTEXITCODE)
    }
}

# ---------------------------------------------------------------------------
Rule '3. OpenCode CLI и агент wifi-auditor'

$npmDir = Join-Path $env:APPDATA 'npm'
$opencode = Find-Tool 'opencode' @(
    (Join-Path $npmDir 'opencode.cmd'),
    (Join-Path $npmDir 'opencode.exe')
)

if ($opencode) {
    Ok ('opencode: ' + $opencode)
    Ensure-UserPath $npmDir
} elseif ($Check) {
    Bad 'opencode не найден (нужно: npm install -g @opencode/cli)'
} else {
    Note 'opencode не найден — устанавливаю'
    $npm = Find-Tool 'npm.cmd' @('C:\Program Files\nodejs\npm.cmd')
    if (-not $npm) {
        $winget = Find-Tool 'winget' @()
        if ($winget) {
            Note 'npm не найден — ставлю Node.js LTS через winget'
            & $winget install --id OpenJS.NodeJS.LTS -e --silent --accept-source-agreements --accept-package-agreements | Out-Null
            Update-EnvPath
            $npm = Find-Tool 'npm.cmd' @('C:\Program Files\nodejs\npm.cmd')
        }
    }
    if (-not $npm) {
        Bad 'npm/Node.js не найдены — поставьте Node.js LTS с nodejs.org или OpenCode с https://opencode.ai'
    } else {
        & $npm install -g '@opencode/cli'
        if ($LASTEXITCODE -eq 0) {
            $opencode = Find-Tool 'opencode' @(
                (Join-Path $npmDir 'opencode.cmd'),
                (Join-Path $npmDir 'opencode.exe')
            )
            if ($opencode) {
                Ok ('opencode установлен: ' + $opencode)
                Ensure-UserPath $npmDir
            } else {
                Bad 'npm завершился успешно, но opencode.cmd не найден в ' + $npmDir
            }
        } else {
            Bad ('npm install -g @opencode/cli завершился с кодом ' + $LASTEXITCODE)
        }
    }
}

$agentFile = Join-Path $ProjectRoot '.opencode\agents\wifi-auditor.md'
$commandFile = Join-Path $ProjectRoot '.opencode\commands\wifi-audit.md'
if ((Test-Path -LiteralPath $agentFile) -and (Test-Path -LiteralPath $commandFile)) {
    Ok 'агент: .opencode/agents/wifi-auditor.md и команда .opencode/commands/wifi-audit.md'
} else {
    Bad 'нет файлов агента .opencode/agents/wifi-auditor.md или .opencode/commands/wifi-audit.md'
}

# ---------------------------------------------------------------------------
Rule '4. Windows: доступ к списку Wi-Fi сетей (расположение) и службы'

Say '  Windows отдаёт SSID/BSSID только при доступе к «Расположению»:'
Say '  это переключатель приватности, координаты программа не запрашивает.'
$locKey = 'SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location'
Set-RegString ('HKCU:\' + $locKey) 'Value' 'Allow' 'Расположение (пользователь)'
Set-RegString ('HKLM:\' + $locKey) 'Value' 'Allow' 'Расположение (система)' $true
Set-RegString ('HKCU:\' + $locKey + '\NonPackaged') 'Value' 'Allow' 'Классические приложения -> расположение (пользователь)'
Set-RegString ('HKLM:\' + $locKey + '\NonPackaged') 'Value' 'Allow' 'Классические приложения -> расположение (система)' $true
$netshEntries = @(
    ('HKCU:\' + $locKey + '\NonPackaged\C:#Windows#System32#netsh.exe'),
    ('HKLM:\' + $locKey + '\NonPackaged\C:#Windows#System32#netsh.exe')
)
foreach ($entry in $netshEntries) {
    if (Test-Path -LiteralPath $entry) {
        Set-RegString $entry 'Value' 'Allow' ('netsh.exe -> расположение (' + $entry.Substring(0, 4) + ')') $entry.StartsWith('HKLM')
    }
}

function Ensure-Service {
    param([string]$Name, [string]$Startup, [string]$Label)
    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if (-not $svc) {
        Bad ($Label + ': служба ' + $Name + ' не найдена')
        return
    }
    $startType = ''
    try { $startType = [string]$svc.StartType } catch { $startType = '' }
    if ($svc.Status -eq 'Running' -and ($Startup -eq '' -or $startType -eq $Startup)) {
        Ok ($Label + ': ' + $Name + ' работает')
        return
    }
    if ($Check) {
        Note ($Label + ': ' + $Name + ' = ' + $svc.Status + ', тип ' + $startType)
        return
    }
    if (-not $isAdmin) {
        Note ($Label + ': ' + $Name + ' = ' + $svc.Status + ' (нужны права администратора)')
        return
    }
    try {
        if ($Startup -ne '') { Set-Service -Name $Name -StartupType $Startup -ErrorAction Stop }
        if ($svc.Status -ne 'Running') { Start-Service -Name $Name -ErrorAction Stop }
        Ok ($Label + ': ' + $Name + ' запущена')
    } catch {
        Bad ($Label + ': не удалось запустить ' + $Name + ' (' + $_.Exception.Message + ')')
    }
}

Ensure-Service 'lfsvc' 'Manual' 'Служба геолокации'
Ensure-Service 'WlanSvc' 'Automatic' 'Служба WLAN'

# Службы кэшируют согласие: без перезапуска WlanSvc netsh продолжает
# возвращать «Отказано в доступе» даже после включения тумблера.
if (-not $Check -and $isAdmin) {
    foreach ($svc in @('lfsvc', 'WlanSvc')) {
        try {
            Restart-Service -Name $svc -Force -ErrorAction Stop
            if ($svc -eq 'WlanSvc') {
                Ok 'Служба WLAN перезапущена (согласие перечитано; Wi-Fi переподключится)'
            } else {
                Ok 'Служба геолокации перезапущена (согласие перечитано)'
            }
        } catch {
            Note ('служба ' + $svc + ' не перезапущена: ' + $_.Exception.Message)
        }
    }
    Start-Sleep -Seconds 2
}

$wifiAdapters = @()
try {
    $wifiAdapters = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object {
        $_.InterfaceDescription -match 'Wireless|Wi-Fi|WLAN|802\.11' -or $_.PhysicalMediaType -eq 'Native 802.11'
    })
} catch { }
if ($wifiAdapters.Count -eq 0) {
    Bad 'Wi-Fi адаптер не найден (нужен для сканирования сетей)'
} else {
    foreach ($ad in $wifiAdapters) {
        if ($ad.AdminStatus -eq 'Disabled') {
            if ($Check) {
                Note ('Wi-Fi адаптер «' + $ad.Name + '» выключен')
            } elseif (-not $isAdmin) {
                Note ('Wi-Fi адаптер «' + $ad.Name + '» выключен (нужны права администратора)')
            } else {
                try {
                    Enable-NetAdapter -Name $ad.Name -Confirm:$false -ErrorAction Stop
                    Ok ('Wi-Fi адаптер включён: ' + $ad.Name)
                } catch {
                    Bad ('не удалось включить Wi-Fi адаптер ' + $ad.Name + ': ' + $_.Exception.Message)
                }
            }
        } else {
            Ok ('Wi-Fi адаптер: ' + $ad.Name + ' (' + $ad.InterfaceDescription + ', ' + $ad.Status + ')')
        }
    }
}

# ---------------------------------------------------------------------------
Rule '5. Проверка результата'

$scanCount = -1
try {
    $scanLines = & netsh wlan show networks mode=bssid 2>&1
    $scanCode = $LASTEXITCODE
} catch {
    $scanLines = @()
    $scanCode = 1
}
$scanText = ($scanLines | Out-String)
if ($scanCode -eq 0) {
    $scanCount = 0
    foreach ($line in $scanLines) {
        if ([string]$line -match '^\s*SSID\s+\d+\s*:') { $scanCount++ }
    }
    Ok ('netsh: список Wi-Fi сетей доступен, SSID в эфире: ' + $scanCount)
} else {
    $firstLine = ($scanLines | Where-Object { [string]$_ -match '\S' } | Select-Object -First 2) -join ' '
    if ($isAdmin -or $Check) {
        Bad ('netsh не отдал список сетей: ' + $firstLine)
    } else {
        Note ('netsh без прав администратора не отдал список сетей: ' + $firstLine)
        Note 'запустите этот скрипт без -NoElevate (с UAC) или открывайте opencode от имени администратора'
    }
}

if (-not $Check -and $uvReady) {
    $agentOut = & $uv run wifi-tool --agent --scan-only --json --quiet --scan-timeout 15 2>$null
    $agentCode = $LASTEXITCODE
    $agentText = ($agentOut | Out-String)
    if ($agentText -match '\S') {
        try {
            $agentJson = $agentText | ConvertFrom-Json
            if ($agentJson.ok) {
                Ok ('агент: сетей ' + $agentJson.summary.networks_scanned + ', целей ' + $agentJson.summary.targets)
            } else {
                Bad ('агент не смог просканировать: ' + $agentJson.error)
            }
        } catch {
            Note ('агент вернул не-JSON (код ' + $agentCode + ')')
        }
    } elseif ($agentCode -ne 0) {
        Note ('wifi-tool --agent завершился с кодом ' + $agentCode)
    }
}

# ---------------------------------------------------------------------------
Rule 'Итог'

if ($script:Problems.Count -eq 0) {
    Say '  Всё готово.'
} else {
    Say ('  Есть замечания: ' + $script:Problems.Count)
    foreach ($p in $script:Problems) { Say ('   - ' + $p) }
}

Say ''
Say 'Как запускать:'
Say '  TUI:    uv run wifi-tool'
Say '  Агент:  opencode run --agent wifi-auditor "протестируй все доступные сети и дай SSID и пароли"'
Say '  В TUI OpenCode: /wifi-audit'
Say '  Напрямую: uv run wifi-tool --agent --json'
Say ('Лог установки: ' + $script:LogPath)

if ($script:Problems.Count -gt 0) { exit 1 }
exit 0
