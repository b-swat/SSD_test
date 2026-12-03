<#
disk-health.ps1 — еженедельная проверка всех дисков (Windows).

Что делает:
  1. Находит все диски (SATA, NVMe, USB через мост) и снимает SMART через smartctl.
  2. Сравнивает с прошлой проверкой этого же диска (по серийному номеру) и
     показывает, что изменилось к худшему.
  3. Просматривает журнал «Система» с прошлого запуска на ошибки дисков:
     disk, Ntfs, контроллеры (storahci, stornvme, UASPStor, USBSTOR, storport…).

Запуск (PowerShell от имени администратора):
  powershell -ExecutionPolicy Bypass -File .\disk-health.ps1
  powershell -ExecutionPolicy Bypass -File .\disk-health.ps1 -Long      # плюс длинная самопроверка
  powershell -ExecutionPolicy Bypass -File .\disk-health.ps1 -Days 30   # журнал за 30 дней

Результаты: папка logs\ рядом со скриптом. Формат истории общий с disk-health.py (Linux/macOS).
Код выхода: 0 — норма, 1 — предупреждения, 2 — тревога, 3 — ошибка.
Нужно: smartmontools 7+ (https://www.smartmontools.org), PowerShell 5.1+.
#>
param(
    [int]$Days = 0,
    [switch]$Long,
    [switch]$NoLogs
)

$ErrorActionPreference = 'Continue'
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch {}

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$LogsRoot  = Join-Path $ScriptDir 'logs'
$OsName    = 'Windows'
$HostName  = $env:COMPUTERNAME
$Utf8      = New-Object Text.UTF8Encoding($false)

$CsvCols = @('date','host','os','device','model','serial','protocol','health',
    'temp_c','power_on_h','power_cycles','unsafe_shutdowns','wear_pct','spare_pct',
    'written_gib','read_gib','realloc','pending','uncorrectable','reported_uncorrect',
    'crc_errors','media_errors','error_log','critical_warning','selftest')

$Labels = [ordered]@{
    health='Общая оценка SMART'; temp_c='Температура, °C'; power_on_h='Часы работы'
    power_cycles='Включения'; unsafe_shutdowns='Аварийные отключения питания'; wear_pct='Износ, %'
    spare_pct='Резерв (NVMe), %'; written_gib='Записано, ГиБ'; read_gib='Прочитано, ГиБ'
    realloc='Переназначенные секторы'; pending='Ожидающие секторы'; uncorrectable='Неисправимые секторы'
    reported_uncorrect='Неисправимые ошибки чтения'; crc_errors='Ошибки CRC на линии'
    media_errors='Ошибки носителя (NVMe)'; error_log='Записей в журнале ошибок диска'
    critical_warning='Критическое предупреждение (NVMe)'; selftest='Последняя самопроверка'
}

$CriticalAttr = 'Realloc|Pending|Uncorrect|Program_Fail|Erase_Fail|Runtime_Bad|Used_Rsvd|End-to-End|Reported_Uncorrect'
$NoisyAttrIds = @('1','7','9','12','190','194','195','241','242','245','246')

function W([string]$s, [string]$color) { if ($color) { Write-Host $s -ForegroundColor $color } else { Write-Host $s } }
function SafeName([string]$s) { $r = ($s -replace '[^A-Za-z0-9._-]+','_').Trim('_'); if ($r) { $r } else { 'unknown' } }
function Fmt($v) {
    if ($null -eq $v) { return '' }
    if ($v -is [ValueType] -and -not ($v -is [bool]) -and [math]::Abs([double]$v) -ge 10000) {
        return ('{0:N0}' -f [double]$v).Replace([char]0xA0,' ').Replace(',',' ')
    }
    return [string]$v
}
function Gib($bytes) { if ($null -eq $bytes) { return $null }; [int64][math]::Round([double]$bytes / [math]::Pow(2,30)) }
function IsNum($v) { $null -ne $v -and $v -is [ValueType] -and -not ($v -is [bool]) }

function Find-Smartctl {
    $c = Get-Command smartctl -ErrorAction SilentlyContinue
    if ($c) { return $c.Source }
    foreach ($p in @("$env:ProgramFiles\smartmontools\bin\smartctl.exe", "${env:ProgramFiles(x86)}\smartmontools\bin\smartctl.exe")) {
        if (Test-Path $p) { return $p }
    }
    return $null
}

function SmartJson([string[]]$a) {
    $out = & $script:Smartctl -j @a 2>$null
    $rc = $LASTEXITCODE
    try { $d = ($out -join "`n") | ConvertFrom-Json } catch { $d = $null }
    return @{ rc = $rc; data = $d }
}

function Read-Device([string]$name, [string]$type) {
    $tried = @()
    foreach ($t in @($type, 'sat', 'auto')) {
        if (-not $t -or $tried -contains $t) { continue }
        $tried += $t
        $r = SmartJson @('-x','-d',$t,$name)
        if (-not $r.data -or ($r.rc -band 3)) { continue }
        $proto = $r.data.device.protocol
        $hasSmart = $r.data.ata_smart_attributes -or $r.data.nvme_smart_health_information_log
        if ($proto -eq 'SCSI' -and -not $hasSmart -and $t -ne 'sat') { continue }
        return @{ type = $t; data = $r.data }
    }
    return $null
}

function DevStat($d, [string]$name) {
    foreach ($p in @($d.ata_device_statistics.pages)) {
        foreach ($e in @($p.table)) { if ($e.name -eq $name) { return $e.value } }
    }
    return $null
}

function UnitsToBytes($a) {
    if (-not $a -or $null -eq $a.raw) { return $null }
    if ($a.name -match '32MiB') { return [double]$a.raw * 32MB }
    if ($a.name -match 'GiB|_GB') { return [double]$a.raw * 1GB }
    if ($a.name -match 'LBA') { return [double]$a.raw * 512 }
    return $null
}

function Extract($d) {
    $m = [ordered]@{}; foreach ($k in $CsvCols) { $m[$k] = $null }
    $m.model = @($d.model_name, $d.scsi_model_name, $d.model_family, '?') | Where-Object { $_ } | Select-Object -First 1
    $m.serial = if ($d.serial_number) { $d.serial_number } else { '' }
    $m.protocol = $d.device.protocol
    if ($null -ne $d.smart_status) { $m.health = if ($d.smart_status.passed) { 'PASSED' } else { 'FAILED' } }
    $m.temp_c = $d.temperature.current
    $m.power_on_h = $d.power_on_time.hours
    $m.power_cycles = $d.power_cycle_count
    $attrs = [ordered]@{}
    $spareThresh = $null

    $nv = $d.nvme_smart_health_information_log
    if ($nv) {
        if ($null -ne $nv.temperature) { $m.temp_c = $nv.temperature }
        if ($null -ne $nv.power_on_hours) { $m.power_on_h = $nv.power_on_hours }
        if ($null -ne $nv.power_cycles) { $m.power_cycles = $nv.power_cycles }
        $m.unsafe_shutdowns = $nv.unsafe_shutdowns
        $m.wear_pct = $nv.percentage_used
        $m.spare_pct = $nv.available_spare
        if ($null -ne $nv.data_units_written) { $m.written_gib = Gib ([double]$nv.data_units_written * 512000) }
        if ($null -ne $nv.data_units_read) { $m.read_gib = Gib ([double]$nv.data_units_read * 512000) }
        $m.media_errors = $nv.media_errors
        $m.error_log = $nv.num_err_log_entries
        $m.critical_warning = $nv.critical_warning
        $spareThresh = $nv.available_spare_threshold
        $st = $d.nvme_self_test_log
        if ($st.current_self_test_operation.value) { $m.selftest = "идёт ($($st.current_self_test_completion_percent)%)" }
        elseif ($st.table) { $m.selftest = @($st.table)[0].self_test_result.string }
        else { $m.selftest = 'нет' }
    }
    elseif ($d.ata_smart_attributes) {
        foreach ($a in @($d.ata_smart_attributes.table)) {
            $attrs[[string]$a.id] = [ordered]@{ name = $a.name; value = $a.value; raw = $a.raw.value; when_failed = [string]$a.when_failed }
        }
        foreach ($id in @('174','192','235')) { if ($attrs.Contains($id)) { $m.unsafe_shutdowns = $attrs[$id].raw; break } }
        $m.wear_pct = DevStat $d 'Percentage Used Endurance Indicator'
        if ($null -eq $m.wear_pct) {
            foreach ($id in @('177','233','231','202')) {
                if ($attrs.Contains($id) -and $attrs[$id].name -match 'Wear|Life|Media_Wearout' -and $null -ne $attrs[$id].value) {
                    $m.wear_pct = [math]::Max([int64]0, [int64](100 - $attrs[$id].value)); break
                }
            }
        }
        $w = DevStat $d 'Logical Sectors Written'; $r = DevStat $d 'Logical Sectors Read'
        $m.written_gib = if ($null -ne $w) { Gib ([double]$w * 512) } else { Gib (UnitsToBytes $attrs['241']) }
        $m.read_gib    = if ($null -ne $r) { Gib ([double]$r * 512) } else { Gib (UnitsToBytes $attrs['242']) }
        foreach ($p in @(@('realloc','5'),@('pending','197'),@('uncorrectable','198'),@('reported_uncorrect','187'),@('crc_errors','199'))) {
            if ($attrs.Contains($p[1])) { $m[$p[0]] = $attrs[$p[1]].raw }
        }
        $el = $d.ata_smart_error_log
        $m.error_log = if ($el.extended) { $el.extended.count } elseif ($el.summary) { $el.summary.count } else { $null }
        $stl = $d.ata_smart_self_test_log
        $tab = if ($stl.extended.table) { @($stl.extended.table) } elseif ($stl.standard.table) { @($stl.standard.table) } else { @() }
        $cur = $d.ata_smart_data.self_test.status
        if ($cur.remaining_percent) { $m.selftest = "идёт (осталось $($cur.remaining_percent)%)" }
        elseif ($tab.Count) { $m.selftest = "$($tab[0].type.string): $($tab[0].status.string)" }
        else { $m.selftest = 'нет' }
    }
    return @{ m = $m; attrs = $attrs; spareThresh = $spareThresh }
}

function SelftestFailed([string]$s) {
    if (-not $s) { return $false }
    $s = $s.ToLower()
    foreach ($x in @('without error','нет','идёт','aborted','interrupted')) { if ($s.Contains($x)) { return $false } }
    return $true
}

function Compare-Disk($m, $attrs, $prev, $spareThresh) {
    $alerts = New-Object System.Collections.ArrayList
    $warns  = New-Object System.Collections.ArrayList
    $infos  = New-Object System.Collections.ArrayList
    $pm = if ($prev) { $prev.metrics } else { $null }
    function Grew([string]$k) { $prev -and (IsNum $m[$k]) -and (IsNum $pm.$k) -and $m[$k] -gt $pm.$k }

    # Счётчики «Logical Sectors Written/Read» у некоторых прошивок 32-битные и переполняются
    # (HP S750: 2^32 секторов = 2048 ГиБ). Счётчик не может уменьшаться — добавляем переполнения.
    if ($prev -and $m.protocol -eq 'ATA') {
        foreach ($p in @(@('written_gib','записи'),@('read_gib','чтения'))) {
            $k = $p[0]
            if ((IsNum $m[$k]) -and (IsNum $pm.$k) -and $m[$k] -lt $pm.$k) {
                $n = 0
                while ($m[$k] -lt $pm.$k) { $m[$k] = $m[$k] + 2048; $n++ }
                [void]$infos.Add("Счётчик $($p[1]) в прошивке переполнился (32 бита): добавлено $n × 2048 ГиБ")
            }
        }
    }

    if ($m.health -eq 'FAILED') { [void]$alerts.Add('SMART: общая оценка FAILED — диск сам сообщает о скорой неисправности') }
    foreach ($p in @(@('pending','Ожидающие секторы'),@('uncorrectable','Неисправимые секторы'))) {
        $k = $p[0]
        if (-not $m[$k]) { continue }
        if ($prev -and (IsNum $pm.$k) -and $m[$k] -le $pm.$k) { [void]$infos.Add("$($p[1]): $($m[$k]) — без изменений с прошлой проверки") }
        else {
            $was = if ($prev -and (IsNum $pm.$k)) { " (было $($pm.$k))" } else { '' }
            [void]$alerts.Add("$($p[1]): $($m[$k])$was — есть нечитаемые данные")
        }
    }
    foreach ($p in @(@('realloc','Переназначенные секторы'),@('reported_uncorrect','Неисправимые ошибки чтения'),@('media_errors','Ошибки носителя NVMe'))) {
        if (Grew $p[0]) { [void]$alerts.Add("$($p[1]): $($pm.($p[0])) → $($m[$p[0]])") }
    }
    if ($m.critical_warning) { [void]$alerts.Add("NVMe critical_warning = $($m.critical_warning)") }
    if ($null -ne $m.spare_pct) {
        if ($null -ne $spareThresh -and $m.spare_pct -le $spareThresh) { [void]$alerts.Add("Резерв NVMe $($m.spare_pct)% — на пороге ($spareThresh%)") }
        elseif ($prev -and (IsNum $pm.spare_pct) -and $m.spare_pct -lt $pm.spare_pct) { [void]$warns.Add("Резерв NVMe: $($pm.spare_pct)% → $($m.spare_pct)%") }
    }
    if ($null -ne $m.wear_pct) {
        if ($m.wear_pct -ge 90) { [void]$alerts.Add("Износ $($m.wear_pct)%") }
        elseif ($m.wear_pct -ge 70) { [void]$warns.Add("Износ $($m.wear_pct)%") }
    }
    if (Grew 'error_log') {
        $msg = "Журнал ошибок диска: $($pm.error_log) → $($m.error_log)"
        if ($m.protocol -eq 'NVMe') { [void]$infos.Add($msg) } else { [void]$alerts.Add($msg) }
    }
    if (SelftestFailed $m.selftest) { [void]$alerts.Add("Самопроверка: $($m.selftest)") }
    if (Grew 'crc_errors') { [void]$warns.Add("Ошибки CRC: $($pm.crc_errors) → $($m.crc_errors) (кабель, разъём или USB-мост)") }
    if (Grew 'unsafe_shutdowns') { [void]$warns.Add("Аварийные отключения питания: $($pm.unsafe_shutdowns) → $($m.unsafe_shutdowns) (отваливался или выдернут без извлечения)") }
    if ($prev -and (IsNum $m.power_cycles) -and (IsNum $pm.power_cycles) -and ($m.power_cycles - $pm.power_cycles) -gt 30) {
        [void]$warns.Add("Включения: +$($m.power_cycles - $pm.power_cycles) с прошлой проверки — много (диск отваливается или мост снимает питание)")
    }
    $lim = if ($m.protocol -eq 'NVMe') { 70 } else { 60 }
    if ((IsNum $m.temp_c) -and $m.temp_c -ge $lim) { [void]$warns.Add("Температура $($m.temp_c) °C") }

    foreach ($id in ($attrs.Keys | Sort-Object { [int]$_ })) {
        $a = $attrs[$id]
        if ($a.when_failed) { [void]$alerts.Add("Атрибут $id $($a.name) ниже порога ($($a.when_failed))") }
        if (-not $prev -or -not $prev.attrs) { continue }
        $p = $prev.attrs.PSObject.Properties[$id]
        if (-not $p) { continue }
        $p = $p.Value
        if ($a.name -match $CriticalAttr -and (IsNum $a.raw) -and (IsNum $p.raw) -and $a.raw -gt $p.raw -and @('5','187','197','198') -notcontains $id) {
            [void]$alerts.Add("Атрибут $id $($a.name): $($p.raw) → $($a.raw)")
        }
        if ($NoisyAttrIds -notcontains $id -and (IsNum $a.value) -and (IsNum $p.value) -and $a.value -lt $p.value) {
            [void]$infos.Add("Атрибут $id $($a.name): нормализованное значение $($p.value) → $($a.value)")
        }
    }
    return @{ alerts = $alerts; warns = $warns; infos = $infos }
}

function Show-Disk($m, $prev, $res) {
    W ("■ $($m.model)  S/N $($m.serial)  ") 'White'
    W ("  $($m.device), $($m.protocol)") 'DarkGray'
    $pm = if ($prev) { $prev.metrics } else { $null }
    if ($prev) { W "  прошлая проверка: $($prev.date) ($($prev.host))" 'DarkGray' }
    else { W '  первая проверка этого диска — сравнивать пока не с чем' 'DarkGray' }
    foreach ($k in $Labels.Keys) {
        $now = $m[$k]; $old = if ($pm) { $pm.$k } else { $null }
        if ($null -eq $now -and $null -eq $old) { continue }
        if ($k -eq 'selftest') {
            $extra = if ($prev -and $old -ne $now) { "  (было: $old)" } else { '' }
            W ('  {0,-34} {1}{2}' -f $Labels[$k], $now, $extra)
            continue
        }
        $delta = ''
        if ((IsNum $now) -and (IsNum $old) -and $now -ne $old) { $delta = '{0:+#;-#}' -f ($now - $old) }
        $oldS = if ($prev) { Fmt $old } else { '' }
        W ('  {0,-34} {1,14} {2,14} {3,8}' -f $Labels[$k], $oldS, (Fmt $now), $delta)
    }
    foreach ($x in $res.alerts) { W "  ✖ $x" 'Red' }
    foreach ($x in $res.warns)  { W "  ▲ $x" 'Yellow' }
    foreach ($x in $res.infos)  { W "  · $x" 'DarkGray' }
    if (-not $res.alerts.Count -and -not $res.warns.Count) { W '  ✔ без изменений к худшему' 'Green' }
    W ''
}

function Save-Disk($m, $attrs, $data, [string]$stamp, [string]$nowStr) {
    $folder = Join-Path (Join-Path $LogsRoot 'disks') (SafeName "$($m.model)_$($m.serial)")
    New-Item -ItemType Directory -Force -Path $folder | Out-Null
    [IO.File]::WriteAllText((Join-Path $folder "${stamp}_$HostName.json"), ($data | ConvertTo-Json -Depth 20), $Utf8)
    $hist = Join-Path $folder 'history.csv'
    if (-not (Test-Path $hist)) { [IO.File]::WriteAllText($hist, ($CsvCols -join ',') + "`n", $Utf8) }
    $vals = foreach ($k in $CsvCols) { if ($null -eq $m[$k]) { '' } else { ([string]$m[$k]).Replace(',',';') } }
    [IO.File]::AppendAllText($hist, ($vals -join ',') + "`n", $Utf8)
    $last = [ordered]@{ date = $nowStr; host = $HostName; os = $OsName; device = $m.device; metrics = $m; attrs = $attrs }
    [IO.File]::WriteAllText((Join-Path $folder 'last.json'), ($last | ConvertTo-Json -Depth 6), $Utf8)
}

function Load-Prev($m) {
    $p = Join-Path (Join-Path (Join-Path $LogsRoot 'disks') (SafeName "$($m.model)_$($m.serial)")) 'last.json'
    if (-not (Test-Path $p)) { return $null }
    try { return [IO.File]::ReadAllText($p, $Utf8) | ConvertFrom-Json } catch { return $null }
}

# ---------- журнал Windows ----------
# Провайдер → (категория, тревога ли). ID: disk 7 — плохой блок, 11 — ошибка контроллера, 51 — ошибка при подкачке,
# 153 — повтор операции, 154 — аппаратная ошибка, 157 — диск внезапно отключён; контроллеры 129 — сброс, 9 — таймаут.
$StorageProviders = @('disk','Ntfs','Microsoft-Windows-Ntfs','storahci','stornvme','nvme','iaStorA','iaStorAC','iaStorAVC',
    'iaStorV','iaStorVD','UASPStor','USBSTOR','storport','Microsoft-Windows-StorPort','volmgr','partmgr',
    'Microsoft-Windows-Disk','amdsata','amd_sata','secnvme','stexstor')

function Get-Category($e) {
    $p = $e.ProviderName; $id = $e.Id
    if ($p -match 'Ntfs') { return @('Файловая система (NTFS)', $true) }
    if ($p -in @('disk','Microsoft-Windows-Disk')) {
        if (@(7,11,51,154) -contains $id) { return @('Ошибка ввода-вывода / диска', $true) }
        return @('Диск: повтор / отключение', $false)
    }
    if ($p -in @('UASPStor','USBSTOR')) { return @('USB-накопитель: сброс / таймаут', $false) }
    if ($p -match 'nvme') { return @('NVMe: сброс / таймаут / ошибка', $false) }
    return @('Контроллер: сброс / таймаут', $false)
}

# ---------- main ----------
$now = Get-Date
$nowStr = $now.ToString('yyyy-MM-dd HH:mm')
$stamp = $now.ToString('yyyyMMdd_HHmm')
New-Item -ItemType Directory -Force -Path (Join-Path $LogsRoot 'system') | Out-Null
$StateFile = Join-Path (Join-Path $LogsRoot 'system') ("last_run_" + (SafeName $HostName) + ".txt")

W "Проверка дисков — $nowStr, $HostName ($OsName)" 'White'
W ''

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$worst = 0
$summary = New-Object System.Collections.ArrayList

$script:Smartctl = Find-Smartctl
if (-not $script:Smartctl) {
    W 'smartctl не найден. Установите smartmontools: https://www.smartmontools.org/wiki/Download' 'Red'
    $worst = 3
} elseif (-not $isAdmin) {
    W 'Без прав администратора SMART не читается — проверяется только журнал. Запустите PowerShell от имени администратора.' 'Yellow'
    W ''
    $worst = 1
} else {
    $seen = @{}; $found = @{}
    $scan = SmartJson @('--scan-open')
    foreach ($dev in @($scan.data.devices)) {
        if (-not $dev.name) { continue }
        $t = if ($dev.type) { $dev.type } else { 'auto' }
        $rd = Read-Device $dev.name $t
        if (-not $rd) { continue }
        $x = Extract $rd.data
        $m = $x.m
        $ident = if ($m.serial) { $m.serial } else { $dev.name }
        if ($seen.ContainsKey($ident)) { continue }
        $seen[$ident] = $true
        $found[(SafeName "$($m.model)_$($m.serial)")] = $true
        $m.date = $nowStr; $m.host = $HostName; $m.os = $OsName; $m.device = "$($dev.name) ($($rd.type))"
        $noSmart = -not ($rd.data.ata_smart_attributes -or $rd.data.nvme_smart_health_information_log)
        $prev = Load-Prev $m
        $res = Compare-Disk $m $x.attrs $prev $x.spareThresh
        if ($noSmart) { [void]$res.warns.Add('SMART недоступен через этот контроллер/мост') }
        Show-Disk $m $prev $res
        Save-Disk $m $x.attrs $rd.data $stamp $nowStr
        $lvl = if ($res.alerts.Count) { 2 } elseif ($res.warns.Count) { 1 } else { 0 }
        if ($lvl -gt $worst) { $worst = $lvl }
        [void]$summary.Add(@($lvl, "$($m.model) ($($m.serial))", $dev.name))
        if ($Long -and -not $noSmart) {
            $o = & $script:Smartctl -t long -d $rd.type $dev.name 2>&1 | Out-String
            $mt = [regex]::Match($o, 'Please wait \d+ minutes|complete after .*')
            W "  длинная самопроверка $($dev.name): $(if ($mt.Success) { $mt.Value } else { 'см. вывод smartctl' })" 'DarkGray'
        }
    }
    if (-not $summary.Count) { W 'Ни одного диска с SMART не найдено.' 'Yellow'; W '' }
    $missing = @()
    foreach ($lj in (Get-ChildItem -Path (Join-Path $LogsRoot 'disks') -Filter last.json -Recurse -ErrorAction SilentlyContinue)) {
        $folder = $lj.Directory.Name
        if ($found.ContainsKey($folder)) { continue }
        try { $p = [IO.File]::ReadAllText($lj.FullName, $Utf8) | ConvertFrom-Json } catch { continue }
        if ($p.host -eq $HostName) { $missing += "$folder — последняя проверка $($p.date)" }
    }
    if ($missing.Count) { W 'Раньше проверялись здесь, сейчас не найдены:' 'DarkGray'; foreach ($x in $missing) { W "  $x" 'DarkGray' }; W '' }
}

if (-not $NoLogs) {
    if ($Days -gt 0) { $since = $now.AddDays(-$Days) }
    else {
        $since = $now.AddDays(-7)
        if (Test-Path $StateFile) {
            try { $since = [datetime]::ParseExact((Get-Content $StateFile -Raw).Trim(), 'yyyy-MM-dd HH:mm:ss', $null) } catch {}
        }
    }
    W "Системный журнал с $($since.ToString('yyyy-MM-dd HH:mm'))" 'White'
    $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Level = 1,2,3; StartTime = $since } -ErrorAction SilentlyContinue |
        Where-Object { $StorageProviders -contains $_.ProviderName })
    if ($events.Count) {
        $path = Join-Path (Join-Path $LogsRoot 'system') ("${stamp}_" + (SafeName $HostName) + ".log")
        $lines = foreach ($e in ($events | Sort-Object TimeCreated)) {
            $msg = if ($e.Message) { ($e.Message -split "`r?`n")[0] } else { '' }
            "{0:yyyy-MM-dd HH:mm:ss}  {1}  id={2}  {3}  {4}" -f $e.TimeCreated, $e.LevelDisplayName, $e.Id, $e.ProviderName, $msg
        }
        [IO.File]::WriteAllText($path, ($lines -join "`n") + "`n", $Utf8)
        $groups = @{}
        foreach ($e in $events) {
            $key = "$($e.ProviderName)|$($e.Id)"
            if (-not $groups.ContainsKey($key)) {
                $cat = Get-Category $e
                $msg = if ($e.Message) { ($e.Message -split "`r?`n")[0] } else { '' }
                $groups[$key] = @{ cat = $cat[0]; alert = $cat[1]; count = 0; first = $e.TimeCreated; last = $e.TimeCreated; sample = "$($e.ProviderName) id=$($e.Id): $msg" }
            }
            $g = $groups[$key]; $g.count++
            if ($e.TimeCreated -lt $g.first) { $g.first = $e.TimeCreated }
            if ($e.TimeCreated -gt $g.last) { $g.last = $e.TimeCreated }
        }
        foreach ($cg in ($groups.Values | Group-Object { $_.cat })) {
            $total = ($cg.Group | Measure-Object -Property count -Sum).Sum
            $isAlert = @($cg.Group | Where-Object { $_.alert }).Count -gt 0
            W "  $($cg.Name): $total" $(if ($isAlert) { 'Red' } else { 'Yellow' })
            foreach ($g in ($cg.Group | Sort-Object { -$_.count } | Select-Object -First 6)) {
                $s = $g.sample; if ($s.Length -gt 150) { $s = $s.Substring(0,150) }
                W ('    {0,4}×  {1:MM-dd HH:mm} … {2:MM-dd HH:mm}  {3}' -f $g.count, $g.first, $g.last, $s)
            }
            $lvl = if ($isAlert) { 2 } else { 1 }
            if ($lvl -gt $worst) { $worst = $lvl }
        }
        W "  все найденные события: $path" 'DarkGray'
    } else {
        W '  ✔ ошибок дисков в журнале нет' 'Green'
    }
    [IO.File]::WriteAllText($StateFile, $now.ToString('yyyy-MM-dd HH:mm:ss'), $Utf8)
    W ''
}

if ($summary.Count) {
    W 'Итог' 'White'
    foreach ($s in $summary) {
        switch ($s[0]) { 2 { $t='✖ тревога     '; $c='Red' } 1 { $t='▲ внимание    '; $c='Yellow' } default { $t='✔ норма       '; $c='Green' } }
        Write-Host "  $t" -ForegroundColor $c -NoNewline; Write-Host " $($s[1])  " -NoNewline; Write-Host $s[2] -ForegroundColor DarkGray
    }
    W ''
}
W "История и отчёты: $LogsRoot" 'DarkGray'
exit $worst
