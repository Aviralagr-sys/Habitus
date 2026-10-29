<#
ChronosOps sensor helper. Runs as SYSTEM from a scheduled task (install.ps1 sets it up) because Windows only
lets administrators read the CPU temperature. On HP OMEN / Victus laptops it asks the HP BIOS
WMI interface (the same one OMEN Gaming Hub uses) with a READ-ONLY query: GetTemperature (0x23).
It never sends a "set" command, so it cannot change fan curves, power limits or anything else. Elsewhere it falls back to the ACPI thermal zones.

Every few seconds it writes %ProgramData%\ChronosOps\sensors.json, a folder only administrators can write
to, so a normal program can't fake the readings. The telemetry agent (not elevated) reads that file.
  -Once   take one reading, print it, and exit (used by install.ps1 as a self-test)
#>
param([switch]$Once, [int]$EverySeconds = 10)
$ErrorActionPreference = 'Stop'
$dir = Join-Path $env:ProgramData 'ChronosOps'
$out = Join-Path $dir 'sensors.json'

$HP_SIGN = [byte[]](0x53, 0x45, 0x43, 0x55)   # "SECU"
$HP_CMD = [uint32]0x20008                       # default BIOS command group
$READ_ONLY = @{ GetTemperature = 0x23 }

function Invoke-HpRead([string]$what, [byte[]]$data) {
    if (-not $READ_ONLY.ContainsKey($what)) { throw "refusing non-read command $what" }
    $in = New-CimInstance -Namespace root/wmi -ClassName hpqBDataIn -ClientOnly -Property @{
        Sign = $HP_SIGN; Command = $HP_CMD; CommandType = [uint32]$READ_ONLY[$what]; Size = [uint32]$data.Length; hpqBData = $data }
    $bios = Get-CimInstance -Namespace root/wmi -ClassName hpqBIntM | Select-Object -First 1
    $r = Invoke-CimMethod -InputObject $bios -MethodName hpqBIOSInt128 -Arguments @{ InData = [CimInstance]$in }
    if ($r.OutData.rwReturnCode -ne 0) { throw "BIOS returned $($r.OutData.rwReturnCode) for $what" }
    return [byte[]]$r.OutData.Data
}

function Read-Hp {
    $t = (Invoke-HpRead 'GetTemperature' ([byte[]](1, 0, 0, 0)))[0]
    return @{ cpu_temp_c = $(if ($t -gt 0 -and $t -lt 125) { [int]$t } else { $null }); source = 'hp_bios' }
}

function Read-Acpi {
    $z = Get-CimInstance -Namespace root/wmi -ClassName MSAcpi_ThermalZoneTemperature
    $c = @($z | ForEach-Object { [math]::Round($_.CurrentTemperature / 10 - 273.15, 1) } | Where-Object { $_ -gt 20 -and $_ -lt 125 })
    return @{ cpu_temp_c = $(if ($c.Count) { ($c | Measure-Object -Maximum).Maximum } else { $null }); source = 'acpi' }
}

function Read-Once {
    $err = @()
    foreach ($reader in 'Read-Hp', 'Read-Acpi') {
        try { $r = & $reader; if ($null -ne $r.cpu_temp_c) { return $r } } catch { $err += "$($reader): $($_.Exception.Message)" }
    }
    return @{ cpu_temp_c = $null; source = 'none'; error = ($err -join '; ') }
}

if ($Once) { Read-Once | ConvertTo-Json -Compress; return }

while ($true) {
    try {
        $r = Read-Once
        $r.t = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
        $tmp = "$out.tmp"
        ($r | ConvertTo-Json -Compress) | Set-Content -Path $tmp -Encoding ASCII
        Move-Item -Path $tmp -Destination $out -Force   # atomic swap, so the agent never reads half a file
    } catch {}
    Start-Sleep -Seconds $EverySeconds
}
