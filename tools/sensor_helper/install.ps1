<#
One-time setup for the ChronosOps sensor helper (CPU temperature). Needs administrator rights:
right-click > Run with PowerShell, or run it from a terminal and accept the Windows prompt.

What it does:
  1. Copies sensor_helper.ps1 to "%ProgramFiles%\ChronosOps" (only administrators can change files there, so
     nothing running as you can swap in other code that would then run as SYSTEM).
  2. Creates "%ProgramData%\ChronosOps" readable by everyone, writable only by administrators and SYSTEM.
  3. Registers the scheduled task "ChronosOps Sensor Helper" (runs as SYSTEM at startup, restarts if it stops)
     and starts it now, then prints one reading as a self-test.
Undo with uninstall.ps1.
#>
$ErrorActionPreference = 'Stop'
$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "Asking Windows for administrator rights..."
    Start-Process powershell.exe -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -NoExit -File `"$PSCommandPath`""
    return
}
$progDir = Join-Path $env:ProgramFiles 'ChronosOps'
$dataDir = Join-Path $env:ProgramData 'ChronosOps'
$script = Join-Path $progDir 'sensor_helper.ps1'
New-Item -ItemType Directory -Force -Path $progDir, $dataDir | Out-Null
Copy-Item -Force (Join-Path $PSScriptRoot 'sensor_helper.ps1') $script

# Data folder: Administrators and SYSTEM full control, Users read only, no inherited "users may create files" rule.
$acl = New-Object Security.AccessControl.DirectorySecurity
$acl.SetAccessRuleProtection($true, $false)
foreach ($sid in 'S-1-5-32-544', 'S-1-5-18') {   # Administrators, SYSTEM
    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier $sid), 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
}
$acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-545'), 'ReadAndExecute', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
Set-Acl -Path $dataDir -AclObject $acl

Write-Host "Self-test (one reading):"
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $script -Once

$name = 'ChronosOps Sensor Helper'
$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$script`""
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName $name -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName $name
Start-Sleep -Seconds 12
$f = Join-Path $dataDir 'sensors.json'
if (Test-Path $f) { Write-Host "Running. Latest reading: $(Get-Content $f -Raw)" } else { Write-Host "The task started but has not written $f yet; check Task Scheduler > '$name'." }
Write-Host "Done. You can close this window."
