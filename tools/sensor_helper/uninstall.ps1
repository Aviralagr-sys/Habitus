# Removes the ChronosOps sensor helper: the scheduled task, its script and its data folder. Needs administrator rights.
$ErrorActionPreference = 'Continue'
$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Start-Process powershell.exe -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -NoExit -File `"$PSCommandPath`""
    return
}
Stop-ScheduledTask -TaskName 'ChronosOps Sensor Helper' -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName 'ChronosOps Sensor Helper' -Confirm:$false -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force (Join-Path $env:ProgramFiles 'ChronosOps') -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force (Join-Path $env:ProgramData 'ChronosOps') -ErrorAction SilentlyContinue
Write-Host "Removed. CPU temperature will show as 'not reported' again."
