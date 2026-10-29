$events = Get-WinEvent -FilterHashtable @{LogName='System'; Id=1,42,107,506,507,6005,6006,6008,41} -MaxEvents 60 -ErrorAction SilentlyContinue
foreach ($e in $events) {
    $utc = $e.TimeCreated.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    $msg = ($e.Message -split "`r?`n")[0]
    Write-Output "[$utc] [ID $($e.Id)] [$($e.ProviderName)] $msg"
}
Write-Output ""
Write-Output "=== powercfg /lastwake ==="
powercfg /lastwake
Write-Output ""
Write-Output "=== powercfg /requests ==="
powercfg /requests
