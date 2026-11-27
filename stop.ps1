param([switch]$Force)

$Root = "C:\Users\tanma\Documents\IIIT CTF"
Set-Location $Root
if (-not (Test-Path ".ctf\pids.json")) { Write-Host "no pids recorded"; return }

$pids = Get-Content ".ctf\pids.json" -Raw | ConvertFrom-Json
foreach ($p in $pids) {
    $proc = Get-Process -Id $p.pid -ErrorAction SilentlyContinue
    if ($proc) {
        Stop-Process -Id $p.pid -Force:$Force -ErrorAction SilentlyContinue
        Write-Host ("stopped {0} (pid {1})" -f $p.agent, $p.pid)
    } else {
        Write-Host ("already exited {0}" -f $p.agent)
    }
}
Remove-Item ".ctf\pids.json" -ErrorAction SilentlyContinue
