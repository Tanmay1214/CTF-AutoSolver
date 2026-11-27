param([switch]$Follow)

$Root = "C:\Users\tanma\Documents\IIIT CTF"
Set-Location $Root

Write-Host "=== FLAGS ===" -ForegroundColor Cyan
if (Test-Path ".ctf\flags.md") { Get-Content ".ctf\flags.md" -Encoding UTF8 } else { "(none yet)" }

Write-Host "`n=== ATTEMPTS ===" -ForegroundColor Cyan
if (Test-Path ".ctf\attempts.json") { Get-Content ".ctf\attempts.json" -Raw -Encoding UTF8 } else { "(none)" }

Write-Host "`n=== AGENT PROCESSES ===" -ForegroundColor Cyan
if (Test-Path ".ctf\pids.json") {
    $pids = Get-Content ".ctf\pids.json" -Raw -Encoding UTF8 | ConvertFrom-Json
    foreach ($p in $pids) {
        $alive = $null -ne (Get-Process -Id $p.pid -ErrorAction SilentlyContinue)
        $state = if ($alive) { "RUNNING" } else { "exited " }
        $tag = if ($p.model -like "goedel2*") { "[key2]" } else { "[key1]" }
        Write-Host ("  {0,-12} pid {1,-7} {2} {3}" -f $p.agent, $p.pid, $state, $tag)
    }
} else { "(no launch recorded)" }

Write-Host "`n=== PORTAL ===" -ForegroundColor Cyan
python ctf.py status

if ($Follow) {
    Write-Host "`n=== LIVE (all agents) ===" -ForegroundColor Cyan
    Get-Content logs\ctf-*.out -Wait -Tail 5 -Encoding UTF8
}
