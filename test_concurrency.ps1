$Root = "C:\Users\tanma\Documents\IIIT CTF"
Set-Location $Root
$OpenCode = Join-Path $env:APPDATA "npm\opencode.cmd"
$cats = @("web", "pwn", "crypto", "rev", "forensics", "misc", "osint")
$Model = "goedel/deepseek-v4.1-flash"

$procs = @()
$sw = [Diagnostics.Stopwatch]::StartNew()
foreach ($c in $cats) {
    $out = "$Root\logs\conc-$c.out"
    $err = "$Root\logs\conc-$c.err"
    Remove-Item $out, $err -ErrorAction SilentlyContinue
    $p = Start-Process -FilePath $OpenCode `
        -ArgumentList @("run", "--agent", "ctf-$c", "--model", $Model, "--auto", "--title", "conc-$c",
            "Reply with exactly: PARALLEL_$c and nothing else. Do not run any tools.") `
        -WorkingDirectory $Root -RedirectStandardOutput $out -RedirectStandardError $err `
        -WindowStyle Hidden -PassThru
    $procs += [pscustomobject]@{ cat = $c; proc = $p; out = $out; err = $err }
}

foreach ($x in $procs) {
    if (-not $x.proc.WaitForExit(240000)) { Write-Host "TIMEOUT $($x.cat)" }
}
$sw.Stop()

Write-Host "`n=== all seven, wall clock: $([int]$sw.Elapsed.TotalSeconds)s ===" -ForegroundColor Cyan
$ok = 0
foreach ($x in $procs) {
    $body = (Get-Content $x.out -Raw -ErrorAction SilentlyContinue)
    $hit = $body -match "PARALLEL_$($x.cat)"
    $rate = if ($body -match "rate|429|quota|balance|Insufficient") { " [PROVIDER-ERROR]" } else { "" }
    if ($hit) { $ok++ }
    Write-Host ("  {0,-11} exit={1,-3} expected={2,-5} {3}{4}" -f $x.cat, $x.proc.ExitCode, $hit, $(if($hit){"OK"}else{"MISS"}), $rate)
}
Write-Host "`n$ok/7 succeeded concurrently" -ForegroundColor $(if ($ok -eq 7) { "Green" } else { "Yellow" })
