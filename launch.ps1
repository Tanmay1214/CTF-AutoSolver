param(
    [string[]]$Categories = @("web", "pwn", "crypto", "rev", "forensics", "misc", "osint"),
    [string]$Model = "goedel/deepseek-v4.1-flash",
    # Two accounts = two quota pools = ~8 lanes instead of 4, and two daily token budgets.
    # Agents are idle while tools run, so a few more agents than lanes keeps the pipe full.
    [int]$MaxConcurrent = 10,
    # Second key (friend's account). Key is read from .ctf\goedel2.key, never from the shell.
    [string]$SecondaryModel = "goedel2/deepseek-v4.1-flash",
    # Categories routed to the second key. Comma form only (powershell -File binds a space list wrongly).
    [string[]]$SecondaryCategories = @("web,crypto,misc"),
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
$Root = "C:\Users\tanma\Documents\IIIT CTF"
Set-Location $Root

$OpenCode = Join-Path $env:APPDATA "npm\opencode.cmd"
if (-not (Test-Path $OpenCode)) { throw "opencode.cmd not found at $OpenCode" }
if (-not (Test-Path "$Root\.ctf\session.txt")) {
    throw "missing $Root\.ctf\session.txt - put the CTFd session cookie value in it"
}

New-Item -ItemType Directory -Force -Path "$Root\logs" | Out-Null
New-Item -ItemType Directory -Force -Path "$Root\.ctf"  | Out-Null

# ---- second key -------------------------------------------------------------
# OpenCode's `env` credential field only sees variables present when the server
# process starts. `opencode run` normally talks to the long-lived background
# server, which predates this variable -- so every agent is launched with
# --standalone, and the key is injected into THIS process before spawning.
$Key2File = "$Root\.ctf\goedel2.key"
if (Test-Path $Key2File) {
    $k2 = (Get-Content $Key2File -Raw).Trim()
    if ($k2) {
        $env:GOEDEL_API_KEY_2 = $k2
        Write-Host ("[key2] loaded from .ctf\goedel2.key ({0} chars, ...{1})" -f $k2.Length, $k2.Substring($k2.Length - 4)) -ForegroundColor DarkGray
    }
} else {
    Write-Host "[key2] WARNING: .ctf\goedel2.key not found - every agent will use the primary key." -ForegroundColor Yellow
    $SecondaryCategories = @()
}

Write-Host "[preflight] checking portal..." -ForegroundColor Cyan
python ctf.py status
if ($LASTEXITCODE -ne 0) { throw "ctf.py status failed - fix the session cookie before launching" }

function Get-ModelFor([string]$c) {
    # Accept both "-SecondaryCategories web crypto misc" and "web,crypto,misc".
    # powershell -File binds a comma list as ONE string, so split defensively.
    foreach ($entry in $SecondaryCategories) {
        foreach ($x in ($entry -split ',')) {
            if ($x.Trim() -eq $c) { return $SecondaryModel }
        }
    }
    return $Model
}

function New-AgentPrompt([string]$c) {
    return "Start your autonomous loop now. You are the $c specialist, agent id ctf-$c. " +
           "Step 1: run exactly: python ctf.py list --category $c . " +
           "Then follow the loop in your system prompt: claim, show, pull, solve, submit, next. " +
           "Only category $c. Only submit a flag you can justify (6-attempt cap enforced by the toolkit). " +
           "All portal access goes through python ctf.py, never curl. Heavy tooling runs in the Kali VM via ssh kali. " +
           "Stop when the list is empty and print: CATEGORY $c CLEAR"
}

if ($DryRun) {
    $i = 0
    foreach ($c in $Categories) {
        $lane = ($i % $MaxConcurrent) + 1
        $m = Get-ModelFor $c
        $tag = if ($m -eq $SecondaryModel) { "(2nd key)" } else { "" }
        Write-Host ("[dry-run] lane {0}  ctf-{1,-10} {2} {3}" -f $lane, $c, $m, $tag)
        $i++
    }
    Write-Host "`n$($Categories.Count) categories, $MaxConcurrent concurrent lanes"
    $n2 = @($Categories | Where-Object { (Get-ModelFor $_) -eq $SecondaryModel }).Count
    Write-Host ("key split: {0} on primary (goedel), {1} on friend's key (goedel2)" -f ($Categories.Count - $n2), $n2)
    return
}

# ---- worker pool: never exceed $MaxConcurrent live agents -------------------
$queue   = [System.Collections.Generic.Queue[string]]::new()
foreach ($c in $Categories) { $queue.Enqueue($c) }

$running = @()
$done    = @()
$launched = @()
$start   = Get-Date

function Start-One([string]$c) {
    $agent = "ctf-$c"
    $out = "$Root\logs\$agent.out"
    $err = "$Root\logs\$agent.err"
    Remove-Item $out, $err -ErrorAction SilentlyContinue

    # Start-Process joins an argument array with spaces WITHOUT quoting, so any "--flag"
    # inside the prompt would be parsed as a real CLI flag. Build one quoted string instead.
    # --standalone: private server per agent, so it inherits GOEDEL_API_KEY_2 from this process.
    $prompt = New-AgentPrompt $c
    $promptEsc = $prompt.Replace('"', '\"')
    $argStr = 'run --standalone --agent {0} --model "{1}" --auto --title "CTF-{2}" "{3}"' -f $agent, (Get-ModelFor $c), $c, $promptEsc

    $p = Start-Process -FilePath $OpenCode -ArgumentList $argStr `
        -WorkingDirectory $Root `
        -RedirectStandardOutput $out -RedirectStandardError $err `
        -WindowStyle Hidden -PassThru
    Write-Host ("[{0}] started {1,-12} pid {2}" -f (Get-Date -Format "HH:mm:ss"), $agent, $p.Id) -ForegroundColor Green

    # Record pids as they start, so stop.ps1 works during a run and not just after it.
    $script:launched += [pscustomobject]@{ category = $c; agent = $agent; pid = $p.Id; model = (Get-ModelFor $c) }
    $script:launched | ConvertTo-Json | Set-Content "$Root\.ctf\pids.json"

    return [pscustomobject]@{ category = $c; agent = $agent; pid = $p.Id; model = (Get-ModelFor $c); proc = $p; out = $out; started = Get-Date }
}

while ($queue.Count -gt 0 -or $running.Count -gt 0) {
    while ($running.Count -lt $MaxConcurrent -and $queue.Count -gt 0) {
        $running += Start-One $queue.Dequeue()
    }

    Start-Sleep -Seconds 3
    $still = @()
    foreach ($r in $running) {
        if ($r.proc.HasExited) {
            $secs = [int]((Get-Date) - $r.started).TotalSeconds
            $r.proc.Refresh()
            $code = $r.proc.ExitCode
            $tail = (Get-Content $r.out -Tail 1 -Encoding UTF8 -ErrorAction SilentlyContinue)
            Write-Host ("[{0}] finished {1,-12} in {2,4}s  exit={3}  {4}" -f `
                (Get-Date -Format "HH:mm:ss"), $r.agent, $secs, $code, $tail) -ForegroundColor Cyan
            $done += $r
        } else { $still += $r }
    }
    $running = $still
}

$total = [int]((Get-Date) - $start).TotalSeconds
Write-Host "`nAll agents finished in ${total}s (max $MaxConcurrent concurrent)." -ForegroundColor Cyan

$pids = $done | Select-Object category, agent, pid, model, @{n = "seconds"; e = { [int]((Get-Date) - $_.started).TotalSeconds } }
$pids | ConvertTo-Json | Set-Content "$Root\.ctf\pids.json"

Write-Host "`n=== flags recovered this run ==="
if (Test-Path "$Root\.ctf\flags.md") { Get-Content "$Root\.ctf\flags.md" -Tail 10 -Encoding UTF8 }
python ctf.py status
