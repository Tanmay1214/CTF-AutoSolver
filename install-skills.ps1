param(
    [string]$Dest = (Join-Path $HOME ".agents\skills")
)

$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$src = Join-Path $here "skills"
if (-not (Test-Path $src)) { throw "skills/ not found next to this script" }

New-Item -ItemType Directory -Force -Path $Dest | Out-Null

Get-ChildItem $src -Directory | ForEach-Object {
    $target = Join-Path $Dest $_.Name
    if (Test-Path $target) { Remove-Item -Recurse -Force $target }
    Copy-Item -Recurse -Force $_.FullName $target
    Write-Host ("installed {0,-20} -> {1}" -f $_.Name, $target)
}

Write-Host ""
Write-Host ("{0} skills installed into {1}" -f (Get-ChildItem $src -Directory).Count, $Dest)
Write-Host "Agents will pick them up on their next run."
