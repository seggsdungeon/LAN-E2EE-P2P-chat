# Update LAN-Whisper from git and start the TUI (Windows PowerShell 5.1+ / PowerShell 7).
# Usage:  .\run.ps1 [name] [tui.py options]     (name defaults to this computer's host name)
# If scripts are blocked:  powershell -ExecutionPolicy Bypass -File .\run.ps1 Alice
# Other branch:            $env:BRANCH = "main"; .\run.ps1 Alice
param(
    [string]$Name = $(if ($env:COMPUTERNAME) { $env:COMPUTERNAME } else { "chat" }),
    [Parameter(ValueFromRemainingArguments = $true)] [string[]]$Rest
)
$ErrorActionPreference = "Stop"

$Branch = if ($env:BRANCH) { $env:BRANCH } else { "claude/charming-dijkstra-rdjii2" }
Set-Location $PSScriptRoot

# Run a native command and stop on a non-zero exit code.
function Run {
    & $args[0] $args[1..($args.Count - 1)]
    if ($LASTEXITCODE -ne 0) { throw "'$($args -join ' ')' failed (exit code $LASTEXITCODE)" }
}

$py = (Get-Command python -ErrorAction SilentlyContinue), (Get-Command py -ErrorAction SilentlyContinue) |
      Where-Object { $_ } | Select-Object -First 1
if (-not $py) { throw "Python not found in PATH" }
if (-not (Get-Command git -ErrorAction SilentlyContinue)) { throw "git not found in PATH" }

Write-Host "== Updating ($Branch) =="
Run git fetch origin $Branch
Run git checkout $Branch
Run git pull --ff-only origin $Branch

Write-Host "== Checking dependencies =="
Run $py.Source -m pip install -q --disable-pip-version-check textual pynacl

Write-Host "== Starting as $Name =="
& $py.Source tui.py $Name @Rest
exit $LASTEXITCODE
