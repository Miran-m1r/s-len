# S-len one-line installer for Windows PowerShell.
# Usage:
#   irm https://raw.githubusercontent.com/Miran-m1r/s-len/main/scripts/install.ps1 | iex
#   Pass -PyPI once s-len is published on PyPI.
param(
    [switch]$PyPI
)

$ErrorActionPreference = "Stop"
$Source = if ($PyPI) { "slen-mcp" } else { "git+https://github.com/Miran-m1r/s-len.git" }

Write-Host "==> Installing S-len (source: $Source)" -ForegroundColor Cyan

if (-not (Get-Command uv -ErrorAction SilentlyContinue)) {
    Write-Host "==> Installing uv (manages Python 3.12+ automatically)..." -ForegroundColor Cyan
    irm https://astral.sh/uv/install.ps1 | iex
    $env:Path = "$env:USERPROFILE\.local\bin;$env:USERPROFILE\.cargo\bin;$env:Path"
}

uv tool install --force --python ">=3.12" $Source

Write-Host ""
Write-Host "S-len installed! Next steps:" -ForegroundColor Green
Write-Host "  1. cd C:\path\to\your-project; s-len setup"
Write-Host "  2. s-len doctor"
Write-Host "  3. s-len ui   # optional local savings dashboard"
