# scripts/start_lab.ps1 — Windows PowerShell launcher for Sentinel-X Live Lab

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ProjectRoot = Split-Path -Parent $ScriptDir
Set-Location $ProjectRoot

Write-Host "Launching Sentinel-X Live Lab via Python launcher..." -ForegroundColor Cyan
python "$ScriptDir\start_lab.py"
