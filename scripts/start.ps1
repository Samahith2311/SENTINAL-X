# SENTINEL-X Startup Script (PowerShell)
# Detects LAN IP, exports REDLAB_ALLOWED_ORIGINS, starts backend and REDLAB servers

param (
    [switch]$Dev
)

$ErrorActionPreference = "Stop"
$root = Resolve-Path (Join-Path $PSScriptRoot "..")
Set-Location $root

# 0. Check MongoDB Service
$mongoConn = Test-NetConnection -ComputerName 127.0.0.1 -Port 27017 -WarningAction SilentlyContinue
if (-not $mongoConn.TcpTestSucceeded) {
    Write-Host "[*] MongoDB port 27017 not responding. Attempting to start MongoDB service..." -ForegroundColor Yellow
    Start-Service MongoDB -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
    $mongoConn = Test-NetConnection -ComputerName 127.0.0.1 -Port 27017 -WarningAction SilentlyContinue
    if (-not $mongoConn.TcpTestSucceeded) {
        Write-Host "[!] Error: MongoDB is not running on 127.0.0.1:27017. SENTINEL-X requires MongoDB to start." -ForegroundColor Red
        Write-Host "Please start your MongoDB service or container, then re-run this script." -ForegroundColor Yellow
        exit 1
    } else {
        Write-Host "[+] MongoDB service started successfully." -ForegroundColor Green
    }
} else {
    Write-Host "[+] Local MongoDB active on port 27017" -ForegroundColor Green
}

# 1. Clear any dangling listeners on ports 8000 and 9000 (only this project's processes)
foreach ($port in @(8000, 9000)) {
    $existing = Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue
    if ($existing) {
        foreach ($p in $existing) {
            $pidToTest = $p.OwningProcess
            if ($pidToTest -gt 0 -and (Get-Process -Id $pidToTest -ErrorAction SilentlyContinue)) {
                $cimProc = Get-CimInstance Win32_Process -Filter "ProcessId = $pidToTest" -ErrorAction SilentlyContinue
                $cmdLine = if ($cimProc -and $cimProc.CommandLine) { $cimProc.CommandLine } else { "" }
                $procName = if ($cimProc) { $cimProc.Name } else { "PID $pidToTest" }

                $isSentinelProc = $cmdLine -match "uvicorn" -or $cmdLine -match "redlab_server" -or $cmdLine -match "vite" -or $cmdLine -match "_Sentinel-X_"
                if ($isSentinelProc) {
                    Write-Host "[*] Stopping previous SENTINEL-X process ($procName, PID $pidToTest) on port $port..." -ForegroundColor Yellow
                    Stop-Process -Id $pidToTest -Force -ErrorAction SilentlyContinue
                } else {
                    Write-Host "[!] Port $port is already in use by unrelated process: $procName (PID: $pidToTest)." -ForegroundColor Red
                    Write-Host "Command line: $cmdLine" -ForegroundColor Yellow
                    Write-Host "Please free port $port manually or terminate that process, then retry." -ForegroundColor Yellow
                    exit 1
                }
            }
        }
    }
}

# 2. Resolve LAN IP
# Note: You can override automatic adapter detection by setting the LAN_IP environment variable
# e.g.: $env:LAN_IP = "192.168.1.100"; .\scripts\start.ps1
$chosenAdapter = "Environment Override ($env:LAN_IP)"
if ($env:LAN_IP) {
    $lanIp = $env:LAN_IP
} else {
    $candidate = Get-NetIPAddress -AddressFamily IPv4 -InterfaceAlias "Wi-Fi*", "Ethernet*" -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -notlike "127.*" -and $_.IPAddress -notlike "169.254.*" } |
        Select-Object -First 1
    if ($candidate) {
        $lanIp = $candidate.IPAddress
        $chosenAdapter = "$($candidate.InterfaceAlias) (IPv4: $lanIp)"
    } else {
        $candidateAny = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Where-Object { $_.IPAddress -notlike "127.*" -and $_.IPAddress -notlike "169.254.*" } |
            Select-Object -First 1
        $lanIp = if ($candidateAny) { $candidateAny.IPAddress } else { "127.0.0.1" }
        $chosenAdapter = if ($candidateAny) { "$($candidateAny.InterfaceAlias) (IPv4: $lanIp)" } else { "Loopback (127.0.0.1)" }
    }
}

$env:LAN_IP = $lanIp
$env:REDLAB_ALLOWED_ORIGINS = "http://127.0.0.1:9000,http://localhost:9000,http://$($lanIp):9000"

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "                SENTINEL-X LAB INITIALIZATION             " -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "Chosen Network Adapter: $chosenAdapter" -ForegroundColor Cyan
Write-Host "Detected LAN IP: $lanIp"
Write-Host "Allowed REDLAB Origins: $env:REDLAB_ALLOWED_ORIGINS"
Write-Host ""
Write-Host "Access Endpoints:" -ForegroundColor Green
Write-Host "  -> Defense Center Console:  http://127.0.0.1:8000"
Write-Host "  -> REDLAB Attack Simulator:  http://127.0.0.1:9000"
Write-Host "  -> Mobile Phone Access:      http://$($lanIp):9000"
Write-Host "  -> API Health / Docs:        http://127.0.0.1:8000/api/health"
Write-Host "==========================================================" -ForegroundColor Cyan

# 3. Ensure Python environment & dependencies
$python = "$root\backend\venv\Scripts\python.exe"
if (-not (Test-Path $python)) {
    Write-Host "[*] Creating Python virtual environment..."
    python -m venv "$root\backend\venv"
    & "$root\backend\venv\Scripts\pip.exe" install -r "$root\backend\requirements.txt"
}

# 4. Build frontends if dist folders missing
if (-not (Test-Path "$root\defense-center\dist")) {
    Write-Host "Building Defense Center frontend..."
    Push-Location "$root\defense-center"
    npm run build
    Pop-Location
}

if (-not (Test-Path "$root\redlab\dist")) {
    Write-Host "Building REDLAB frontend..."
    Push-Location "$root\redlab"
    npm run build
    Pop-Location
}

# 5. Start REDLAB Server on 9000 in background
# Start-Process joins -ArgumentList with spaces without quoting, so quote the script path
# explicitly to keep folder names with spaces (e.g. "SENTIAL X") intact.
$redlabScript = Join-Path $root "backend\redlab_server.py"
$redlabJob = Start-Process -FilePath $python -ArgumentList "`"$redlabScript`"" -PassThru -NoNewWindow

# 6. Launch Uvicorn API on 8000 (serves Defense Center + Decoys + API)
try {
    & $python -m uvicorn app.main:app --app-dir "$root\backend" --host 0.0.0.0 --port 8000 --no-proxy-headers
} finally {
    if ($redlabJob -and -not $redlabJob.HasExited) {
        Stop-Process -Id $redlabJob.Id -Force
    }
}
