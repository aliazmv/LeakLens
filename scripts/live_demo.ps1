# LeakLens live demo: scan a repository's full Git history, send the findings to DefectDojo
# (product, engagement and test are created automatically) and open them in the browser.
# Owner: Ali Azimzada (UX, Dashboard & Documentation)
#
# Run from the leaklens folder (no execution-policy change needed):
#   powershell -ExecutionPolicy Bypass -File .\scripts\live_demo.ps1
#   powershell -ExecutionPolicy Bypass -File .\scripts\live_demo.ps1 -Offline     # no internet
#   powershell -ExecutionPolicy Bypass -File .\scripts\live_demo.ps1 -Repo https://github.com/GitGuardian/sample_secrets.git
#
# Needs DefectDojo running (default http://127.0.0.1:9080) and its API v2 key in DD_API_KEY
# (you are asked for it if it is not set; it is not stored anywhere).
param(
    [string]$Repo = "https://github.com/trufflesecurity/test_keys.git",
    [switch]$Offline,
    [string]$MirrorDir = "$env:USERPROFILE\leaklens-demo-mirrors",
    [switch]$NoBrowser
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $root ".venv\Scripts\leaklens.exe"
if (-not (Test-Path $exe)) { $exe = "leaklens" }
if (-not $env:DD_URL) { $env:DD_URL = "http://127.0.0.1:9080" }

function Write-Step([string]$text) { Write-Host ""; Write-Host "==> $text" -ForegroundColor Cyan }

# ---------------------------------------------------------------- target
$name = ($Repo.TrimEnd("/") -split "[/\\]")[-1] -replace "\.git$", ""
if ($Offline) {
    $Repo = Join-Path $MirrorDir "$name.git"
    if (-not (Test-Path $Repo)) { throw "No offline mirror at $Repo. Prepare it with: git clone --mirror <url> `"$Repo`"" }
}

# ---------------------------------------------------------------- DefectDojo
try {
    Invoke-WebRequest -Uri "$($env:DD_URL)/login" -UseBasicParsing -TimeoutSec 5 | Out-Null
} catch {
    throw "DefectDojo is not reachable at $($env:DD_URL). Start it: cd $env:USERPROFILE\defectdojo; docker compose start"
}
if (-not $env:DD_API_KEY) {
    $secure = Read-Host "DefectDojo API v2 key (DefectDojo > user menu > API v2 Key)" -AsSecureString
    $ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
    try { $env:DD_API_KEY = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr) }
}

# ---------------------------------------------------------------- 1. scan
$out = Join-Path $root "reports\live"
Write-Step "1/3  Scanning the FULL Git history of $name"
& $exe scan $Repo --format "json,html,defectdojo" --out $out --fail-on high
$gate = $LASTEXITCODE
if ($gate -eq 2) { throw "Scan failed (exit 2)." }
if ($gate -eq 1) { Write-Host "Policy gate FAILED as expected: in CI this build would be blocked." -ForegroundColor Yellow }

# ---------------------------------------------------------------- 2. upload
Write-Step "2/3  Sending findings to DefectDojo (product '$name' is created automatically)"
$report = Join-Path $out "$name.defectdojo.json"
$lines = & $exe defectdojo-upload $report --product $name 2>&1 | ForEach-Object { "$_" }
$lines | ForEach-Object { Write-Host $_ }
if ($LASTEXITCODE -ne 0) { throw "Upload failed." }

# ---------------------------------------------------------------- 3. open
$link = ($lines | Select-String -Pattern "Open: (\S+)" | Select-Object -First 1).Matches.Groups[1].Value
Write-Step "3/3  Opening DefectDojo: $link"
if ($link -and -not $NoBrowser) { Start-Process $link }
Write-Host ""
Write-Host "LeakLens HTML report: $(Join-Path $out "$name.html")" -ForegroundColor DarkGray
