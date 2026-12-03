param([switch]$ForceNative)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$runtime = Join-Path $root '.runtime'
New-Item -ItemType Directory -Force -Path $runtime | Out-Null

function Test-ListeningPort([int]$Port) {
    return [bool](Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue)
}
function Wait-Http([string]$Url, [int]$Seconds = 30) {
    $until = (Get-Date).AddSeconds($Seconds)
    do {
        try { return Invoke-RestMethod -Uri $Url -TimeoutSec 2 } catch { Start-Sleep -Milliseconds 500 }
    } while ((Get-Date) -lt $until)
    throw "Health check timed out: $Url"
}

function Get-OrCreateSecret([string]$Name) {
    $secret = [Environment]::GetEnvironmentVariable($Name)
    $lines = @()
    if (Test-Path $envFile) { $lines = @(Get-Content -LiteralPath $envFile) }
    if (-not $secret) {
        $line = $lines | Where-Object { $_ -match "^$Name=" } | Select-Object -Last 1
        if ($line) { $secret = $line.Substring($Name.Length + 1).Trim().Trim('"').Trim("'") }
    }
    if (-not $secret) {
        $bytes = New-Object byte[] 32
        $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
        $rng.GetBytes($bytes); $rng.Dispose()
        $secret = [Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
    }
    $found = $false
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -match "^$Name=") { $lines[$i] = "$Name=$secret"; $found = $true }
    }
    if (-not $found) { $lines = @($lines) + @("$Name=$secret") }
    Set-Content -LiteralPath $envFile -Value $lines
    [Environment]::SetEnvironmentVariable($Name, $secret, 'Process')
}

$envFile = Join-Path $root '.env'
Get-OrCreateSecret 'API_AUTH_TOKEN'
Get-OrCreateSecret 'ADMIN_AUTH_TOKEN'
$env:API_AUTH_TOKEN = [Environment]::GetEnvironmentVariable('API_AUTH_TOKEN')
$env:ADMIN_AUTH_TOKEN = [Environment]::GetEnvironmentVariable('ADMIN_AUTH_TOKEN')
if (-not $env:API_AUTH_TOKEN -or -not $env:ADMIN_AUTH_TOKEN) {
    throw 'Could not load both persistent ingestion and admin tokens.'
}
if ($env:API_AUTH_TOKEN -eq $env:ADMIN_AUTH_TOKEN) {
    throw 'API_AUTH_TOKEN and ADMIN_AUTH_TOKEN must differ; rotate one local token in .env.'
}
$env:API_HOST = '127.0.0.1'
$env:API_PORT = '8000'
$env:DATABASE_URL = 'sqlite:///./confluence.db'
$env:CONFLUENCE_CORS_ORIGINS = 'http://localhost:8080,http://127.0.0.1:8080'
$env:APP_ENV = 'development'

if (-not $ForceNative) {
    $docker = Get-Command docker -ErrorAction SilentlyContinue
    if ($docker) {
        & docker info --format '{{.ServerVersion}}' *> $null
        if ($LASTEXITCODE -eq 0) {
            & docker compose up -d --build
            if ($LASTEXITCODE -eq 0) {
                try {
                    Wait-Http 'http://127.0.0.1:8000/ready' | Out-Null
                    Invoke-WebRequest 'http://127.0.0.1:8080' -TimeoutSec 5 -UseBasicParsing | Out-Null
                    Set-Content -LiteralPath (Join-Path $runtime 'services.json') -Value (@{mode='docker';started_utc=[DateTime]::UtcNow.ToString('o')} | ConvertTo-Json)
                    Write-Output 'Confluence is healthy (Docker Compose). Frontend: http://localhost:8080  Backend: http://localhost:8000'
                    return
                } catch {
                    Write-Warning "Compose did not become healthy: $($_.Exception.Message); stopping containers without removing volumes."
                    & docker compose stop | Out-Null
                }
            }
        }
    }
}

foreach ($port in @(8000, 8080)) {
    if (Test-ListeningPort $port) { throw "Port $port is already in use. Run scripts/status.ps1 and scripts/stop.ps1 before retrying." }
}

$python = (Get-Command python.exe -ErrorAction Stop).Source
$node = (Get-Command node.exe -ErrorAction Stop).Source
$npm = (Get-Command npm.cmd -ErrorAction Stop).Source
& $python -c 'import fastapi, uvicorn'
if ($LASTEXITCODE -ne 0) { throw 'FastAPI/Uvicorn are missing. Install the existing shared/requirements.txt into this Python environment, then retry.' }
Write-Output 'Python API dependencies: ready'
Push-Location (Join-Path $root 'dashboard/frontend')
try {
    $buildLog = Join-Path $runtime 'frontend-build.log'
    $buildErr = Join-Path $runtime 'frontend-build.err.log'
    $build = Start-Process -FilePath $npm -ArgumentList @('run','build') -WorkingDirectory (Join-Path $root 'dashboard/frontend') -Wait -PassThru -RedirectStandardOutput $buildLog -RedirectStandardError $buildErr
    if ($build.ExitCode -ne 0) {
        Get-Content $buildLog -Tail 20
        Get-Content $buildErr -Tail 20
        throw "Frontend build failed with exit code $($build.ExitCode); logs: $buildLog and $buildErr"
    }
} finally { Pop-Location }

$backendOut = Join-Path $runtime 'backend.out.log'
$backendErr = Join-Path $runtime 'backend.err.log'
$frontendOut = Join-Path $runtime 'frontend.out.log'
$frontendErr = Join-Path $runtime 'frontend.err.log'
$backend = Start-Process -FilePath $python -ArgumentList @('-m','uvicorn','shared.api.app:app','--host','127.0.0.1','--port','8000') -WorkingDirectory $root -WindowStyle Hidden -RedirectStandardOutput $backendOut -RedirectStandardError $backendErr -PassThru
try { Wait-Http 'http://127.0.0.1:8000/ready' | Out-Null }
catch { Stop-Process -Id $backend.Id -Force -ErrorAction SilentlyContinue; throw "Backend failed startup. Inspect $backendErr" }

Push-Location (Join-Path $root 'dashboard/frontend')
try {
    $vite = Join-Path (Get-Location).Path 'node_modules/vite/bin/vite.js'
    $frontend = Start-Process -FilePath $node -ArgumentList @($vite,'preview','--host','127.0.0.1','--port','8080','--strictPort') -WorkingDirectory (Get-Location).Path -WindowStyle Hidden -RedirectStandardOutput $frontendOut -RedirectStandardError $frontendErr -PassThru
} finally { Pop-Location }
for ($i = 0; $i -lt 40 -and -not (Test-ListeningPort 8080); $i++) { Start-Sleep -Milliseconds 250 }
$frontendListener = Get-NetTCPConnection -State Listen -LocalPort 8080 -ErrorAction SilentlyContinue | Select-Object -First 1
$state = @{backend_pid=$backend.Id;frontend_pid=$frontend.Id;frontend_listener_pid=if ($frontendListener) {$frontendListener.OwningProcess} else {$frontend.Id};mode='native';started_utc=[DateTime]::UtcNow.ToString('o')}
Set-Content -LiteralPath (Join-Path $runtime 'services.json') -Value ($state | ConvertTo-Json)
try {
    $health = Wait-Http 'http://127.0.0.1:8000/health'
    $ready = Wait-Http 'http://127.0.0.1:8000/ready'
    Invoke-WebRequest 'http://127.0.0.1:8080' -TimeoutSec 5 -UseBasicParsing | Out-Null
    Write-Output "Confluence is healthy (Windows-native fallback). Frontend: http://localhost:8080  Backend: http://localhost:8000  API: $($health.status)  Database: $($ready.database)"
} catch {
    $startupError = $_.Exception.Message
    & (Join-Path $PSScriptRoot 'stop.ps1')
    throw "Application did not become healthy: $startupError"
}
