$root = Split-Path -Parent $PSScriptRoot
$dockerReady = $false
if (Get-Command docker -ErrorAction SilentlyContinue) { & docker info --format '{{.ServerVersion}}' *> $null; $dockerReady = ($LASTEXITCODE -eq 0) }
$api = $null; $ready = $null; $site = $false
try { $api = Invoke-RestMethod 'http://127.0.0.1:8000/health' -TimeoutSec 3; $ready = Invoke-RestMethod 'http://127.0.0.1:8000/ready' -TimeoutSec 3 } catch {}
try { Invoke-WebRequest 'http://127.0.0.1:8080' -TimeoutSec 3 | Out-Null; $site = $true } catch {}
[pscustomobject]@{
    DockerEngine = if ($dockerReady) { 'ready' } else { 'unavailable' }
    Frontend = if ($site) { 'http://localhost:8080 reachable' } else { 'stopped' }
    Backend = if ($api) { "http://localhost:8000 $($api.status)" } else { 'stopped' }
    Database = if ($ready) { $ready.database } else { 'unverified' }
    Runtime = if (Test-Path (Join-Path $root '.runtime/services.json')) { 'Windows-native fallback' } elseif ($dockerReady) { 'Docker available' } else { 'not running' }
} | Format-List
