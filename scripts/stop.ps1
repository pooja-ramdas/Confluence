$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$runtime = Join-Path $root '.runtime'
$stateFile = Join-Path $runtime 'services.json'
if (Test-Path $stateFile) {
    $state = Get-Content $stateFile -Raw | ConvertFrom-Json
    if ($state.mode -eq 'docker') {
        & docker compose stop
        if ($LASTEXITCODE -ne 0) { throw 'Could not stop the Confluence Compose services.' }
        Remove-Item -LiteralPath $stateFile -Force
        Write-Output 'Stopped Confluence Compose services. Persistent volumes and databases were preserved.'
        return
    }
    $frontendPid = if ($state.frontend_listener_pid) { [int]$state.frontend_listener_pid } else { [int]$state.frontend_pid }
    if (-not $state.frontend_listener_pid -and $state.started_utc) {
        $createdAfterStart = [DateTimeOffset]::UtcNow.AddDays(-1).UtcDateTime
        try { $createdAfterStart = [DateTime]::Parse($state.started_utc).AddSeconds(-10) } catch {}
        $ownedNodeListener = Get-NetTCPConnection -State Listen -LocalPort 8080 -ErrorAction SilentlyContinue | Where-Object {
            $process = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
            $process -and $process.ProcessName -eq 'node' -and $process.StartTime.ToUniversalTime() -ge $createdAfterStart
        } | Select-Object -First 1
        if ($ownedNodeListener) { $frontendPid = [int]$ownedNodeListener.OwningProcess }
    }
    foreach ($entry in @(@{pid=$frontendPid;port=8080}, @{pid=[int]$state.backend_pid;port=8000})) {
        $listener = Get-NetTCPConnection -State Listen -LocalPort $entry.port -ErrorAction SilentlyContinue | Where-Object OwningProcess -eq $entry.pid
        if ($listener) { Stop-Process -Id $entry.pid -Force -ErrorAction SilentlyContinue }
    }
    Remove-Item -LiteralPath $stateFile -Force
}
Write-Output 'Stopped Confluence Windows-native processes owned by this startup script. Docker volumes and databases were not changed.'
