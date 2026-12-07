$ErrorActionPreference='Stop'
docker compose -f (Join-Path $PSScriptRoot 'compose.yaml') stop
if($LASTEXITCODE -ne 0){throw 'Failed to stop the platform.'}
Write-Host 'Services stopped; database volumes and credentials preserved.'
