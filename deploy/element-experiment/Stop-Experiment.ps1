$ErrorActionPreference = 'Stop'
docker compose -f (Join-Path $PSScriptRoot 'compose.yaml') stop element-experiment
if ($LASTEXITCODE -ne 0) { throw 'Experimental Element stop failed.' }
