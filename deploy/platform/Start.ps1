param([switch]$Build)
$ErrorActionPreference='Stop'
$taskCompose=Join-Path $PSScriptRoot 'compose.yaml'
& (Join-Path $PSScriptRoot 'Ensure-DesktopAccess.ps1')
foreach($taskSecret in @('kms.json','admin.json','admin-auth.json','postgres_password','aegis_password','synapse_password')) {
    if(!(Test-Path -LiteralPath (Join-Path $PSScriptRoot "runtime/secrets/$taskSecret"))) {throw 'Platform secrets are missing. Restore the private platform runtime; see deploy/platform/README.md.'}
}
docker info --format '{{.ServerVersion}}' | Out-Null
if($LASTEXITCODE -ne 0){throw 'Start Docker Desktop and retry.'}
# Retired client must not return on Docker restart; preserve the stopped container.
$taskContainers=@(docker ps -a --format '{{.Names}}')
if($taskContainers -contains 'aegis-platform-element-original') {
    docker update --restart=no aegis-platform-element-original | Out-Null
    if($LASTEXITCODE -ne 0){throw 'Could not disable the retired client restart policy'}
    docker stop aegis-platform-element-original | Out-Null
    if($LASTEXITCODE -ne 0){throw 'Could not stop the retired client'}
}
if($Build){docker compose -f $taskCompose build;if($LASTEXITCODE -ne 0){throw 'Image build failed.'}}
docker compose -f $taskCompose up -d --wait --wait-timeout 180
if($LASTEXITCODE -ne 0){throw 'A service did not become ready. Run Status.ps1 and inspect that service log.'}
docker compose -f $taskCompose ps
Write-Host 'Admin: http://localhost:18082 | Desktop experiment: http://localhost:18083 | Aegis Web: http://localhost:18084'
