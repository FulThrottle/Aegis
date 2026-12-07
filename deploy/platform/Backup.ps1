$ErrorActionPreference='Stop'
$taskCompose=Join-Path $PSScriptRoot 'compose.yaml'
$taskBackup=Join-Path $PSScriptRoot ('runtime/backups/'+[DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss'))
New-Item -ItemType Directory -Path $taskBackup -Force | Out-Null
$taskSid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
icacls (Join-Path $PSScriptRoot 'runtime') /inheritance:r /grant:r "*${taskSid}:(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' | Out-Null
# Stop writers so the database, external security revision and media form one backup.
docker compose -f $taskCompose stop admin kms synapse
if($LASTEXITCODE -ne 0){throw 'Could not stop backup writers.'}
try {
    docker exec aegis-platform-postgres pg_dump -U postgres -Fc -d aegis -f /tmp/aegis.dump
    if($LASTEXITCODE -ne 0){throw 'Aegis database backup failed.'}
    docker cp aegis-platform-postgres:/tmp/aegis.dump (Join-Path $taskBackup 'aegis.dump')
    if($LASTEXITCODE -ne 0){throw 'Database copy failed.'}
    docker exec aegis-platform-postgres pg_dump -U postgres -Fc -d synapse -f /tmp/synapse.dump
    if($LASTEXITCODE -ne 0){throw 'Synapse database backup failed.'}
    docker cp aegis-platform-postgres:/tmp/synapse.dump (Join-Path $taskBackup 'synapse.dump')
    if($LASTEXITCODE -ne 0){throw 'Database copy failed.'}
    foreach($taskVolume in @('kms_state','admin_state','synapse_data')) {
        docker run --rm --network none --entrypoint /bin/sh -v "aegis-platform_${taskVolume}:/data:ro" -v "${taskBackup}:/backup" postgres:16-alpine@sha256:721873c34ceb9f8d8fc265984940dc982404c105f19ad51be9fdc5970a6080ea -c "tar czf /backup/$taskVolume.tar.gz -C /data ."
        if($LASTEXITCODE -ne 0){throw 'Volume backup failed.'}
    }
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'runtime/secrets') -Destination (Join-Path $taskBackup 'secrets') -Recurse
    Get-ChildItem -LiteralPath $taskBackup -File | Get-FileHash -Algorithm SHA256 | Select-Object Hash,@{Name='File';Expression={Split-Path $_.Path -Leaf}} | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $taskBackup 'checksums.json')
    Write-Host "Backup complete: $taskBackup. It contains private credentials and server signing material."
} finally {
    docker compose -f $taskCompose up -d --wait --wait-timeout 180
    if($LASTEXITCODE -ne 0){throw 'Backup finished but services did not restart; inspect Status.ps1.'}
}
