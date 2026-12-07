param([string]$LegacyRuntime=(Join-Path $PSScriptRoot '../local-test/runtime'))
$ErrorActionPreference='Stop'
$taskRuntime=Join-Path $PSScriptRoot 'runtime';$taskSecrets=Join-Path $taskRuntime 'secrets'
if((Test-Path -LiteralPath $taskSecrets) -and @(Get-ChildItem -LiteralPath $taskSecrets -Force).Count -gt 0) {throw 'Existing or partial secrets are never replaced. Restore a coordinated runtime or initialize an empty destination.'}
foreach($taskRequired in @('admin/credentials.dpapi','admin/auth.json')) {if(!(Test-Path -LiteralPath (Join-Path $LegacyRuntime $taskRequired))) {throw 'The legacy admin runtime is missing. Restore a private backup instead.'}}
New-Item -ItemType Directory -Path $taskSecrets -Force | Out-Null
$taskSid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
icacls $taskRuntime /inheritance:r /grant:r "*${taskSid}:(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' | Out-Null
function New-PlatformSecret {[Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))}
$taskPg=New-PlatformSecret;$taskAegis=New-PlatformSecret;$taskSynapse=New-PlatformSecret;$taskBackend=New-PlatformSecret
foreach($pair in @(@('postgres_password',$taskPg),@('aegis_password',$taskAegis),@('synapse_password',$taskSynapse))) {[IO.File]::WriteAllText((Join-Path $taskSecrets $pair[0]),$pair[1])}
Add-Type -AssemblyName System.Security
$taskPlain=[Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes((Join-Path $LegacyRuntime 'admin/credentials.dpapi')),$null,[Security.Cryptography.DataProtectionScope]::CurrentUser)
try {$taskCredential=[Text.Encoding]::UTF8.GetString($taskPlain)|ConvertFrom-Json}finally{[Array]::Clear($taskPlain)}
$taskKms=@{Kms=@{PostgresConnectionString="Host=postgres;Database=aegis;Username=aegis;Password=$taskAegis;Include Error Detail=false";RevisionPath='/state/security.revision';MatrixBaseUri='http://synapse:8008/';ContainerNetwork=$true};AdminBackend=@{Token=$taskBackend;MatrixToken=$taskCredential.MatrixAdminToken}}
$taskAdmin=@{Admin=@{AuthFile='/run/secrets/admin_auth';RuntimePath='/state';ListenUri='http://+:8080';BackendUri='http://kms:8080/';BackendToken=$taskBackend;MatrixServerName='aegis.localhost'}}
[IO.File]::WriteAllText((Join-Path $taskSecrets 'kms.json'),($taskKms|ConvertTo-Json -Depth 5))
[IO.File]::WriteAllText((Join-Path $taskSecrets 'admin.json'),($taskAdmin|ConvertTo-Json -Depth 5))
Copy-Item -LiteralPath (Join-Path $LegacyRuntime 'admin/auth.json') -Destination (Join-Path $taskSecrets 'admin-auth.json')
[IO.File]::WriteAllText((Join-Path $taskSecrets 'postgres-test.txt'),"Host=127.0.0.1;Port=15432;Database=aegis_tests;Username=aegis;Password=$taskAegis;Pooling=false;Include Error Detail=false")
$taskCredential=$null;$taskKms=$null;$taskAdmin=$null;$taskPg=$null;$taskAegis=$null;$taskSynapse=$null;$taskBackend=$null
Write-Host 'Private platform secret files created; no values displayed. Continue the migration procedure in README.md.'
