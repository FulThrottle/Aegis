param([ValidateSet('sender','recipient')][string]$User = 'sender')
$ErrorActionPreference = 'Stop'
$taskRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
if ($taskRoot -ne 'D:\Aegis') { throw 'This launcher is restricted to D:\Aegis.' }
$env:Kms__DatabasePath = Join-Path $PSScriptRoot 'runtime\kms\kms.db'
$env:Kms__ProvisionMatrixUser = "@$($User):aegis.localhost"
$env:Logging__LogLevel__Default = 'Warning'
try { & 'C:\Program Files\dotnet\dotnet.exe' (Join-Path $taskRoot 'server\Aegis.Kms.Api\bin\Debug\net8.0\Aegis.Kms.Api.dll') }
finally { Remove-Item Env:\Kms__ProvisionMatrixUser }
