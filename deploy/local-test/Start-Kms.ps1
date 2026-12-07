param([switch]$Legacy)
if(!$Legacy -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot '../platform/runtime/installed.json'))) {
    & (Join-Path $PSScriptRoot '../platform/Start.ps1')
    return
}
$ErrorActionPreference = 'Stop'
$taskRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
if ($taskRoot -ne 'D:\Aegis') { throw 'This launcher is restricted to D:\Aegis.' }
$runtime = Join-Path $PSScriptRoot 'runtime\kms'
New-Item -ItemType Directory -Path $runtime -Force | Out-Null
$env:ASPNETCORE_URLS = 'http://127.0.0.1:18081'
$env:Kms__DatabasePath = Join-Path $runtime 'kms.db'
$env:Logging__LogLevel__Default = 'Warning'
$taskProcess = Start-Process -FilePath 'C:\Program Files\dotnet\dotnet.exe' -ArgumentList @((Join-Path $taskRoot 'server\Aegis.Kms.Api\bin\Debug\net8.0\Aegis.Kms.Api.dll')) -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $runtime 'stdout.log') -RedirectStandardError (Join-Path $runtime 'stderr.log')
$taskProcess.Id | Set-Content -LiteralPath (Join-Path $runtime 'process.pid')
