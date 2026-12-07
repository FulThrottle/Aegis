param([switch]$Legacy)
if(!$Legacy -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot '../platform/runtime/installed.json'))) {
    & (Join-Path $PSScriptRoot '../platform/Start.ps1')
    return
}
$ErrorActionPreference='Stop'
$taskRoot=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
if($taskRoot -ne 'D:\Aegis'){throw 'This launcher is restricted to D:\Aegis.'}
$runtime=Join-Path $PSScriptRoot 'runtime\admin'
$pidFile=Join-Path $runtime 'process.pid'
if(Test-Path -LiteralPath $pidFile){$existing=Get-CimInstance Win32_Process -Filter "ProcessId = $([int](Get-Content -LiteralPath $pidFile -Raw))";if($existing -and $existing.CommandLine -like '*D:\Aegis\server\Aegis.Admin.Web\bin\Debug\net8.0\Aegis.Admin.Web.dll*'){throw 'Admin is already running.'}}
Add-Type -AssemblyName System.Security
$plain=[Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes((Join-Path $runtime 'credentials.dpapi')),$null,[Security.Cryptography.DataProtectionScope]::CurrentUser)
try{$credentials=[Text.Encoding]::UTF8.GetString($plain)|ConvertFrom-Json}finally{[Array]::Clear($plain)}
$adminEnvironment=@{Admin__AuthFile=(Join-Path $runtime 'auth.json');Admin__RuntimePath=$runtime;Admin__MatrixAccessToken=$credentials.MatrixAdminToken;Admin__MatrixBaseUri='http://localhost:18008';Admin__MatrixServerName='aegis.localhost';Kms__DatabasePath=(Join-Path $PSScriptRoot 'runtime\kms\kms.db');Logging__LogLevel__Default='Warning';ASPNETCORE_ENVIRONMENT='Production'}
$taskProcess=Start-Process -FilePath 'C:\Program Files\dotnet\dotnet.exe' -ArgumentList @((Join-Path $taskRoot 'server\Aegis.Admin.Web\bin\Debug\net8.0\Aegis.Admin.Web.dll')) -Environment $adminEnvironment -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $runtime 'stdout.log') -RedirectStandardError (Join-Path $runtime 'stderr.log')
$taskProcess.Id|Set-Content -LiteralPath $pidFile
$credentials=$null;$adminEnvironment=$null
'Aegis Admin started at http://localhost:18082'
