param([ValidateSet('sender','recipient')][string]$User = 'sender')
$ErrorActionPreference = 'Stop'
$taskRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
if ($taskRoot -ne 'D:\Aegis') { throw 'This launcher is restricted to D:\Aegis.' }
$clientEnvironment = @{
    AEGIS_SANDBOX_KMS_BASE_URI = 'http://127.0.0.1:18081'
    AEGIS_SANDBOX_KMS_ALLOW_LOOPBACK_HTTP = 'true'
    AEGIS_SANDBOX_MATRIX_BASE_URI = 'http://localhost:18008'
    AEGIS_SANDBOX_ELEMENT_BASE_URI = 'http://localhost:18084'
    AEGIS_SANDBOX_MATRIX_SERVER_NAME = 'aegis.localhost'
    AEGIS_SANDBOX_ELEMENT_PROFILE = $User
}
Start-Process -FilePath (Join-Path $taskRoot 'Aegis.App\bin\Debug\net8.0-windows10.0.19041.0\Aegis.App.exe') -Environment $clientEnvironment -WindowStyle Hidden
