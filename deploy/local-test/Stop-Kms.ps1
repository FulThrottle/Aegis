$ErrorActionPreference = 'Stop'
$pidFile = Join-Path $PSScriptRoot 'runtime\kms\process.pid'
if (!(Test-Path -LiteralPath $pidFile)) { return }
$taskProcessId = [int](Get-Content -LiteralPath $pidFile -Raw)
$taskProcess = Get-CimInstance Win32_Process -Filter "ProcessId = $taskProcessId"
if ($taskProcess -and $taskProcess.CommandLine -notlike '*D:\Aegis\server\Aegis.Kms.Api\bin\Debug\net8.0\Aegis.Kms.Api.dll*') { throw 'PID belongs to another process; refusing to stop.' }
if ($taskProcess) { Stop-Process -Id $taskProcessId }
Remove-Item -LiteralPath $pidFile
