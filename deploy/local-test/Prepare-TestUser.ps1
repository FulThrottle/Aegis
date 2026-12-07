param([ValidateSet('sender','recipient')][string]$User = 'recipient')
$ErrorActionPreference = 'Stop'
$output = & (Join-Path $PSScriptRoot 'Issue-Activation.ps1') -User $User
if ($LASTEXITCODE -ne 0) { throw 'Activation issue failed' }
$code = ($output | Where-Object { $_ -match '^[A-Za-z0-9_-]{20,512}$' } | Select-Object -Last 1)
if (!$code) { throw 'Activation code was not returned' }
Set-Clipboard -Value $code
$code = $null; $output = $null
& (Join-Path $PSScriptRoot 'Start-Client.ps1') -User $User
Write-Output "Started $User profile; activation code copied to clipboard without displaying it."
