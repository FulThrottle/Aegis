param([ValidateSet('sender','recipient')][string]$User = 'recipient')
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security
$plain = [Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes((Join-Path $PSScriptRoot 'runtime\test-accounts.dpapi')),$null,[Security.Cryptography.DataProtectionScope]::CurrentUser)
try {
    $records = [Text.Encoding]::UTF8.GetString($plain) | ConvertFrom-Json
    $record = $records | Where-Object MatrixUserId -EQ "@$($User):aegis.localhost"
    if (!$record) { throw 'Test account not found' }
    Set-Clipboard -Value $record.Password
    Write-Output "Copied password for $User to clipboard without displaying it."
}
finally { [Array]::Clear($plain); $records=$null; $record=$null }
