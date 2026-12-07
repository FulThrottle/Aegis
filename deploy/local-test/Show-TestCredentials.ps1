# Run locally when logging into the test accounts. Do not paste the output into chats or reports.
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security
$path = Join-Path $PSScriptRoot 'runtime\test-accounts.dpapi'
$plain = [Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($path),$null,[Security.Cryptography.DataProtectionScope]::CurrentUser)
try { [Text.Encoding]::UTF8.GetString($plain) | ConvertFrom-Json | Format-List MatrixUserId,Password }
finally { [Array]::Clear($plain) }
