$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.Security
$plain=[Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes((Join-Path $PSScriptRoot 'runtime\admin\credentials.dpapi')),$null,[Security.Cryptography.DataProtectionScope]::CurrentUser)
try{$credentials=[Text.Encoding]::UTF8.GetString($plain)|ConvertFrom-Json;Set-Clipboard -Value $credentials.Password;Write-Output 'Web admin username: admin. Password copied to clipboard without displaying it.'}finally{[Array]::Clear($plain);$credentials=$null}
