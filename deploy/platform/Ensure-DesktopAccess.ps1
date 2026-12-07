$ErrorActionPreference='Stop'
$taskSecretDirectory=Join-Path $PSScriptRoot 'runtime/secrets'
$taskClientPath=Join-Path $taskSecretDirectory 'desktop-client.json'
$taskHashPath=Join-Path $taskSecretDirectory 'desktop.htpasswd'
New-Item -ItemType Directory -Path $taskSecretDirectory -Force | Out-Null
if(!(Test-Path -LiteralPath $taskClientPath)) {
    $taskPassword=[Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
    @{UserName='aegis-desktop';Password=$taskPassword}|ConvertTo-Json|Set-Content -LiteralPath $taskClientPath -Encoding utf8NoBOM
}
$taskCredential=Get-Content -LiteralPath $taskClientPath -Raw|ConvertFrom-Json
if($taskCredential.UserName -ne 'aegis-desktop' -or $taskCredential.Password.Length -lt 40){throw 'Invalid local desktop content credential'}
# nginx's standard {SHA} htpasswd format; the source is a random256-bit capability,
# never a human password, Matrix credential or Aegis document/session key.
$taskHash=[Convert]::ToBase64String([Security.Cryptography.SHA1]::HashData([Text.Encoding]::UTF8.GetBytes($taskCredential.Password)))
[IO.File]::WriteAllText($taskHashPath,$taskCredential.UserName+':{SHA}'+$taskHash+"`n",[Text.UTF8Encoding]::new($false))
$taskSid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
icacls $taskSecretDirectory /inheritance:r /grant:r "*${taskSid}:(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' | Out-Null
