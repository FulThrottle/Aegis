$ErrorActionPreference='Stop'
$taskRoot=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
if($taskRoot -ne 'D:\Aegis'){throw 'This setup is restricted to D:\Aegis.'}
$runtime=Join-Path $PSScriptRoot 'runtime\admin'
New-Item -ItemType Directory -Path $runtime -Force | Out-Null
$secretPath=Join-Path $runtime 'credentials.dpapi'
if(Test-Path -LiteralPath $secretPath){throw 'Admin is already initialized. Use Start-Admin.ps1.'}
$webPassword=[Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(24)).TrimEnd('=')
$hashStart=[Diagnostics.ProcessStartInfo]::new('C:\Program Files\dotnet\dotnet.exe')
$hashStart.UseShellExecute=$false; $hashStart.CreateNoWindow=$true; $hashStart.RedirectStandardInput=$true; $hashStart.RedirectStandardOutput=$true; $hashStart.RedirectStandardError=$true
$hashStart.ArgumentList.Add((Join-Path $taskRoot 'server\Aegis.Admin.Web\bin\Debug\net8.0\Aegis.Admin.Web.dll'))
$hashStart.ArgumentList.Add('--hash-password')
$hashProcess=[Diagnostics.Process]::Start($hashStart)
$hashProcess.StandardInput.WriteLine($webPassword);$hashProcess.StandardInput.Close()
$hash=$hashProcess.StandardOutput.ReadToEnd().Trim();$null=$hashProcess.StandardError.ReadToEnd();$hashProcess.WaitForExit()
if($hashProcess.ExitCode -ne 0 -or !$hash.StartsWith('AQAAAA')){throw 'Password hashing failed; build Admin.Web first.'}
$serviceName='aegis-panel-'+([Guid]::NewGuid().ToString('N').Substring(0,8))
$matrixPassword=[Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(24))
$yaml=Get-Content -LiteralPath (Join-Path $PSScriptRoot 'runtime\synapse\homeserver.yaml') -Raw
$sharedSecret=[regex]::Match($yaml,'(?m)^registration_shared_secret:\s*"?([^"\r\n]+)"?').Groups[1].Value.Trim()
if(!$sharedSecret){throw 'Local Synapse shared registration secret missing.'}
$nonce=(Invoke-RestMethod 'http://localhost:18008/_synapse/admin/v1/register').nonce
$hmac=[Security.Cryptography.HMACSHA1]::new([Text.Encoding]::UTF8.GetBytes($sharedSecret))
try{$mac=[Convert]::ToHexString($hmac.ComputeHash([Text.Encoding]::UTF8.GetBytes($nonce+[char]0+$serviceName+[char]0+$matrixPassword+[char]0+'admin'))).ToLowerInvariant()}finally{$hmac.Dispose()}
$registration=Invoke-RestMethod 'http://localhost:18008/_synapse/admin/v1/register' -Method Post -ContentType 'application/json' -Body (@{nonce=$nonce;username=$serviceName;password=$matrixPassword;admin=$true;mac=$mac}|ConvertTo-Json -Compress)
$records=@{Username='admin';Password=$webPassword;MatrixAdminToken=$registration.access_token;MatrixServiceUserId=$registration.user_id;MatrixServicePassword=$matrixPassword}
Add-Type -AssemblyName System.Security
$plain=[Text.Encoding]::UTF8.GetBytes(($records|ConvertTo-Json -Compress))
try{[IO.File]::WriteAllBytes($secretPath,[Security.Cryptography.ProtectedData]::Protect($plain,$null,[Security.Cryptography.DataProtectionScope]::CurrentUser))}finally{[Array]::Clear($plain)}
@{Admin=@{Username='admin';PasswordHash=$hash}}|ConvertTo-Json|Set-Content -LiteralPath (Join-Path $runtime 'auth.json') -Encoding utf8
$records=$null;$webPassword=$null;$matrixPassword=$null;$sharedSecret=$null;$registration=$null
'Initialized dedicated web login and Matrix service account; secrets protected with current-user DPAPI.'
