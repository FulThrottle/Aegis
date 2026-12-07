$ErrorActionPreference='Stop'
$taskArchive=Join-Path $PSScriptRoot 'element-v1.12.20.tar.gz'
if(!(Test-Path -LiteralPath $taskArchive)){Invoke-WebRequest 'https://codeload.github.com/element-hq/element-web/tar.gz/refs/tags/v1.12.20' -OutFile $taskArchive}
if((Get-FileHash -LiteralPath $taskArchive -Algorithm SHA256).Hash -ne '1099C880840C7DCB1CF9719EE3C5F51FC9EEE97B52613621FDD3D9A3419745E5'){throw 'Upstream checksum mismatch'}
docker build --target browser -t aegis-platform-web:local $PSScriptRoot
if($LASTEXITCODE -ne 0){throw 'Aegis Web source build failed'}
Write-Host 'Source image built. Run deploy/platform/Start.ps1 to deploy.'
