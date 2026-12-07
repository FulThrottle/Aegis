param([switch]$Build)
$ErrorActionPreference = 'Stop'
Push-Location $PSScriptRoot
try {
    if ($Build) {
        $archive = Join-Path $PSScriptRoot 'element-v1.12.20.tar.gz'
        if (-not (Test-Path -LiteralPath $archive)) {
            Invoke-WebRequest 'https://codeload.github.com/element-hq/element-web/tar.gz/refs/tags/v1.12.20' -OutFile $archive
        }
        if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ne '1099C880840C7DCB1CF9719EE3C5F51FC9EEE97B52613621FDD3D9A3419745E5') { throw 'Upstream source checksum mismatch.' }
        docker build -t aegis-element-experiment:1.12.20 .
        if ($LASTEXITCODE -ne 0) { throw 'Experimental Element build failed.' }
    }
    if(Test-Path -LiteralPath (Join-Path $PSScriptRoot '../platform/runtime/installed.json')) {
        if($Build) {
            docker tag aegis-element-experiment:1.12.20 aegis-platform-element:local
            if($LASTEXITCODE -ne 0){throw 'Image tagging failed.'}
        }
        docker compose -f (Join-Path $PSScriptRoot '../platform/compose.yaml') up -d --wait element
    } else { docker compose -f compose.yaml up -d }
    if ($LASTEXITCODE -ne 0) { throw 'Experimental Element start failed.' }
    Write-Host 'Desktop-only Element: http://localhost:18083; Aegis Web: http://localhost:18084. Ordinary18080 is retired.'
} finally { Pop-Location }
